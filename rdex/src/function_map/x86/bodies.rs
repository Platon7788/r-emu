//! Walked bodies in one arena, by node id. A body is built once, by its walk,
//! straight into the arena: its owner runs, then its instruction geometry in
//! address order. Nothing is copied afterwards; readers borrow slices.
//!
//! Per body, one record. Per run, 12 bytes; per instruction start, 5 bytes.
//! Runs and starts are bounded by the walk's instruction visits, which the
//! shared decode allowance and the instruction-work bound bound; bodies by
//! the walked nodes.
//!
//! The arena is segmented (C1c lever 3): runs, instruction starts and their
//! flags live in blocks of fixed capacity, records in chunks, and a body's
//! runs and instructions each lie in one block. A full block is never moved
//! or copied: only the first block of each grows, by doubling, so a small
//! image never pays for a whole one. So the arena holds what it stores, and
//! at most one partly filled block of each; it never holds an old and a new
//! copy of everything at once, as a doubling vector did.
use super::*;

/// Runs per run block. A body's runs are one slice: when its block fills
/// while it is walked, its runs so far move to a new block, made larger
/// than this when they would not fit it.
const RUN_BLOCK: usize = 1 << 18;
/// Instructions per code block. A walk stores one instruction per fresh
/// one, fewer than `MAX_FUNCTION_DECODE_BYTES` (the fresh-byte guard), so
/// a body always fits an empty block.
const CODE_BLOCK: usize = 1 << 20;
const _: () = assert!(MAX_FUNCTION_DECODE_BYTES as usize <= CODE_BLOCK);
/// Records per record chunk.
const RECORD_CHUNK: usize = 1 << 12;
/// The first run block, code block and record chunk start at this many
/// items and double up to their size.
const FIRST_BLOCK: usize = 1 << 8;

/// A body's scalar facts and where it lies in the arena.
#[derive(Clone, Copy)]
struct Record {
    at: u32,
    /// Its runs: their block, and their range in it.
    runs: (u32, u32, u32),
    /// Its instructions: their block, and their range in it.
    code: (u32, u32, u32),
    bad: Option<u32>,
    bad_rule: Option<Rule>,
    self_bad: Option<u32>,
    cut: bool,
    /// A tail stop at a start with a root proposal: only such a stop can
    /// lose its boundary, so only these bodies are rescanned each round.
    stops: bool,
    bytes: u64,
}
// The marker lives in the record's padding: no body costs more bytes.
const _: () = assert!(std::mem::size_of::<Record>() == 56);

/// A borrowed body: its owner runs, its instruction starts and flags in
/// address order (flags: length in the low nibble, 0x10 strong, 0x20 weak),
/// and the scalar facts its walk found.
#[derive(Clone, Copy)]
pub(super) struct BodyRef<'a> {
    pub owners: &'a [Run],
    pub starts: &'a [u32],
    pub flags: &'a [u8],
    /// A test fixture's own strong subset; `None` derives it from `flags`.
    pub strong: Option<(&'a [u32], &'a [u8])>,
    pub bad: Option<u32>,
    pub bad_rule: Option<Rule>,
    pub self_bad: Option<u32>,
    pub cut: bool,
    pub bytes: u64,
}
impl<'a> BodyRef<'a> {
    /// Whether an instruction of this body starts at `target` with a path
    /// flag in `flag`.
    pub fn entry(&self, target: u32, flag: u8) -> bool {
        self.starts
            .binary_search(&target)
            .is_ok_and(|i| self.flags[i] & flag != 0)
    }
    /// The strong instruction starts and flags, in address order.
    pub fn strong(&self) -> impl Iterator<Item = (u32, u8)> + 'a {
        let (starts, flags, all) = match self.strong {
            Some((starts, flags)) => (starts, flags, true),
            None => (self.starts, self.flags, false),
        };
        starts
            .iter()
            .zip(flags)
            .filter(move |&(_, &f)| all || f & 0x10 != 0)
            .map(|(&at, &f)| (at, f))
    }
}

/// The scalar facts a walk finds while it runs.
#[derive(Default)]
pub(super) struct Scalars {
    pub bad: Option<u32>,
    pub bad_rule: Option<Rule>,
    pub self_bad: Option<u32>,
    pub cut: bool,
    pub stops: bool,
    pub bytes: u64,
    /// X86-H9: the addresses of the body's rows marked as tail stops, in
    /// address order, so a round's rescan reads them and not every row.
    pub stop_rows: Vec<u32>,
}
impl Scalars {
    pub fn bad(&mut self, at: u32, rule: Rule) {
        if self.bad.is_none() {
            self.bad = Some(at);
            self.bad_rule = Some(rule);
        }
    }
}

/// What [`Bodies::finish`] did with the open body.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Finish {
    Stored,
    /// Not stored: the node has a body, or a position would not fit.
    Overflow,
    /// Not stored: the retained-bytes ceiling refused its record.
    Refused,
}

/// What a block of `capacity` items of `T` holds: the items and the block's
/// slack (`LARGE_BLOCK_SLACK`); nothing for no block.
fn block<T>(capacity: usize) -> u64 {
    if capacity == 0 {
        0
    } else {
        (capacity * std::mem::size_of::<T>()) as u64 + LARGE_BLOCK_SLACK
    }
}

/// What the stop index holds with `n` elements (X86-H9): a B-tree of
/// node ids to a slice of the stop rows.
fn stop_index_bytes(n: usize) -> u64 {
    if n == 0 {
        0
    } else {
        super::btree_first(4, 8) + (n as u64 - 1) * super::btree_more(4, 8)
    }
}

/// The capacity a block list's last block grows to so that `n` more items
/// fit, as `(capacity, in place)`: the only block, while below `size`,
/// doubles in place (copied), at least to fit; otherwise a new block of
/// `size`, or, when what must move into it (`moving`) and the `n` exceed
/// that, of twice what moves and the `n`.
fn next_block<T>(blocks: &[Vec<T>], moving: usize, n: usize, size: usize) -> (usize, bool) {
    match blocks {
        [] => (FIRST_BLOCK.max(n), false),
        [only] if only.capacity() < size && only.len() + n <= size => {
            ((only.capacity() * 2).max(only.len() + n).min(size), true)
        }
        _ => (size.max(2 * moving + n), false),
    }
}

#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
pub(super) struct Bodies {
    /// Per node id: its record, `u32::MAX` while it has no body.
    by_node: Vec<u32>,
    records: Vec<Vec<Record>>,
    /// Records stored.
    count: usize,
    runs: Vec<Vec<Run>>,
    starts: Vec<Vec<u32>>,
    flags: Vec<Vec<u8>>,
    /// Where the body being walked begins in the last run block.
    open: usize,
    /// Where its instructions begin in the last code block.
    code_open: usize,
    /// What the arena holds (`Held::Bodies`), kept by exact deltas at each
    /// growth: every block and chunk by capacity with its slack, and the
    /// per-node index.
    held: u64,
    /// The lowest and highest node id whose body is marked `stops`: a
    /// round's rescan reads only this range (no heap, two scalars).
    stopped: Option<(u32, u32)>,
    /// X86-H9: each marked body's stop rows (addresses), one slice per body
    /// in `stop_rows`, found by node id. A replaced body's old slice stays
    /// in the list, counted. Both are counted in `held`.
    stop_rows: Vec<u32>,
    stop_index: BTreeMap<u32, (u32, u32)>,
}
impl Bodies {
    pub fn len(&self) -> usize {
        self.count
    }
    /// The bytes the arena holds, from its own capacities.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn retained_bytes(&self) -> u64 {
        use std::mem::size_of;
        let items = |caps: usize, size: usize| (caps * size) as u64;
        items(self.by_node.capacity(), 4)
            + items(
                self.records.iter().map(Vec::capacity).sum(),
                size_of::<Record>(),
            )
            + items(self.runs.iter().map(Vec::capacity).sum(), size_of::<Run>())
            + items(self.starts.iter().map(Vec::capacity).sum(), 4)
            + items(self.flags.iter().map(Vec::capacity).sum(), 1)
            + items(self.stop_rows.capacity(), 4)
            + self.stop_index.len() as u64 * 12
    }
    /// The bytes the arena holds (C1 part 2's `Held::Bodies`), read from
    /// the blocks themselves, independently of the count it keeps: every
    /// block and chunk by capacity, with a block slack each. The tests
    /// check the count against it.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn held(&self) -> u64 {
        fn blocks<T>(list: &[Vec<T>]) -> u64 {
            list.iter().map(|b| block::<T>(b.capacity())).sum()
        }
        block::<u32>(self.by_node.capacity())
            + blocks(&self.records)
            + blocks(&self.runs)
            + blocks(&self.starts)
            + blocks(&self.flags)
            + block::<u32>(self.stop_rows.capacity())
            + stop_index_bytes(self.stop_index.len())
    }
    /// The count the arena keeps (`Held::Bodies`).
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    pub fn held_count(&self) -> u64 {
        self.held
    }
    /// Start the next body's runs.
    pub fn begin(&mut self) {
        self.open = self.runs.last().map_or(0, Vec::len);
        self.code_open = self.starts.last().map_or(0, Vec::len);
    }
    /// The open body's runs so far.
    fn open_runs(&self) -> &[Run] {
        self.runs.last().map_or(&[], |b| &b[self.open..])
    }
    /// Extend the open body's last run or add one. A full block grows, or
    /// a new one is made, only when `hold` admits what the arena holds
    /// while it grows and then (C1b part 2: `(during, after)`); `false`,
    /// and nothing added, when it refuses.
    pub fn cover(
        &mut self,
        lo: u32,
        hi: u32,
        tail: bool,
        weak: bool,
        hold: impl FnOnce(u64, u64) -> bool,
    ) -> bool {
        let open = self.open;
        if let Some(block) = self.runs.last_mut()
            && block.len() > open
            && let Some(last) = block.last_mut()
            && last.hi == lo
            && last.tail == tail
            && last.weak == weak
        {
            last.hi = hi;
            return true;
        }
        let run = Run { lo, hi, tail, weak };
        if let Some(block) = self.runs.last_mut()
            && block.len() < block.capacity()
        {
            block.push(run);
            return true;
        }
        let moving = self.open_runs().len();
        let (capacity, in_place) = next_block(&self.runs, moving, 1, RUN_BLOCK);
        let old = self.runs.last().map_or(0, Vec::capacity);
        let (during, after) = if in_place {
            let after = self.held - block::<Run>(old) + block::<Run>(capacity);
            (after + block::<Run>(old), after)
        } else {
            let after = self.held + block::<Run>(capacity);
            (after, after)
        };
        if !hold(during, after) {
            return false;
        }
        self.held = after;
        if in_place {
            let only = &mut self.runs[0];
            only.reserve_exact(capacity - only.len());
        } else {
            // The open body's runs so far move with it: a body's runs are
            // one slice. Its old block keeps its capacity, counted.
            let mut fresh = Vec::with_capacity(capacity);
            if let Some(previous) = self.runs.last_mut() {
                fresh.extend_from_slice(&previous[self.open..]);
                previous.truncate(self.open);
            }
            self.runs.push(fresh);
            self.open = 0;
        }
        if let Some(block) = self.runs.last_mut() {
            block.push(run);
        }
        true
    }
    /// Room for the open body's `n` instructions, made once per body, before
    /// any is added (C1c part 1): in the last code block, which doubles in
    /// place while it is the only one, or in a new block. `false`, and
    /// nothing grown, when `hold` refuses.
    pub fn room(&mut self, n: usize, hold: impl FnOnce(u64, u64) -> bool) -> bool {
        debug_assert_eq!(self.code_open, self.starts.last().map_or(0, Vec::len));
        if let Some(block) = self.starts.last()
            && block.capacity() - block.len() >= n
        {
            return true;
        }
        let (capacity, in_place) = next_block(&self.starts, 0, n, CODE_BLOCK);
        let old = self.starts.last().map_or(0, Vec::capacity);
        let code = |capacity| block::<u32>(capacity) + block::<u8>(capacity);
        let (during, after) = if in_place {
            let after = self.held - code(old) + code(capacity);
            (after + code(old), after)
        } else {
            let after = self.held + code(capacity);
            (after, after)
        };
        if !hold(during, after) {
            return false;
        }
        self.held = after;
        if in_place {
            let (starts, flags) = (&mut self.starts[0], &mut self.flags[0]);
            starts.reserve_exact(capacity - starts.len());
            flags.reserve_exact(capacity - flags.len());
        } else {
            self.starts.push(Vec::with_capacity(capacity));
            self.flags.push(Vec::with_capacity(capacity));
            self.code_open = 0;
        }
        true
    }
    /// Add the open body's next instruction, in address order, into the
    /// room [`room`](Self::room) made.
    pub fn push_reserved(&mut self, at: u32, flags: u8) {
        if let (Some(starts), Some(bits)) = (self.starts.last_mut(), self.flags.last_mut()) {
            debug_assert!(starts.len() < starts.capacity());
            starts.push(at);
            bits.push(flags);
        }
    }
    /// Whether node `node` has a body.
    pub fn walked(&self, node: usize) -> bool {
        self.by_node.get(node).is_some_and(|&r| r != u32::MAX)
    }
    /// Drop the open body's rows.
    pub fn discard(&mut self) {
        if let Some(block) = self.runs.last_mut() {
            block.truncate(self.open);
        }
        if let (Some(starts), Some(flags)) = (self.starts.last_mut(), self.flags.last_mut()) {
            starts.truncate(self.code_open);
            flags.truncate(self.code_open);
        }
    }
    /// Close the open body as node `node`'s, walked from `at`. Not stored,
    /// and the open body's rows dropped, when the node already has a body
    /// (review L6: a body is walked once, except a replacement through
    /// `finish_again`; M3: the caller cuts, it does not panic), when an arena position would exceed `limit` (`u32::MAX` but
    /// in the tests; C1 finding 1: blocks, positions in a block and records
    /// are far below it, so no input reaches it), or when `hold` refuses the
    /// bytes its record would add (C1 part 2).
    pub fn finish(
        &mut self,
        node: usize,
        at: u32,
        scalars: Scalars,
        limit: usize,
        hold: impl FnMut(u64, u64) -> bool,
    ) -> Finish {
        self.finish_inner(node, at, scalars, limit, false, hold)
    }

    /// Replace a walk explicitly rescheduled after a lost tail boundary.
    /// Old arena slices remain charged; the existing record is reused.
    pub fn finish_again(
        &mut self,
        node: usize,
        at: u32,
        scalars: Scalars,
        limit: usize,
        hold: impl FnMut(u64, u64) -> bool,
    ) -> Finish {
        self.finish_inner(node, at, scalars, limit, true, hold)
    }

    fn finish_inner(
        &mut self,
        node: usize,
        at: u32,
        scalars: Scalars,
        limit: usize,
        replace: bool,
        mut hold: impl FnMut(u64, u64) -> bool,
    ) -> Finish {
        // C1b part 3: a record index equal to `limit` would be stored as
        // `u32::MAX`, the "no body" sentinel, so it is refused too.
        let runs_at = self.runs.last().map_or(0, Vec::len);
        let code_at = self.starts.last().map_or(0, Vec::len);
        if (self.walked(node) && !replace)
            || self.count >= limit
            || self.runs.len() > limit
            || self.starts.len() > limit
            || runs_at > limit
            || code_at > limit
        {
            self.discard();
            return Finish::Overflow;
        }
        // X86-H9: a marked body's stop rows, admitted before anything of
        // the record is made: the list's growth (old and new blocks while it
        // is copied) and one more index element, or none for a replacement.
        // Should the record's own growth then be refused, the entry stays
        // for a node with no body: counted, never read (`lost_tail_stop`
        // asks for the body first), and the refusal is a cut.
        let stop_rows = scalars.stop_rows.len();
        if stop_rows != 0 {
            let old = self.stop_rows.capacity();
            let capacity = if self.stop_rows.len() + stop_rows <= old {
                old
            } else {
                (old * 2).max(self.stop_rows.len() + stop_rows).max(16)
            };
            let entries =
                self.stop_index.len() + usize::from(!self.stop_index.contains_key(&(node as u32)));
            let after = self.held - block::<u32>(old) + block::<u32>(capacity)
                - stop_index_bytes(self.stop_index.len())
                + stop_index_bytes(entries);
            let copied = if capacity == old {
                0
            } else {
                block::<u32>(old)
            };
            if !hold(after + copied, after) {
                self.discard();
                return Finish::Refused;
            }
            self.held = after;
            self.stop_rows
                .reserve_exact(capacity - self.stop_rows.len());
            let lo = self.stop_rows.len() as u32;
            self.stop_rows.extend_from_slice(&scalars.stop_rows);
            self.stop_index
                .insert(node as u32, (lo, self.stop_rows.len() as u32));
        } else if replace && self.stop_index.remove(&(node as u32)).is_some() {
            // A release: the replacement holds no stop row.
            let after = self.held - stop_index_bytes(self.stop_index.len() + 1)
                + stop_index_bytes(self.stop_index.len());
            hold(after, after);
            self.held = after;
        }
        // A new record chunk when the last is full: the first doubles in
        // place up to RECORD_CHUNK; and the per-node index doubles.
        let full = self.records.last().is_none_or(|c| c.len() == c.capacity());
        let (chunk, in_place) = if full {
            next_block(&self.records, 0, 1, RECORD_CHUNK)
        } else {
            (0, false)
        };
        let by_node = if self.by_node.len() <= node {
            grown(node, self.by_node.capacity()).max(node + 1)
        } else {
            self.by_node.capacity()
        };
        if (!replace && full) || by_node != self.by_node.capacity() {
            let old_chunk = if in_place {
                self.records[0].capacity()
            } else {
                0
            };
            let old_index = self.by_node.capacity();
            let after = self.held + block::<Record>(chunk) - block::<Record>(old_chunk)
                + block::<u32>(by_node)
                - block::<u32>(old_index);
            let copied = block::<Record>(old_chunk)
                + if by_node != old_index {
                    block::<u32>(old_index)
                } else {
                    0
                };
            if !hold(after + copied, after) {
                self.discard();
                return Finish::Refused;
            }
            self.held = after;
            if full {
                if in_place {
                    let only = &mut self.records[0];
                    only.reserve_exact(chunk - only.len());
                } else {
                    self.records.push(Vec::with_capacity(chunk));
                }
            }
            self.by_node.reserve_exact(by_node - self.by_node.len());
        }
        let index = |n: usize| n as u32;
        let record = Record {
            at,
            runs: (
                index(self.runs.len().saturating_sub(1)),
                index(self.open),
                index(runs_at),
            ),
            code: (
                index(self.starts.len().saturating_sub(1)),
                index(self.code_open),
                index(code_at),
            ),
            bad: scalars.bad,
            bad_rule: scalars.bad_rule,
            self_bad: scalars.self_bad,
            cut: scalars.cut,
            stops: scalars.stops,
            bytes: scalars.bytes,
        };
        if scalars.stops {
            let id = node as u32;
            self.stopped = Some(
                self.stopped
                    .map_or((id, id), |(lo, hi)| (lo.min(id), hi.max(id))),
            );
        }
        if replace {
            let index = self.by_node[node] as usize;
            self.records[index / RECORD_CHUNK][index % RECORD_CHUNK] = record;
            return Finish::Stored;
        }
        if self.by_node.len() <= node {
            self.by_node.resize(node + 1, u32::MAX);
        }
        self.by_node[node] = index(self.count);
        if let Some(chunk) = self.records.last_mut() {
            chunk.push(record);
        }
        self.count += 1;
        Finish::Stored
    }
    fn view(&self, record: &Record) -> BodyRef<'_> {
        let slice = |(block, lo, hi): (u32, u32, u32)| (block as usize, lo as usize..hi as usize);
        let (runs, owned) = slice(record.runs);
        let (code, range) = slice(record.code);
        let empty = owned.is_empty();
        let no_code = range.is_empty();
        BodyRef {
            owners: if empty { &[] } else { &self.runs[runs][owned] },
            starts: if no_code {
                &[]
            } else {
                &self.starts[code][range.clone()]
            },
            flags: if no_code {
                &[]
            } else {
                &self.flags[code][range]
            },
            strong: None,
            bad: record.bad,
            bad_rule: record.bad_rule,
            self_bad: record.self_bad,
            cut: record.cut,
            bytes: record.bytes,
        }
    }
    /// The record at `index`, in its chunk: the first chunk holds up to
    /// RECORD_CHUNK records, as every later one does.
    fn record(&self, index: usize) -> &Record {
        &self.records[index / RECORD_CHUNK][index % RECORD_CHUNK]
    }
    /// The node ids that can hold a marked body, in order.
    pub fn stopped_ids(&self) -> std::ops::Range<usize> {
        self.stopped
            .map_or(0..0, |(lo, hi)| lo as usize..hi as usize + 1)
    }
    /// X86-H9: the addresses of node `node`'s stop rows, in address order:
    /// the rows of its body whose flags hold the tail-stop mark.
    pub fn stop_rows(&self, node: usize) -> &[u32] {
        self.stop_index
            .get(&(node as u32))
            .map_or(&[], |&(lo, hi)| &self.stop_rows[lo as usize..hi as usize])
    }
    /// Whether node `node`'s body holds a tail stop that can lose its
    /// boundary (one at a start with a root proposal).
    pub fn stops(&self, node: usize) -> bool {
        self.by_node
            .get(node)
            .is_some_and(|&index| index != u32::MAX && self.record(index as usize).stops)
    }
    /// Node `node`'s body, once walked.
    pub fn get(&self, node: usize) -> Option<BodyRef<'_>> {
        let &index = self.by_node.get(node)?;
        (index != u32::MAX).then(|| self.view(self.record(index as usize)))
    }
    /// Every body's start and view, in walk order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, BodyRef<'_>)> {
        self.records.iter().flatten().map(|r| (r.at, self.view(r)))
    }
    /// The owned copies the frozen validation readers take.
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    pub fn to_map(&self) -> BTreeMap<u32, Body> {
        self.iter()
            .map(|(at, b)| {
                let strong: Vec<_> = b.strong().collect();
                let body = Body {
                    owners: b.owners.to_vec(),
                    code: Instructions {
                        starts: b.starts.to_vec(),
                        flags: b.flags.to_vec(),
                    },
                    strong: Instructions {
                        starts: strong.iter().map(|s| s.0).collect(),
                        flags: strong.iter().map(|s| s.1).collect(),
                    },
                    bad: b.bad,
                    bad_rule: b.bad_rule,
                    self_bad: b.self_bad,
                    cut: b.cut,
                    bytes: b.bytes,
                };
                (at, body)
            })
            .collect()
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod tests {
    use super::*;
    /// C1b part 2, C1c lever 3: the arena's count is its blocks and chunks
    /// by capacity, with a block slack each, read from the blocks
    /// themselves; while the only block of a kind doubles, its old block
    /// is counted too; a new block copies nothing. Bodies stay whole and
    /// equal to what was stored.
    #[test]
    fn the_body_charge_is_its_blocks_and_its_copies() {
        let mut bodies = Bodies::default();
        let mut growths = (0, 0);
        let mut stored = Vec::new();
        for node in 0..20_000usize {
            bodies.begin();
            // Bodies of a few to a few thousand runs and instructions, so
            // blocks fill and open runs move.
            let n = if node % 997 == 0 {
                60_000
            } else {
                node % 7 + 1
            };
            let mut runs = Vec::new();
            for i in 0..n as u32 {
                let at = ((node as u32) << 12) | (i * 2);
                let before = bodies.held;
                let mut asked = None;
                assert!(
                    bodies.cover(at, at + 1, false, i % 2 == 0, |during, after| {
                        asked = Some((during, after));
                        true
                    })
                );
                runs.push(at);
                if let Some((during, after)) = asked {
                    assert_eq!(after, bodies.held());
                    assert_eq!(bodies.held_count(), after);
                    growths.0 += usize::from(during > after);
                    growths.1 += usize::from(during == after && after > before);
                } else {
                    assert_eq!(bodies.held(), before);
                }
            }
            let mut asked = None;
            assert!(bodies.room(n, |during, after| {
                asked = Some((during, after));
                true
            }));
            if let Some((during, after)) = asked {
                assert_eq!(after, bodies.held());
                assert!(during >= after);
            }
            for i in 0..n as u32 {
                bodies.push_reserved(((node as u32) << 12) | (i * 2), 0x11);
            }
            let finished = bodies.finish(
                node,
                node as u32,
                Scalars::default(),
                u32::MAX as usize,
                |during, after| {
                    assert!(during >= after);
                    true
                },
            );
            assert_eq!(finished, Finish::Stored);
            assert_eq!(bodies.held(), bodies.held_count());
            stored.push((node, runs));
        }
        assert!(growths.0 > 5, "{growths:?} in-place doublings");
        assert!(growths.1 > 1, "{growths:?} new blocks");
        assert!(bodies.runs.len() > 1 && bodies.starts.len() > 1);
        for (node, runs) in stored.iter().step_by(37) {
            let body = bodies.get(*node).expect("stored");
            let lows: Vec<_> = body.owners.iter().map(|r| r.lo).collect();
            assert_eq!(&lows, runs, "node {node}");
            assert_eq!(body.starts, &runs[..], "node {node}");
            assert!(body.flags.iter().all(|&f| f == 0x11));
        }
        assert_eq!(bodies.iter().count(), 20_000);
        assert!(bodies.held() >= bodies.retained_bytes());
    }
    /// X86-H9: a marked body's stop rows are kept by address and counted:
    /// the count equals the blocks after a first body, a second, and a
    /// replacement with stops and one without (a release).
    #[test]
    fn stop_rows_are_counted_and_replaced() {
        let mut bodies = Bodies::default();
        let free = |during: u64, after: u64| during >= after;
        let walk = |bodies: &mut Bodies, node: usize, base: u32, stops: Vec<u32>, again: bool| {
            bodies.begin();
            assert!(bodies.cover(base, base + 8, false, false, free));
            assert!(bodies.room(4, free));
            for i in 0..4 {
                bodies.push_reserved(base + 2 * i, 0x12);
            }
            let scalars = Scalars {
                stops: !stops.is_empty(),
                stop_rows: stops,
                ..Scalars::default()
            };
            let finished = if again {
                bodies.finish_again(node, base, scalars, u32::MAX as usize, free)
            } else {
                bodies.finish(node, base, scalars, u32::MAX as usize, free)
            };
            assert_eq!(finished, Finish::Stored);
            assert_eq!(bodies.held(), bodies.held_count());
        };
        walk(&mut bodies, 0, 0x1000, vec![0x1002], false);
        walk(&mut bodies, 1, 0x2000, vec![0x2000, 0x2006], false);
        assert_eq!(bodies.stop_rows(0), &[0x1002]);
        assert_eq!(bodies.stop_rows(1), &[0x2000, 0x2006]);
        walk(&mut bodies, 0, 0x1000, vec![0x1004], true);
        assert_eq!(bodies.stop_rows(0), &[0x1004]);
        let before = bodies.held_count();
        walk(&mut bodies, 1, 0x2000, Vec::new(), true);
        assert!(bodies.stop_rows(1).is_empty());
        assert!(bodies.held_count() < before, "the index entry is released");
        assert_eq!(bodies.stop_rows(0), &[0x1004]);
    }
    /// C1c lever 3: a discarded body leaves no rows, even after its runs
    /// moved to a new block.
    #[test]
    fn a_discarded_body_leaves_no_rows() {
        let mut bodies = Bodies::default();
        let free = |_, _| true;
        bodies.begin();
        for i in 0..(RUN_BLOCK as u32 + 10) {
            assert!(bodies.cover(i * 4, i * 4 + 1, false, false, free));
        }
        assert!(bodies.room(5, free));
        bodies.push_reserved(0, 0x11);
        bodies.discard();
        assert!(bodies.runs.iter().all(Vec::is_empty));
        assert!(bodies.starts.iter().all(Vec::is_empty));
        bodies.begin();
        assert!(bodies.cover(7, 8, false, false, free));
        assert!(bodies.room(1, free));
        bodies.push_reserved(7, 0x11);
        let finished = bodies.finish(3, 7, Scalars::default(), u32::MAX as usize, free);
        assert_eq!(finished, Finish::Stored);
        let body = bodies.get(3).expect("stored");
        assert_eq!((body.owners.len(), body.starts), (1, &[7][..]));
    }
}
