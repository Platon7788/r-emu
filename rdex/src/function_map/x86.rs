//! PE32 discovery: direct-call proposals, immutable rounds and union owners.
//!
//! Storage is linear in present code, charged decodes, relocations and
//! proposals. Owner intervals and compressed instruction runs replace the
//! laboratory's diagnostic per-byte maps. No file count reserves memory.

use std::cell::{Cell, RefCell};
#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
use std::collections::VecDeque;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::time::{Duration, Instant};

// Mutation probes exist only in the lab's unit-test build. Cargo records
// option_env in dep-info, so selecting another probe rebuilds the tests.
macro_rules! s3p2_probe {
    ($name:literal) => {{
        #[cfg(all(test, rdex_x86_lab))]
        {
            option_env!("RDEX_S3P2_PROBE") == Some($name)
        }
        #[cfg(not(all(test, rdex_x86_lab)))]
        {
            false
        }
    }};
}

/// Opt-in diagnostic clock; no instruction-level clock reads.
#[derive(Default)]
struct Profile {
    enabled: bool,
    walk: Duration,
    walk_sources: Duration,
    walk_r9: Duration,
    walk_work: [u64; 5],
    judge: Duration,
    build: Duration,
    select: Duration,
    source_refresh: [Duration; 2],
    source_materialize: Duration,
    refresh_work: [[u64; 3]; 3],
    /// Sub-phases named by `PARTS`, read only when enabled.
    parts: [Duration; PARTS.len()],
}
const PARTS: [&str; 19] = [
    "sync",
    "reason",
    "r4",
    "viable",
    "support1",
    "views",
    "support2",
    "best",
    "residue",
    "next",
    "order",
    "data",
    "w_tail",
    "w_store",
    "support_sync",
    "roots",
    "owned_all",
    "source_init",
    "source_output",
];
impl Profile {
    fn clock(&self) -> Option<Instant> {
        self.enabled.then(Instant::now)
    }
    /// Add the time since `clock` to part `name` and restart the clock.
    fn part(&mut self, name: &str, clock: &mut Option<Instant>) {
        if let Some(start) = clock {
            let now = Instant::now();
            if let Some(i) = PARTS.iter().position(|&p| p == name) {
                self.parts[i] += now - *start;
            }
            *start = now;
        }
    }
}

fn elapsed(clock: Option<Instant>) -> Duration {
    clock.map_or(Duration::ZERO, |clock| clock.elapsed())
}

#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
mod validation;
#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
use validation::Phase;

mod cache;
use cache::{AddressMap, Decoded, Facts, Offsets};
mod components;
mod fast;
use components::Components;

mod views;
use views::Views;

mod judgement;
use judgement::Judgement;

mod reg_switch;

mod support;
use support::Support;

mod r4;

mod nodes;
#[cfg(test)]
#[cfg(rdex_x86_lab)]
use nodes::NodeRows;
use nodes::Nodes;

mod bodies;
use bodies::Bodies;
mod levels;
mod relations;
mod source_rollback;
mod sources;
use relations::{Graph, Relations};
#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
fn retained_graph<'c, 'p>(graph: validation::CheckedGraph<'c, 'p>) -> Relations<'c, 'p> {
    graph.into_inner()
}
#[cfg(not(all(rdex_x86_lab, any(test, rdex_x86_validation))))]
fn retained_graph<'c, 'p>(graph: Relations<'c, 'p>) -> Relations<'c, 'p> {
    graph
}

use iced_x86::{
    ConstantOffsets, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};

use super::discovery::Budget;
use super::{Candidate, CandidateReason as Reason, Evidence};
use crate::cancel::{self, Checkpoint, Stride};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::{
    MAX_FUNCTION_DECODE_BYTES, MAX_SCOPE_RECORDS_PER_IMAGE, MAX_X86_JUMP_TABLE_ENTRIES,
    MAX_X86_PROMOTION_ROUNDS,
};
use crate::pe_image::PeImage;
use crate::pe_relocations::relocation_blocks;
use crate::pe_seh_x86::{self as seh, pointer};

#[derive(Clone, Default, PartialEq, Eq)]
struct Node {
    table: bool,
    accepted: bool,
    viable: bool,
    /// Lab x86_recall.rs:1768-1789 refreshes accepted non-table nodes from
    /// eligible evidence; :1987-1990 assigns the admissible proposal OR only
    /// when evidence exists. Otherwise retain the previous value (sticky).
    /// Owned proposals preserve their call status separately from support;
    /// cut or Guard CF rejected proposals are inadmissible. A raw call is
    /// not evidence.
    call: bool,
    reason: Option<Reason>,
    rule: Option<Rule>,
}
// C1c lever 4: a node is 16 bytes, its rule one byte.
const _: () = assert!(std::mem::size_of::<Node>() <= 16);

/// The rule that refused a candidate (C1c lever 4: a byte, not a string),
/// named in the output by [`name`](Self::name), the lab's spelling.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Rule {
    R1,
    R2,
    R3,
    R4,
    R5,
    R6a,
    R6b,
    R7,
    R8,
    R9,
    SupportDomain,
}
impl Rule {
    fn name(self) -> &'static str {
        match self {
            Self::R1 => "R1",
            Self::R2 => "R2",
            Self::R3 => "R3",
            Self::R4 => "R4",
            Self::R5 => "R5",
            Self::R6a => "R6(a)",
            Self::R6b => "R6(b)",
            Self::R7 => "R7",
            Self::R8 => "R8",
            Self::R9 => "R9",
            Self::SupportDomain => "support/domain",
        }
    }
}

/// An owned proposal: owner/target ids, source site and kind, inherited
/// call status and immutable admission flags. Cut proposals remain diagnostic
/// evidence; all 16 bytes and their adjacency are charged before allocation.
#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
struct Proposal {
    site: u32,
    source: OwnedSource,
    call_like: bool,
    guard: bool,
    owner_id: u32,
    target_id: u32,
    status: u8,
}
const PROPOSAL_CUT: u8 = 1;
const PROPOSAL_INVALID: u8 = 2;
const _: () = assert!(std::mem::size_of::<Proposal>() == 16);
#[derive(Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
enum OwnedSource {
    #[default]
    DirectCall,
    CodeImmediate,
    JumpThunkTarget,
}
// Phase 0 is an actual all-source publication; absence of publication is distinct.
const SOURCES_UNPUBLISHED: u8 = 4;
impl OwnedSource {
    fn evidence(self, site: u32) -> Evidence {
        match self {
            Self::DirectCall => Evidence::DirectCall { site },
            Self::CodeImmediate => Evidence::CodeImmediate { site },
            Self::JumpThunkTarget => Evidence::JumpThunkTarget { site },
        }
    }
}
impl Proposal {
    fn cut(&self) -> bool {
        self.status & PROPOSAL_CUT != 0
    }
    fn invalid(&self) -> bool {
        self.status & PROPOSAL_INVALID != 0
    }
    fn admissible(&self) -> bool {
        self.status == 0 && !self.guard
    }
    fn refusal(&self, nodes: &Nodes, consumed: &BTreeSet<u32>) -> Option<Reason> {
        if self.invalid() {
            Some(Reason::BodyInconsistent { at: self.site })
        } else if self.cut() {
            Some(Reason::NotJudged)
        } else if self.guard {
            Some(if consumed.contains(&self.site) {
                Reason::Data
            } else if !nodes.by_id(self.owner_id as usize).accepted {
                Reason::ProposerDemoted {
                    proposer: self.owner(nodes),
                }
            } else {
                Reason::NotInGuardTable
            })
        } else {
            None
        }
    }

    /// The owner's address.
    fn owner(&self, nodes: &Nodes) -> u32 {
        nodes.address(self.owner_id as usize)
    }
    /// The target's address.
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    fn target(&self, nodes: &Nodes) -> u32 {
        nodes.address(self.target_id as usize)
    }
}

/// Per-walk branch boundaries and R9 regions, represented as proposal ranges
/// rather than copies of every region's proposal ids. Sorted targets precede
/// violations at the same address, including targets found by a later arm.
enum R9Event {
    Target(u32),
    Violation { at: u32, begin: usize, end: usize },
}
/// One walk's journal. X86-NOCF-PERF: its two lists are the engine's,
/// reused from walk to walk (`walk_r9`) rather than allocated by each walk,
/// and each is charged by `room`, the capacity a list made empty for this
/// walk would have (doubling from empty, at least 4, `grown`): exactly what
/// the per-walk lists were charged. What a list holds beyond that room,
/// between walks or during one, is at most its `R9_*_RETAINED` entries, in
/// the constant term.
#[derive(Default)]
struct R9Events {
    targets: Vec<u32>,
    violations: Vec<(u32, usize, usize)>,
    /// This walk's charged capacities of `targets` and `violations`.
    room: [usize; 2],
}
/// The starts the trace keeps of each kind of cut, long walks and cut jump
/// tables: the count beside them is exact past this.
const TRACED_CUT_STARTS: usize = 64;
/// Entries the reused R9 lists keep between walks (X86-NOCF-PERF): 4 KiB
/// of targets and 6 KiB of violations; a longer walk's excess is freed when
/// it finishes.
const R9_TARGETS_RETAINED: usize = 1024;
const R9_VIOLATIONS_RETAINED: usize = 256;
const R9_RETAINED_BYTES: u64 = (R9_TARGETS_RETAINED * std::mem::size_of::<u32>()
    + R9_VIOLATIONS_RETAINED * std::mem::size_of::<(u32, usize, usize)>())
    as u64
    + 2 * LARGE_BLOCK_SLACK;
impl R9Events {
    /// Empty for a new walk: no event, nothing charged.
    fn begin(&mut self) {
        self.targets.clear();
        self.violations.clear();
        self.room = [0; 2];
    }
    /// After a walk: what is kept, at most the `R9_*_RETAINED` entries.
    fn end(&mut self) {
        self.begin();
        self.targets.shrink_to(R9_TARGETS_RETAINED);
        self.violations.shrink_to(R9_VIOLATIONS_RETAINED);
    }
    fn bytes(&self) -> u64 {
        exact_block(self.room[0], std::mem::size_of::<u32>())
            + exact_block(self.room[1], std::mem::size_of::<(u32, usize, usize)>())
    }
    fn push(&mut self, event: R9Event, work: &Work, pending: usize, geometry: usize) -> bool {
        let (list, len, unit) = match event {
            R9Event::Target(_) => (0, self.targets.len(), std::mem::size_of::<u32>()),
            R9Event::Violation { .. } => (
                1,
                self.violations.len(),
                std::mem::size_of::<(u32, usize, usize)>(),
            ),
        };
        let old = self.room[list];
        if len == old {
            let capacity = grown(len, old);
            let bytes = walk_bytes(pending, geometry) + self.bytes() - exact_block(old, unit)
                + exact_block(capacity, unit);
            if !work.grow(Held::Walk, bytes + exact_block(old, unit), bytes) {
                return false;
            }
            // A list kept from an earlier walk may hold the room already.
            match event {
                R9Event::Target(_) => self.targets.reserve_exact(capacity - len),
                R9Event::Violation { .. } => self.violations.reserve_exact(capacity - len),
            }
            self.room[list] = capacity;
        }
        match event {
            R9Event::Target(at) => self.targets.push(at),
            R9Event::Violation { at, begin, end } => self.violations.push((at, begin, end)),
        }
        true
    }
    fn finish(
        &mut self,
        proposals: &mut [Proposal],
        stride: &mut Stride<'_, '_>,
        memo: &mut sources::TailMemo,
        nodes: &Nodes,
    ) -> bool {
        // No boundary lookup is consumed without a violation. Keep the same
        // cancellation work even when no sorting or proposal edits are needed.
        if self.violations.is_empty() {
            for _ in &self.targets {
                if stride.tick() {
                    return false;
                }
            }
            return true;
        }
        self.targets.sort_unstable();
        self.violations.sort_unstable_by_key(|&(at, _, _)| at);
        let mut boundary = 0;
        let mut targets = self.targets.iter().peekable();
        for &(at, begin, end) in &self.violations {
            while targets.peek().is_some_and(|&&target| target <= at) {
                if stride.tick() {
                    return false;
                }
                boundary = *targets.next().unwrap();
            }
            if stride.tick() {
                return false;
            }
            for (offset, p) in proposals[begin..end].iter_mut().enumerate() {
                if stride.tick() {
                    return false;
                }
                if p.site >= boundary {
                    memo.lost(begin + offset, p, nodes);
                    p.status |= PROPOSAL_INVALID;
                }
            }
        }
        for _ in targets {
            if stride.tick() {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Copy)]
struct Run {
    lo: u32,
    hi: u32,
    tail: bool,
    weak: bool,
}

// Retained in an instruction row's spare flag bit; it changes no geometry.
const STOPPED_TAIL: u8 = 0x40;

/// Sorted instruction starts and flags. Parallel vectors use five bytes per
/// instruction; overlapping instruction runs cannot invalidate a binary search.
/// The validation readers' and the fixtures' shape (C1c lever 3: discovery
/// keeps instructions in the body arena and the index's pools).
#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
#[derive(Default, Clone)]
struct Instructions {
    starts: Vec<u32>,
    flags: Vec<u8>,
}
/// An owned body: the frozen validation readers' and the hand fixtures'
/// shape. Discovery itself keeps bodies in the `Bodies` arena.
#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
#[derive(Default, Clone)]
struct Body {
    owners: Vec<Run>,
    code: Instructions,
    strong: Instructions,
    bad: Option<u32>,
    bad_rule: Option<Rule>,
    self_bad: Option<u32>,
    cut: bool,
    bytes: u64,
}
#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
impl Body {
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    fn cover(&mut self, lo: u32, hi: u32, tail: bool, weak: bool) {
        if let Some(last) = self.owners.last_mut()
            && last.hi == lo
            && last.tail == tail
            && last.weak == weak
        {
            last.hi = hi;
        } else {
            self.owners.push(Run { lo, hi, tail, weak });
        }
    }
    fn entry(&self, target: u32, flag: u8, _checkpoint: &Checkpoint<'_>) -> bool {
        self.code
            .starts
            .binary_search(&target)
            .is_ok_and(|i| self.code.flags[i] & flag != 0)
    }
    /// The borrowed view the containment index reads: the fixture's own
    /// strong subset, as it was written.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    fn view(&self) -> bodies::BodyRef<'_> {
        bodies::BodyRef {
            owners: &self.owners,
            starts: &self.code.starts,
            flags: &self.code.flags,
            strong: Some((&self.strong.starts, &self.strong.flags)),
            bad: self.bad,
            bad_rule: self.bad_rule,
            self_bad: self.self_bad,
            cut: self.cut,
            bytes: self.bytes,
        }
    }
}

/// What the retained-bytes ceiling counts (C1 part 2), by kind: each a
/// current value in bytes, replaced at its charge points, never a running
/// total. Vec-backed structures are counted by their capacity, and grown
/// only after their charge was admitted; the rest by per-unit weights.
#[derive(Clone, Copy)]
enum Held {
    /// The decode cache: entry chunks and page records by capacity, each
    /// page's id list as a heap block and its index slot
    /// (`INDEX_SLOT_BYTES`).
    Decode,
    /// The body arena, by capacity: runs, instruction starts and flags, the
    /// 64-byte records and the per-node index.
    Bodies,
    /// The reused walk stack and geometry buffer, by capacity.
    Walk,
    /// Proposals by capacity, and `SUPPORT_EDGE_BYTES` per proposal.
    Proposals,
    /// The containment index of the last sync: rows by weight, chain heads
    /// by capacity. Replaced on every rebuild, zero once released.
    Relations,
    /// `SLOT_BYTES` per dispatch slot read, `JUMP_BYTES` per jump row, and
    /// the EH metadata and anchor caches (C1c part 3, `Engine::eh_bytes`).
    Dispatch,
    /// `NODE_BYTES` per node.
    Nodes,
    /// The relocation sites and their code bits, by capacity.
    Relocations,
    /// A full containment pass's DFS stacks, by capacity, while it runs
    /// (C1c part 3): a row per logical edge at most.
    Selection,
    /// The sparse components cache's plans, each counted when it is made
    /// (C1c part 3); their rows are counted per node.
    Components,
    /// Root source rows and the admitted initial exclusion intervals.
    Sources,
    /// Source publication saved while a judgement can still roll back.
    SourceRollback,
}
const HELD_KINDS: usize = 12;
// How every weight is derived (C1b part 2). A weight is an upper bound on
// what one unit holds at the worst instant, never an average, and is
// computed from the stored types' `size_of`:
// - a `Vec` grown by doubling holds at most twice its elements, and while
//   it grows its old buffer too: three times each element (`vec_unit`);
// - a std `BTreeMap` node has 11 slots, and every node but the root keeps at
//   least 5 elements (a split leaves 5 or 6 on each side, and nothing here
//   is ever removed from a tree). So a tree of n elements has at most
//   1 + (n - 1) / 5 nodes: its first element is charged a whole node, as
//   an internal one (the larger), each further one a fifth of it
//   (`btree_first`, `btree_more`);
// - a hashbrown table (`AddressMap`) of b buckets holds at most 7b/8
//   items, and while it grows, its old table and the new one of 2b: per
//   item, 24/7 of a slot and its control byte (`hash_unit`);
// - each heap block costs its size rounded up to its bucket, and a header
//   (`heap_block`); a buffer counted by capacity costs at most
//   `LARGE_BLOCK_SLACK` more.
// C1d part 2: a node's weight is phase-aware. What a node holds in every
// phase is summed, a list it keeps at twice its elements (`vec_kept`): the
// old block of a list's growth is live only while that list grows, and one
// list grows at a time, so the largest element of any kept list is charged
// once (`NODE_GROWTH`). What a node holds only in one phase (a pass's sets
// and lists, freed when it ends) is charged as the largest phase's, for no
// two phases are live at once (`NODE_PHASES`).
// The tests in `x86/tests.rs` (`weights`) check each against independent
// layout arithmetic and the structures' own capacities, and
// `tests/x86_counted_bytes.rs` against a counting allocator.

/// Bytes a `Vec` element holds at the worst instant: three copies.
const fn vec_unit(size: usize) -> u64 {
    3 * size as u64
}
/// Bytes an element of a kept `Vec` holds outside its own growth (C1d part
/// 2): a list grown by doubling, or resized to a length, has at most twice
/// its elements' room; while it grows its old block too, which a node's
/// weight charges once for all its lists (`NODE_GROWTH`).
const fn vec_kept(size: usize) -> u64 {
    2 * size as u64
}
/// The heap's cost for one block of `size` bytes: rounded up to 16 bytes up
/// to 512, to an eighth of the next power of two up to 16 KiB (twice the
/// low-fragmentation heap's own granularity), to a 4 KiB page above; and a
/// 16-byte header, 64 above 16 KiB.
const fn heap_block(size: usize) -> u64 {
    let size = if size == 0 { 1 } else { size };
    let (granularity, header) = if size <= 512 {
        (16, 16)
    } else if size <= 16 << 10 {
        (size.next_power_of_two() / 8, 16)
    } else {
        (4096, 64)
    };
    (size.next_multiple_of(granularity) + header) as u64
}
/// What a buffer counted by its capacity costs beyond it:
/// `heap_block(size) - size` for any size above 16 KiB, and more than it
/// for any size below.
const LARGE_BLOCK_SLACK: u64 = 4096 + 64;
/// A std B-tree internal node over `key`- and `value`-byte elements: its
/// parent pointer, index and length, 11 keys and 11 values, aligned to 8,
/// and 12 edges.
const fn btree_node(key: usize, value: usize) -> usize {
    (12 + 11 * key + 11 * value).next_multiple_of(8) + 12 * 8
}
/// A tree's first element: a whole node.
const fn btree_first(key: usize, value: usize) -> u64 {
    heap_block(btree_node(key, value))
}
/// A tree's further element: a fifth of a node.
const fn btree_more(key: usize, value: usize) -> u64 {
    btree_first(key, value).div_ceil(5)
}
/// A hash table item of `slot` bytes, at the worst instant, and a byte for
/// the two tables' 16-byte control groups, spread over the 28 items or more
/// of a table of 32 buckets or more (a smaller table is a constant of the
/// memory statement).
const fn hash_unit(slot: usize) -> u64 {
    (24 * (slot as u64 + 1)).div_ceil(7) + 1
}
/// The overhead of a small block whose contents are charged per element:
/// at most an eighth of them (counted in the element weights below) and
/// 16 bytes of rounding and 16 of header.
const SMALL_BLOCK_HEADER: u64 = 32;

/// A chain row: its `(owner, next)` row in the arena (C1b: the owner's
/// strong copy is charged with its record, where it is allocated).
const CHAIN_BYTES: u64 = std::mem::size_of::<(u32, u32)>() as u64;
/// A span in the levels: 12 bytes and a 4-byte prefix maximum, held twice
/// while a merge builds a level beside the old one. Its owner's range copy
/// is in the index's pools, counted by capacity (C1c lever 3).
const SPAN_BYTES: u64 =
    2 * (std::mem::size_of::<levels::Span>() + std::mem::size_of::<u32>()) as u64;
/// A decode page's index slot: a `(u32, usize)` item of the page index.
const INDEX_SLOT_BYTES: u64 = hash_unit(std::mem::size_of::<(u32, usize)>());
/// A proposal's support storage: a target in its owner's outgoing list and
/// an owner in its target's incoming list and call-only incoming list, and the same two in
/// a sync's staging lists, each a `usize` in a doubling `Vec`.
const SUPPORT_EDGE_BYTES: u64 =
    4 * vec_unit(std::mem::size_of::<usize>()) + vec_unit(std::mem::size_of::<u32>());
/// A dispatch slot read: its slot-cache item (`(u32, Option<u32>)`), its
/// consumed-slot mark in a `BTreeSet<u32>`, its data-slot journal entry
/// (`u32`) and its data interval (`(u32, u32)`, rebuilt beside the old).
const SLOT_BYTES: u64 = hash_unit(std::mem::size_of::<(u32, Option<u32>)>())
    + btree_more(4, 0)
    + vec_unit(4)
    + vec_unit(8);
/// A scope anchor: its `(table, instruction)` row in a doubling `Vec`, and
/// its table in the scan's referenced list, a doubling `Vec<u32>` (C1c part
/// 3), and in the scan's EH3 list, another (X86-NOCF-D2).
const SCOPE_ANCHOR_BYTES: u64 = vec_unit(8) + 2 * vec_unit(4);
/// One more element of a std B-tree of `key`- and `value`-byte elements:
/// a whole node for its first, a fifth of one after (C1c part 3).
const fn tree_element(first: bool, key: usize, value: usize) -> u64 {
    if first {
        btree_first(key, value)
    } else {
        btree_more(key, value)
    }
}
/// A vector of `n` items of `size` bytes, made at its length: its heap
/// block, nothing for an empty one.
const fn exact_block(n: usize, size: usize) -> u64 {
    if n == 0 { 0 } else { heap_block(n * size) }
}
/// What a list of at most `n` items of `size` bytes (2 or more), grown by
/// doubling from empty, holds at its worst instant (C1d): its last growth,
/// from a block of fewer than `n` items (at least 4) to one of twice that,
/// the old block and the new held together. At least what it then keeps.
const fn growing_block(n: usize, size: usize) -> u64 {
    if n == 0 {
        0
    } else {
        let n = if n < 4 { 4 } else { n };
        heap_block(n * size) + heap_block(2 * n * size)
    }
}
/// What PE0372's text holds at most while it is made (C1d2), for the
/// `(table, anchor rows, reason)` of each failed table it names: one table's
/// anchor set at a time, a `BTreeSet<u32>`; each table's line, a `String`
/// grown by doubling and kept until the message is made; and the message,
/// which quotes every line. A line is at most 48 bytes, 12 per anchor (ten
/// digits and a separator) and its reason; the message at most 256 bytes
/// beside its quoted lines.
fn failure_text_bytes(failing: &[(u32, usize, &str)]) -> u64 {
    let mut set = 0;
    let mut lines = 0;
    let mut quoted = 0;
    for &(_, rows, reason) in failing {
        if rows > 0 {
            set = u64::max(
                set,
                btree_first(4, 0) + (rows as u64 - 1) * btree_more(4, 0),
            );
        }
        let line = 48 + 12 * rows + reason.len();
        lines += growing_block(line, 1);
        quoted += line + 4;
    }
    set + lines + growing_block(256 + quoted, 1)
}
/// A jump row: its cache item (`(u32, Option<Jump>)`), its table in the
/// seen set and in the cut set, each a `BTreeSet<u32>`.
const JUMP_BYTES: u64 =
    hash_unit(std::mem::size_of::<(u32, Option<Jump>)>()) + 2 * btree_more(4, 0);
/// The largest of `values`.
const fn largest(values: &[u64]) -> u64 {
    let mut out = 0;
    let mut at = 0;
    while at < values.len() {
        if values[at] > out {
            out = values[at];
        }
        at += 1;
    }
    out
}
/// What a node holds in every phase (C1d part 2), beyond its body record
/// (in `Held::Bodies`): what each module keeps for it (each states its own
/// derivation), and here its first proposing site, its R3 row, its R4 link
/// (a hash item) and memo log entry in the decode cache, its places in the
/// containment index's three sets, and its place in the walk list a round
/// walks (the list the previous judgement made, kept through the round).
const NODE_KEPT: u64 = nodes::NODE_BYTES
    + support::NODE_BYTES
    + views::NODE_BYTES
    + judgement::NODE_BYTES
    + r4::NODE_BYTES
    + vec_kept(12)
    + vec_kept(4)
    + vec_kept(1)
    + vec_kept(std::mem::size_of::<Option<R3Row>>())
    + hash_unit(std::mem::size_of::<(u32, u32)>())
    + vec_kept(4)
    + 3 * btree_more(4, 0)
    + vec_kept(4);
/// The old block of the one kept list growing at a time (C1d part 2): the
/// largest element of a node's kept lists.
const NODE_GROWTH: u64 = largest(&[
    nodes::LARGEST_ELEMENT,
    support::LARGEST_ELEMENT,
    views::LARGEST_ELEMENT,
    judgement::LARGEST_ELEMENT,
    r4::LARGEST_ELEMENT,
    std::mem::size_of::<Option<R3Row>>() as u64,
]);
/// What one phase of a round holds for a node beside its kept state, freed
/// when the phase ends (C1d part 2); a list made in the phase at its worst
/// instant (`vec_unit`). The phases, in a round's order:
/// - `order`: the new ids merged into the address order;
/// - `reason`: the reason pass's list, the drained journal extended by the
///   dirty ids taken from support (its old block and its grown one), and
///   that taken list;
/// - `r4`: the drained journal with the linked ids (a usize list), then the
///   memo log taken with them; or the flagged rows or the ordered pass's
///   entries, each fewer;
/// - `viable`, `views`, `publish`: a drained journal;
/// - `support`: a support pass's own (`support::APPLY_BYTES`);
/// - `changes`: the views' relation changes being made;
/// - `sync`: the changes, and a rebuild's two candidate lists;
/// - `select`: the changes, and the larger of a full containment pass's
///   (`relations::SELECTION_NODE_BYTES`) and the sparse components cache's
///   (`components::NODE_BYTES`): the cache runs the full pass only once
///   its own scratch is freed;
/// - `after`: the changes and the selection's demotions, with a list the
///   graph is asked for (an owner's targets or a target's owners, as a set
///   and as a list), or with a support pass's own (the recheck);
/// - `next`: the next round's walk list being made;
/// - `rollback`: after a cut, the round's walks and the settled bodies, as
///   sets;
/// - `output`: once the rounds end, the output's candidate (a row and its
///   evidence's block) or accepted row, and its rule in the rules map and
///   that map's copy in the trace.
const NODE_PHASES: [(&str, u64); 14] = [
    ("order", nodes::ORDER_BYTES),
    (
        "reason",
        nodes::DRAINED_BYTES + 2 * vec_kept(4) + support::DIRTY_TAKEN_BYTES,
    ),
    (
        "r4",
        nodes::DRAINED_BYTES + vec_unit(std::mem::size_of::<usize>()) + vec_kept(4),
    ),
    ("viable", nodes::DRAINED_BYTES),
    ("views", nodes::DRAINED_BYTES),
    ("publish", nodes::DRAINED_BYTES),
    ("support", support::APPLY_BYTES),
    ("changes", views::CHANGES_BYTES),
    ("sync", views::CHANGED_BYTES + 2 * vec_unit(4)),
    (
        "select",
        views::CHANGED_BYTES + largest(&[relations::SELECTION_NODE_BYTES, components::NODE_BYTES]),
    ),
    (
        "after",
        views::CHANGED_BYTES
            + btree_more(4, 4)
            + largest(&[relations::ASKED_NODE_BYTES, support::APPLY_BYTES]),
    ),
    ("next", views::NEXT_BYTES),
    ("rollback", 2 * btree_more(4, 0)),
    (
        "output",
        vec_unit(std::mem::size_of::<Candidate>())
            + heap_block(3 * std::mem::size_of::<Evidence>())
            + 3 * vec_unit(std::mem::size_of::<(u32, Evidence)>())
            + 2 * btree_more(4, std::mem::size_of::<&str>()),
    ),
];
/// The largest phase's bytes per node.
const fn phase_bytes(phases: &[(&str, u64)]) -> u64 {
    let mut out = 0;
    let mut at = 0;
    while at < phases.len() {
        if phases[at].1 > out {
            out = phases[at].1;
        }
        at += 1;
    }
    out
}
/// A node's weight (C1d part 2): what it keeps, the one growing list's old
/// block, and its largest phase's.
const NODE_BYTES: u64 = NODE_KEPT + NODE_GROWTH + phase_bytes(&NODE_PHASES);

/// One path on a walk's stack: where it resumes; whether it is tail-owned,
/// weak (after a call), after a call, and strong at its entry; and
/// (X86-FINALLY) whether it was reached from an anchored SEH scope funclet,
/// on which a five-byte jump is not a tail call; and (X86-NOCF-D2 rule (b))
/// whether it was reached from an anchored C++ funclet. The last two flags
/// are never part of the visit state, as in the laboratory revisions.
/// X86-FINISH: the flags share one byte, so an entry is 8 bytes, as it was
/// before the funclet flag (the address and five `bool`s as a tuple are 12).
#[derive(Clone, Copy)]
struct PendingPath {
    at: u32,
    flags: u8,
}
const _: () = assert!(std::mem::size_of::<PendingPath>() == 8);
impl PendingPath {
    const TAIL: u8 = 1;
    const WEAK: u8 = 2;
    const AFTER_CALL: u8 = 4;
    const STRONG: u8 = 8;
    const FUNCLET: u8 = 16;
    const CXX: u8 = 32;
    fn new(
        at: u32,
        tail: bool,
        weak: bool,
        after_call: bool,
        strong: bool,
        funclet: bool,
        cxx: bool,
    ) -> Self {
        let flag = |on: bool, bit: u8| if on { bit } else { 0 };
        Self {
            at,
            flags: flag(tail, Self::TAIL)
                | flag(weak, Self::WEAK)
                | flag(after_call, Self::AFTER_CALL)
                | flag(strong, Self::STRONG)
                | flag(funclet, Self::FUNCLET)
                | flag(cxx, Self::CXX),
        }
    }
    /// (address, tail, weak, after-call, strong, SEH funclet, C++ funclet).
    fn parts(self) -> (u32, bool, bool, bool, bool, bool, bool) {
        let on = |bit: u8| self.flags & bit != 0;
        (
            self.at,
            on(Self::TAIL),
            on(Self::WEAK),
            on(Self::AFTER_CALL),
            on(Self::STRONG),
            on(Self::FUNCLET),
            on(Self::CXX),
        )
    }
}

/// What the walk stack, of `pending` entries' capacity, and the geometry
/// buffer, of `geometry` rows', hold (`Held::Walk`).
fn walk_bytes(pending: usize, geometry: usize) -> u64 {
    use std::mem::size_of;
    let buffers = u64::from(pending != 0) + u64::from(geometry != 0);
    (pending * size_of::<PendingPath>() + geometry * size_of::<(u32, u8)>()) as u64
        + buffers * LARGE_BLOCK_SLACK
}
/// What the proposals hold (`Held::Proposals`): the list by capacity with
/// its block slack, and each proposal's support storage.
fn proposal_bytes(capacity: usize, proposals: usize) -> u64 {
    (capacity * std::mem::size_of::<Proposal>()) as u64
        + u64::from(capacity != 0) * LARGE_BLOCK_SLACK
        + proposals as u64 * SUPPORT_EDGE_BYTES
}
/// Room on the walk stack for `n` more entries (C1 part 2): a stack without
/// it doubles, or grows to fit them, only when the ceiling admits what it
/// and the geometry buffer, of `geometry` rows' capacity, would then hold.
/// The walk's R9 journal is counted only when the stack grows
/// (X86-NOCF-PERF: asked at every instruction, the room is almost always
/// there, and the journal's block sizes are then never needed).
fn walk_room(
    work: &Work,
    pending: &mut Vec<PendingPath>,
    geometry: usize,
    n: usize,
    r9: &R9Events,
) -> bool {
    if pending.capacity() - pending.len() >= n {
        return true;
    }
    let capacity = (pending.capacity() * 2).max(pending.len() + n).max(16);
    let bytes = walk_bytes(capacity, geometry) + r9.bytes();
    let old = pending.capacity() * std::mem::size_of::<PendingPath>();
    if !work.grow(Held::Walk, bytes + old as u64, bytes) {
        return false;
    }
    pending.reserve_exact(capacity - pending.len());
    true
}

// C1c part 3, C1d, C1e2: the memory statement's constant term covers what
// it lists, at the instant they overlap: the export address table and its
// read buffer (at most 65,536 u32s each, two blocks), the count-only import
// walk's string page, the targets of one FuncInfo handed to a walk step,
// the chain arena's slack, the walk stack kept, the small tables, and (C1d
// part 2) the block slack of a node's lists, which its weight counts by
// element: at most 64 lists live at once (45 kept, the rest a phase's).
// X86-NOCF-PERF: and the R9 journal's lists kept between walks.
const _: () = assert!(
    crate::limits::X86_UNCOUNTED_BYTES
        >= (512 << 10)
            + 2 * LARGE_BLOCK_SLACK
            + (4 << 10)
            + LARGE_BLOCK_SLACK
            + (crate::limits::MAX_CXX_EH_STATES as u64 + crate::limits::MAX_CXX_EH_HANDLERS_TOTAL)
                * 4
            + LARGE_BLOCK_SLACK
            + (1 << 20)
            + (32 << 10)
            + (64 << 10)
            + 64 * LARGE_BLOCK_SLACK
            + R9_RETAINED_BYTES
);

/// The capacity a full vector of `len` grows to: double, at least 4.
fn grown(len: usize, capacity: usize) -> usize {
    if len < capacity {
        capacity
    } else {
        (capacity * 2).max(len + 1).max(4)
    }
}

/// Independent limits for repeated instruction work and relation-entry visits.
/// Values are calibrated from the measured maxima (the development rows,
/// times four; the dump corpus, times two since task X86-DUMP-BOUNDS) and
/// follow the image (`Work::for_basis`, `limits::x86_work_limit`: the
/// smallest of a constant, a share of the decode budget and a share of the
/// same formula over the code the decode-cache allowance admits for the
/// executable bytes the image backs). No shared decode charge is changed by
/// either guard.
#[cfg(test)]
#[cfg(rdex_x86_lab)]
type RoundSeam = fn(&mut Engine<'_, '_, '_>, Option<&mut Vec<u32>>);

#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
struct Work {
    instructions: Cell<u64>,
    relations: Cell<u64>,
    instruction_limit: u64,
    relation_limit: u64,
    cut: Cell<bool>,
    instruction_cut: Cell<bool>,
    relation_cut: Cell<bool>,
    entries_peak: Cell<u64>,
    entry_limit: u64,
    entry_cut: Cell<bool>,
    /// Stored owned proposals (review H1, r6b2): each is 16 bytes plus
    /// 16 bytes of support adjacency, one per call visit, so without its own
    /// bound they follow instruction work, not the image.
    proposal_limit: u64,
    proposal_cut: Cell<bool>,
    /// Dispatch slots read and cached (`table_slot_reads`): each holds a
    /// slot-cache entry, and a code pointer also a consumed-slot mark.
    slot_limit: u64,
    slot_cut: Cell<bool>,
    /// The decode-cache allowance (review M1, r6b2; C1 finding 2): entries
    /// and pages made at RVAs the image does not back (zero fill a section
    /// declares, a dump's pages not captured), in proportion to the
    /// executable bytes it does back. An entry at a backed RVA is not
    /// charged: there is at most one per backed byte. Entries and pages have
    /// separate cut flags (C1 finding 6).
    cache_entry_limit: usize,
    cache_page_limit: usize,
    unbacked_entries: Cell<usize>,
    unbacked_pages: Cell<usize>,
    cache_entry_cut: Cell<bool>,
    cache_page_cut: Cell<bool>,
    /// The executable bytes the image backs, which the allowance was set
    /// from.
    backed: Backed,
    /// The retained-bytes ceiling (C1 part 2): the bytes held now, by kind,
    /// their sum, its peak, and the absolute limit on the sum.
    held: [Cell<u64>; HELD_KINDS],
    held_total: Cell<u64>,
    held_peak: Cell<u64>,
    /// The sum's peak since the counted-bytes probe last read it (C1d part
    /// 3: the probe holds each interval's live peak to this one, not to the
    /// whole run's).
    held_since: Cell<u64>,
    /// Each kind's bytes when the sum peaked, for PE0370.
    held_at_peak: [Cell<u64>; HELD_KINDS],
    /// The counts are the peak's: `held_at_peak` is stale and unread.
    held_live: Cell<bool>,
    held_limit: u64,
    held_cut: Cell<bool>,
    /// The call's cancel, once a build watches it (`watch`).
    stopped: std::cell::OnceCell<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// The first invariant check that failed (review M3): a local cut in a
    /// release build, never a panic of the host.
    invariant: Cell<Option<&'static str>>,
    /// The caller's work scale ([`scaled`](Self::scaled)), one by default.
    scale: u64,
    /// Preserve the frozen S2 accounting fixtures while sources are ported.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    s2_sources: bool,
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    s3_shadow: bool,
    #[cfg(all(test, rdex_x86_lab))]
    cxx_scan_skip: Option<u32>,
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    cut_after_source_phase1: Option<usize>,
    /// Test-only: called with the round queue before the first round and
    /// with `None` after the last, so a hand-made state goes through the
    /// real round loop and its way out is read.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    round_seam: Option<RoundSeam>,
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    s3_shadow_rounds: Cell<usize>,
}
impl Work {
    fn new() -> Self {
        Self {
            instructions: Cell::new(0),
            relations: Cell::new(0),
            instruction_limit: crate::limits::MAX_X86_DISCOVERY_VISITS,
            relation_limit: crate::limits::MAX_X86_RELATION_VISITS,
            cut: Cell::new(false),
            instruction_cut: Cell::new(false),
            relation_cut: Cell::new(false),
            entries_peak: Cell::new(0),
            entry_limit: crate::limits::MAX_X86_RELATION_ENTRIES,
            entry_cut: Cell::new(false),
            proposal_limit: u64::MAX,
            proposal_cut: Cell::new(false),
            slot_limit: u64::MAX,
            slot_cut: Cell::new(false),
            cache_entry_limit: usize::MAX,
            cache_page_limit: usize::MAX,
            unbacked_entries: Cell::new(0),
            unbacked_pages: Cell::new(0),
            cache_entry_cut: Cell::new(false),
            cache_page_cut: Cell::new(false),
            backed: Backed::default(),
            held: Default::default(),
            held_total: Cell::new(0),
            held_peak: Cell::new(0),
            held_since: Cell::new(0),
            held_at_peak: Default::default(),
            held_live: Cell::new(true),
            held_limit: crate::limits::MAX_X86_RETAINED_BYTES,
            held_cut: Cell::new(false),
            stopped: std::cell::OnceCell::new(),
            invariant: Cell::new(None),
            scale: 1,
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            s2_sources: false,
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            s3_shadow: false,
            #[cfg(all(test, rdex_x86_lab))]
            cxx_scan_skip: None,
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            cut_after_source_phase1: None,
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            round_seam: None,
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            s3_shadow_rounds: Cell::new(0),
        }
    }
    /// Set what `kind` holds to `bytes` (C1 part 2), unless that would grow
    /// the counted sum past the ceiling: then a local cut, named in PE0370,
    /// and the old value stays, for the caller does not grow. A release is
    /// always taken, until the call is cancelled: then nothing is, and every
    /// answer is no (`watch`). A cancelled build has no use for room, and
    /// what it let go of may still be queued for the reaper, so the count
    /// stands as it was and no caller has a cancel to pass on.
    ///
    /// Constant time, touching only `kind` (C1b part 1): while the counts
    /// still are the peak's (`held_live`), the peak's breakdown is read
    /// from them; it is copied only when a release first leaves that state.
    fn hold(&self, kind: Held, bytes: u64) -> bool {
        if self
            .stopped
            .get()
            .is_some_and(|stopped| stopped.load(std::sync::atomic::Ordering::Relaxed))
        {
            return false;
        }
        let slot = &self.held[kind as usize];
        let now = slot.get();
        if bytes == now {
            return true;
        }
        let total = self.held_total.get() - now + bytes;
        if bytes > now {
            if total > self.held_limit {
                self.cut.set(true);
                self.held_cut.set(true);
                return false;
            }
        } else if self.held_live.get() {
            for (at_peak, now) in self.held_at_peak.iter().zip(&self.held) {
                at_peak.set(now.get());
            }
            self.held_live.set(false);
        }
        slot.set(bytes);
        self.held_total.set(total);
        if total > self.held_since.get() {
            self.held_since.set(total);
            if total > self.held_peak.get() {
                self.held_peak.set(total);
                self.held_live.set(true);
            }
        }
        true
    }
    /// Stop the counts at `checkpoint`'s cancel ([`hold`](Self::hold)). A
    /// call with no probe has none to stop at.
    fn watch(&self, checkpoint: &Checkpoint<'_>) {
        if checkpoint.has_probe() {
            let _ = self.stopped.set(checkpoint.stop_signal());
        }
    }
    /// A buffer of `kind` grows (C1b part 2): while it is copied, its old
    /// block and the new one are both held, `during`; then `after`. The
    /// ceiling and the peak see `during`; a refusal leaves the old value.
    fn grow(&self, kind: Held, during: u64, after: u64) -> bool {
        if !self.hold(kind, during) {
            return false;
        }
        self.hold(kind, after)
    }
    /// Each kind's bytes when the counted sum peaked.
    fn held_at_peak(&self) -> [u64; HELD_KINDS] {
        let at = if self.held_live.get() {
            &self.held
        } else {
            &self.held_at_peak
        };
        at.each_ref().map(Cell::get)
    }
    /// The production limits for `image`, whose decode budget is
    /// `byte_limit`: [`for_basis`](Self::for_basis) over the budget and the
    /// executable bytes the image backs, and the decode-cache allowance over
    /// those bytes. Task X86-BOUNDS-M2 (adversarial review C, Medium 2):
    /// each work bound also follows `limits::x86_held_basis`, the same
    /// formula over the code the allowance can admit for the backed bytes,
    /// so a file that declares far more code than it holds gets the work
    /// bounds of what it holds (`25X + 1,966,080` instruction visits for `X`
    /// backed bytes; the whole statement is at `x86_held_basis`). Task
    /// X86-DUMP-BOUNDS gave each term its own `k` (`limits::x86_work_limit`).
    /// The decode budget, shared with the laboratory, is unchanged.
    fn for_image(image: &PeImage, byte_limit: u64) -> Self {
        use crate::limits::{
            MAX_X86_UNBACKED_DECODE_ENTRIES, MAX_X86_UNBACKED_DECODE_PAGES,
            X86_DECODE_ENTRIES_PER_BACKED_BYTE, X86_DECODE_PAGES_PER_BACKED_PAGE,
        };
        let backed = Backed::of(image);
        let entries = backed
            .bytes
            .saturating_mul(X86_DECODE_ENTRIES_PER_BACKED_BYTE)
            .saturating_add(MAX_X86_UNBACKED_DECODE_ENTRIES);
        let pages = backed
            .bytes
            .div_ceil(256)
            .saturating_mul(X86_DECODE_PAGES_PER_BACKED_PAGE)
            .saturating_add(MAX_X86_UNBACKED_DECODE_PAGES);
        let held = Some(backed.bytes);
        Self {
            cache_entry_limit: usize::try_from(entries).unwrap_or(usize::MAX),
            cache_page_limit: usize::try_from(pages).unwrap_or(usize::MAX),
            backed,
            ..Self::for_basis(byte_limit, held)
        }
    }
    /// The limits for an image whose decode budget is `byte_limit` (review
    /// H1), over the budget alone: each constant, or `k * byte_limit` when
    /// that is smaller, so the work and the storage it retains follow the
    /// image, not a fixed per-image ceiling. See `limits::x86_relative_limit`.
    #[cfg(test)]
    fn for_budget(byte_limit: u64) -> Self {
        Self::for_basis(byte_limit, None)
    }
    /// Each work limit over the decode budget `byte_limit` and, when given,
    /// the `backed` executable bytes (`limits::x86_work_limit`): the
    /// smallest of its constant, its budget term and its held term.
    fn for_basis(byte_limit: u64, backed: Option<u64>) -> Self {
        use crate::limits::{
            MAX_X86_DISCOVERY_VISITS, MAX_X86_RELATION_ENTRIES, MAX_X86_RELATION_VISITS,
            X86_DISCOVERY_VISITS_PER_64_BUDGET_BYTES, X86_DISCOVERY_VISITS_PER_64_HELD_BYTES,
            X86_DISPATCH_SLOTS_PER_64_BUDGET_BYTES, X86_DISPATCH_SLOTS_PER_64_HELD_BYTES,
            X86_PROPOSALS_PER_64_BUDGET_BYTES, X86_PROPOSALS_PER_64_HELD_BYTES,
            X86_RELATION_ENTRIES_PER_64_BUDGET_BYTES, X86_RELATION_ENTRIES_PER_64_HELD_BYTES,
            X86_RELATION_VISITS_PER_64_BUDGET_BYTES, X86_RELATION_VISITS_PER_64_HELD_BYTES,
            x86_relative_limit, x86_work_limit,
        };
        let limit = |cap: u64, budget: u64, held: u64| match backed {
            Some(backed) => x86_work_limit(cap, budget, held, byte_limit, backed),
            None => x86_relative_limit(cap, budget, byte_limit),
        };
        Self {
            proposal_limit: limit(
                u64::MAX,
                X86_PROPOSALS_PER_64_BUDGET_BYTES,
                X86_PROPOSALS_PER_64_HELD_BYTES,
            ),
            slot_limit: limit(
                u64::MAX,
                X86_DISPATCH_SLOTS_PER_64_BUDGET_BYTES,
                X86_DISPATCH_SLOTS_PER_64_HELD_BYTES,
            ),
            instruction_limit: limit(
                MAX_X86_DISCOVERY_VISITS,
                X86_DISCOVERY_VISITS_PER_64_BUDGET_BYTES,
                X86_DISCOVERY_VISITS_PER_64_HELD_BYTES,
            ),
            relation_limit: limit(
                MAX_X86_RELATION_VISITS,
                X86_RELATION_VISITS_PER_64_BUDGET_BYTES,
                X86_RELATION_VISITS_PER_64_HELD_BYTES,
            ),
            entry_limit: limit(
                MAX_X86_RELATION_ENTRIES,
                X86_RELATION_ENTRIES_PER_64_BUDGET_BYTES,
                X86_RELATION_ENTRIES_PER_64_HELD_BYTES,
            ),
            ..Self::new()
        }
    }
    /// These limits at the caller's work scale (`limits::MAX_X86_WORK_SCALE`
    /// states the set): each work limit times `scale`, and through
    /// `Graph::scc_scale` the SCC allowance. The retained-bytes ceiling and
    /// the decode-cache allowance do not move: they bound memory, and a
    /// scaled run refuses at them by name. A scale of one changes nothing.
    fn scaled(mut self, scale: u32) -> Self {
        let scale = u64::from(scale.max(1));
        for limit in [
            &mut self.instruction_limit,
            &mut self.relation_limit,
            &mut self.entry_limit,
            &mut self.proposal_limit,
            &mut self.slot_limit,
        ] {
            *limit = limit.saturating_mul(scale);
        }
        self.scale = scale;
        self
    }
    /// Admit one more retained containment row: owner geometry, a chain
    /// row, a span or a conflict, what `MAX_X86_RELATION_ENTRIES` was
    /// calibrated on. `used` rows are already held. Support storage and the
    /// walk buffer are not charged here (review M3): they are bounded by the
    /// candidate cap, the proposals and the per-walk decode bound, and their
    /// ceilings are stated in `limits.rs`.
    fn entry(&self, used: usize) -> bool {
        if self.cut.get() {
            return false;
        }
        if used as u64 >= self.entry_limit {
            self.cut.set(true);
            self.entry_cut.set(true);
            return false;
        }
        self.entries_peak
            .set(self.entries_peak.get().max(used as u64 + 1));
        true
    }
    fn instruction(&self) -> bool {
        self.take(
            &self.instructions,
            self.instruction_limit,
            &self.instruction_cut,
        )
    }
    fn relation(&self) -> bool {
        self.take(&self.relations, self.relation_limit, &self.relation_cut)
    }
    fn take(&self, counter: &Cell<u64>, limit: u64, which: &Cell<bool>) -> bool {
        if self.cut.get() {
            return false;
        }
        if counter.get() >= limit {
            self.cut.set(true);
            which.set(true);
            return false;
        }
        counter.set(counter.get() + 1);
        true
    }
    /// An invariant check (review M3): `holds` in a debug build, else a
    /// panic; in a release build a broken invariant is a local cut, named
    /// in PE0370 and PE0115, and the run keeps its last complete judgement.
    /// Returns `holds`. The tests break any one `site` on purpose
    /// (`INJECT_INVARIANT`), which also silences its debug assertion.
    fn holds(&self, holds: bool, site: Invariant) -> bool {
        self.verdict(holds && !invariant_injected(site), site)
    }
    /// [`holds`](Self::holds) for a site whose test-only injection was
    /// already asked.
    fn verdict(&self, holds: bool, site: Invariant) -> bool {
        debug_assert!(
            holds || invariant_fired(),
            "x86 discovery invariant: {}",
            site.name()
        );
        if !holds {
            self.cut.set(true);
            if self.invariant.get().is_none() {
                self.invariant.set(Some(site.name()));
            }
        }
        holds
    }
    /// `value`, which the invariant `site` says is always present: `None`,
    /// as a named local cut ([`holds`](Self::holds)), when it is not.
    fn found<T>(&self, value: Option<T>, site: Invariant) -> Option<T> {
        if self.holds(value.is_some(), site) {
            value
        } else {
            None
        }
    }
    /// Admit a new decode entry at `at`, and a new page with it when
    /// `new_page`: at a backed RVA free of the allowance, else within it;
    /// and, when the cache grows for it, within the retained-bytes ceiling
    /// for `(during, after)`, what it holds while it grows and then. A
    /// refusal is a local cut, named by its own flag. Without a growth the
    /// cache holds what it held, so the ceiling is not asked (C1c part 1):
    /// asking would set `Held::Decode` to the value it already has.
    fn admit_entry(&self, at: u32, new_page: bool, bytes: Option<(u64, u64)>) -> bool {
        let unbacked = !self.backed.contains(at);
        if unbacked && self.unbacked_entries.get() >= self.cache_entry_limit {
            self.cut.set(true);
            self.cache_entry_cut.set(true);
            return false;
        }
        if unbacked && new_page && self.unbacked_pages.get() >= self.cache_page_limit {
            self.cut.set(true);
            self.cache_page_cut.set(true);
            return false;
        }
        if let Some((during, after)) = bytes
            && !self.grow(Held::Decode, during, after)
        {
            return false;
        }
        if unbacked {
            self.unbacked_entries.set(self.unbacked_entries.get() + 1);
            self.unbacked_pages
                .set(self.unbacked_pages.get() + usize::from(new_page));
        }
        true
    }
    /// Whether one more item fits beside the `held` already stored, under
    /// `limit`; a refusal is a local cut, recorded in `which`.
    fn admit(&self, held: u64, limit: u64, which: &Cell<bool>) -> bool {
        if self.cut.get() {
            return false;
        }
        if held >= limit {
            self.cut.set(true);
            which.set(true);
            return false;
        }
        true
    }
}

/// The invariant checks discovery makes in every build (review M3; C1
/// findings 1 and 5). None can fail on any input; each would mean a bug, and
/// a release build meets it as a named local cut (`Work::holds`), never a
/// panic of the host. Each site has its own test-only injection point.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Invariant {
    /// The metadata scan fixes the EH4 targets before any round.
    Eh4Fixed,
    /// A walk's proposals are indexed by support only after it finishes.
    ProposalsAfterWalk,
    /// A node's body is walked at most once.
    BodyOnce,
    /// A body's arena positions fit the record's 32-bit indexes.
    ArenaIndex,
    /// Every walked start (a table root or a proposal target) is a node.
    WalkedStartIsNode,
    /// A complete dispatch prefix's slots stay in the slot cache.
    DispatchReplay,
    /// Proposals are append-only, so support's indexed prefix is there.
    ProposalsAppendOnly,
    /// A node neither dirty nor edited has a cached local judgement.
    LocalJudgement,
    /// A node's table bit is fixed at admission: the three view refreshes.
    TableBitsRoundStart,
    TableBitsSelection,
    TableBitsNext,
    /// Dispatch slots only accumulate, so the data marks only grow.
    DataMarksGrow,
    /// A containment candidate owner was chosen for having a body.
    OwnerHasBody,
    /// A strong start marked inside a new row, or before a new start, has
    /// a decode entry (only a start with one is marked).
    InnerStartEntry,
    OuterStartEntry,
    /// A conflict's owner was indexed before its conflicts were joined.
    IndexedOwner,
    /// An indexed owner's strong start was walked, so it has a decode
    /// entry: marking it makes none (C1b part 3).
    StrongStartEntry,
    /// A visited instruction has a decode page: the walk makes its entry
    /// before it visits it (C1d2: a missing page is this, not a cut).
    WalkStatePage,
    /// The IAT read's fill walk visits the slots its count walk counted:
    /// both walk one immutable image (C1e2 re-review P3-1: a difference
    /// is this, not a refusal of the file).
    IatFillWalk,
    RelocatedFillWalk,
    /// An accepted node has evidence to publish (task X86-REVIEWFIX,
    /// adversarial review Low 3): one without any is not dropped silently,
    /// it is this cut and a `NotJudged` candidate.
    AcceptedHasEvidence,
}
impl Invariant {
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    const ALL: [Self; 21] = [
        Self::Eh4Fixed,
        Self::ProposalsAfterWalk,
        Self::BodyOnce,
        Self::ArenaIndex,
        Self::WalkedStartIsNode,
        Self::DispatchReplay,
        Self::ProposalsAppendOnly,
        Self::LocalJudgement,
        Self::TableBitsRoundStart,
        Self::TableBitsSelection,
        Self::TableBitsNext,
        Self::DataMarksGrow,
        Self::OwnerHasBody,
        Self::InnerStartEntry,
        Self::OuterStartEntry,
        Self::IndexedOwner,
        Self::StrongStartEntry,
        Self::WalkStatePage,
        Self::IatFillWalk,
        Self::RelocatedFillWalk,
        Self::AcceptedHasEvidence,
    ];
    /// The name PE0370 gives the failed check.
    fn name(self) -> &'static str {
        match self {
            Self::Eh4Fixed => "EH4 targets are fixed before the rounds",
            Self::ProposalsAfterWalk => "a walk's proposals are published only after it finishes",
            Self::BodyOnce => "a body is walked once",
            Self::ArenaIndex => "a body's arena positions fit 32 bits",
            Self::WalkedStartIsNode => "every walked start is a node",
            Self::DispatchReplay => "a complete dispatch prefix's slots are cached",
            Self::ProposalsAppendOnly => "proposals are append-only",
            Self::LocalJudgement => "an unchanged node keeps its local judgement",
            Self::TableBitsRoundStart => "table bits are fixed at admission (round start)",
            Self::TableBitsSelection => "table bits are fixed at admission (before selection)",
            Self::TableBitsNext => "table bits are fixed at admission (next walks)",
            Self::DataMarksGrow => "published data marks only grow",
            Self::OwnerHasBody => "a containment owner has a body",
            Self::InnerStartEntry => "a strong start inside a new row has an entry",
            Self::OuterStartEntry => "a strong start before a new start has an entry",
            Self::IndexedOwner => "a conflict's owner is indexed",
            Self::StrongStartEntry => "a strong start has a decode entry",
            Self::WalkStatePage => "a visited instruction has a decode page",
            Self::IatFillWalk => "the IAT fill walk visits the counted slots",
            Self::RelocatedFillWalk => "the relocated exclusion fill visits the counted ranges",
            Self::AcceptedHasEvidence => "an accepted start has evidence",
        }
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
std::thread_local! {
    /// Test-only: break one invariant check, as a release build would meet
    /// a future bug, so the named cut is observed instead of the debug
    /// assertion: `(site, n)` lets the site's first `n` checks pass and
    /// breaks every later one.
    static INJECT_INVARIANT: Cell<Option<(Invariant, u32)>> = const { Cell::new(None) };
    /// An injected check has failed in this thread.
    static INVARIANT_FIRED: Cell<bool> = const { Cell::new(false) };
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn invariant_injected(site: Invariant) -> bool {
    match INJECT_INVARIANT.with(Cell::get) {
        Some((at, 0)) if at == site => {
            INVARIANT_FIRED.with(|fired| fired.set(true));
            true
        }
        Some((at, n)) if at == site => {
            INJECT_INVARIANT.with(|inject| inject.set(Some((at, n - 1))));
            false
        }
        _ => false,
    }
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn invariant_fired() -> bool {
    INVARIANT_FIRED.with(Cell::get)
}
#[cfg(not(all(test, rdex_x86_lab)))]
fn invariant_injected(_: Invariant) -> bool {
    false
}
#[cfg(not(all(test, rdex_x86_lab)))]
fn invariant_fired() -> bool {
    false
}

/// A counted-bytes probe: the bytes counted, their peak, and the bytes by
/// kind in `Held` order.
pub(super) type RoundProbe = fn(u64, u64, &[u64]);

std::thread_local! {
    /// The counted-bytes probe (C1c part 3): told, on the discovery
    /// thread, the bytes the ceiling counts and their peak since it was
    /// last told (C1d part 3), when discovery starts, once the relocation
    /// facts are made, once the metadata scan is done, and at every round
    /// boundary. A test seam only (`rdex/tests/x86_counted_bytes.rs`, which
    /// holds them against what a counting allocator sees live); `None`,
    /// the default, costs a load per boundary.
    static ROUND_PROBE: Cell<Option<RoundProbe>> = const { Cell::new(None) };
}
/// Set or clear this thread's counted-bytes probe.
pub(super) fn set_round_probe(probe: Option<RoundProbe>) {
    ROUND_PROBE.with(|slot| slot.set(probe));
}
/// Tell this thread's probe what `work` counts: the sum, its peak since the
/// probe was last told, and the sum by kind, in `Held` order.
fn round_probe(work: &Work) {
    if let Some(probe) = ROUND_PROBE.with(Cell::get) {
        let kinds = work.held.each_ref().map(Cell::get);
        probe(work.held_total.get(), work.held_since.get(), &kinds);
        work.held_since.set(work.held_total.get());
    }
}

/// The executable bytes `image` backs: the bytes its executable sections
/// hold, the file's raw data or a dump's captured pages, never the zero fill
/// a section declares past them (review M1), nor a relocation patch word a
/// moved image wrote over that fill (C1 finding 7). Ranges ascending and
/// disjoint, 8 bytes each: at most one per section and captured stretch.
#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
struct Backed {
    ranges: Vec<(u32, u32)>,
    /// The range the last query found: walks ask about neighbouring RVAs.
    hint: Cell<usize>,
    /// The backed bytes, X in the memory statement.
    bytes: u64,
}
impl Backed {
    fn of(image: &PeImage) -> Self {
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for section in image.sections() {
            if !image.is_code_rva(section.rva) {
                continue;
            }
            let span = section.rva as usize..section.end_rva() as usize;
            for (lo, hi) in image.image().held_ranges(span) {
                ranges.push((lo as u32, hi as u32));
            }
        }
        ranges.sort_unstable();
        let mut kept: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            match kept.last_mut() {
                Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
                _ => kept.push((lo, hi)),
            }
        }
        let bytes = kept.iter().map(|&(lo, hi)| u64::from(hi - lo)).sum();
        Self {
            ranges: kept,
            hint: Cell::new(0),
            bytes,
        }
    }
    fn contains(&self, at: u32) -> bool {
        if let Some(&(lo, hi)) = self.ranges.get(self.hint.get())
            && lo <= at
            && at < hi
        {
            return true;
        }
        let i = self.ranges.partition_point(|r| r.1 <= at);
        match self.ranges.get(i) {
            Some(&(lo, _)) if lo <= at => {
                self.hint.set(i);
                true
            }
            _ => false,
        }
    }
}

/// The image's HIGHLOW relocation sites (C1 part 2), built straight from
/// the relocation blocks: one bit per byte the image holds, and a sorted
/// list of the sites in zero fill (4 bytes each). It replaces a sorted site
/// vector and an ordered set, about 16 to 24 bytes per site; a site
/// answers exactly as it did there.
#[derive(Default)]
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
struct Sites {
    /// `(lo, hi, first word)` per stretch of held bytes, ascending and
    /// disjoint, touching pieces joined.
    stretches: Vec<(u32, u32, usize)>,
    words: Vec<u64>,
    /// Sites in no stretch, ascending and distinct.
    outside: Vec<u32>,
    count: u64,
}
impl Sites {
    /// What [`over`](Self::over) and [`fill`](Self::fill) make, counted
    /// first without making it (C1c part 3): the stretches and their bit
    /// words.
    fn layout(image: &PeImage, checkpoint: &Checkpoint<'_>) -> (usize, usize) {
        let (mut stretches, mut words) = (0usize, 0usize);
        let mut last: Option<(u32, u32)> = None;
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (at, bytes) in image.image().runs(0..image.image().len()) {
            if stride.tick() {
                break;
            }
            let (lo, hi) = (at as u32, (at + bytes.len()) as u32);
            last = match last {
                Some((first, end)) if end == lo => Some((first, hi)),
                Some((first, end)) => {
                    stretches += 1;
                    words += (end - first).div_ceil(64) as usize;
                    Some((lo, hi))
                }
                None => Some((lo, hi)),
            };
        }
        if let Some((first, end)) = last {
            stretches += 1;
            words += (end - first).div_ceil(64) as usize;
        }
        (stretches, words)
    }
    /// The stretches of `image`'s held bytes, with room for their bits
    /// counted but not yet made: [`fill`](Self::fill) makes it.
    fn over(image: &PeImage, checkpoint: &Checkpoint<'_>) -> Self {
        let mut stretches: Vec<(u32, u32, usize)> = Vec::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (at, bytes) in image.image().runs(0..image.image().len()) {
            if stride.tick() {
                break;
            }
            let (lo, hi) = (at as u32, (at + bytes.len()) as u32);
            match stretches.last_mut() {
                Some(last) if last.1 == lo => last.1 = hi,
                _ => stretches.push((lo, hi, 0)),
            }
        }
        let mut next = 0;
        for stretch in &mut stretches {
            stretch.2 = next;
            next += (stretch.1 - stretch.0).div_ceil(64) as usize;
        }
        Self {
            stretches,
            words: Vec::new(),
            outside: Vec::new(),
            count: 0,
        }
    }
    /// The words the bits take, before they are made.
    fn word_count(&self) -> usize {
        self.stretches.last().map_or(0, |&(lo, hi, first)| {
            first + (hi - lo).div_ceil(64) as usize
        })
    }
    /// Make the bits and set every HIGHLOW site of `blocks`.
    fn fill(
        &mut self,
        blocks: Vec<crate::pe_relocations::RelocationBlock>,
        stride: &mut Stride<'_, '_>,
    ) {
        self.words = vec![0; self.word_count()];
        'blocks: for block in blocks {
            for (kind, offset) in block.entries {
                if stride.tick() {
                    break 'blocks;
                }
                if kind == 3
                    && let Some(site) = block.page_rva.checked_add(u32::from(offset))
                {
                    self.insert(site);
                }
            }
        }
        // One row for each relocated site outside the code. A cancel leaves
        // them partial, and the cancel reaches the caller before they do.
        levels::sort_dedup_ids_under(&mut self.outside, stride.checkpoint());
        self.count += self.outside.len() as u64;
    }
    fn stretch(&self, site: u32) -> Option<&(u32, u32, usize)> {
        let i = self.stretches.partition_point(|s| s.1 <= site);
        self.stretches.get(i).filter(|s| s.0 <= site)
    }
    fn insert(&mut self, site: u32) {
        match self.stretch(site).copied() {
            Some((lo, _, first)) => {
                let n = (site - lo) as usize;
                let word = &mut self.words[first + n / 64];
                if *word & (1 << (n % 64)) == 0 {
                    *word |= 1 << (n % 64);
                    self.count += 1;
                }
            }
            None => self.outside.push(site),
        }
    }
    fn contains(&self, site: &u32) -> bool {
        match self.stretch(*site) {
            Some(&(lo, _, first)) => {
                let n = (site - lo) as usize;
                self.words[first + n / 64] & (1 << (n % 64)) != 0
            }
            None => self.outside.binary_search(site).is_ok(),
        }
    }
    fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// The lowest site at or above `from`: the sites in ascending order,
    /// one call each, with no copy of them.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    fn next_from(&self, from: u32) -> Option<u32> {
        self.next_from_checked(from, &mut || false)
    }
    fn next_from_checked(&self, from: u32, stop: &mut impl FnMut() -> bool) -> Option<u32> {
        if stop() {
            return None;
        }
        let mut held = None;
        let mut i = self.stretches.partition_point(|s| s.1 <= from);
        while let Some(&(lo, hi, first)) = self.stretches.get(i) {
            let n = from.saturating_sub(lo) as usize;
            let last = first + (hi - lo).div_ceil(64) as usize;
            let mut w = first + n / 64;
            let mut word = self.words[w] & (!0u64 << (n % 64));
            loop {
                if stop() {
                    return None;
                }
                if word != 0 {
                    held = Some(lo + ((w - first) * 64) as u32 + word.trailing_zeros());
                    break;
                }
                w += 1;
                if w == last {
                    break;
                }
                word = self.words[w];
            }
            if held.is_some() {
                break;
            }
            i += 1;
        }
        let outside = self
            .outside
            .get(self.outside.partition_point(|&s| s < from))
            .copied();
        match (held, outside) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
    /// The bytes it holds, from its capacities.
    fn bytes(&self) -> u64 {
        (self.stretches.capacity() * std::mem::size_of::<(u32, u32, usize)>()
            + self.words.capacity() * 8
            + self.outside.capacity() * 4) as u64
    }
}
/// What reading a `.reloc` of `size` declared bytes can hold at once, known
/// before it is read (C1c part 3): every entry is two of those bytes and
/// every block at least eight, so at most `size / 2` entries, each held in
/// its block's doubling list and, while the sites are filled, once more as
/// a site in zero fill; and `size / 8 + 1` blocks, each a row of the
/// doubling block list, its entry list's block and up to two notes.
fn relocation_read_bound(size: u32) -> u64 {
    let entries = u64::from(size / 2);
    let blocks = u64::from(size / 8) + 1;
    entries * (vec_unit(std::mem::size_of::<(u16, u16)>()) + vec_unit(4))
        + blocks
            * (vec_unit(std::mem::size_of::<crate::pe_relocations::RelocationBlock>())
                + SMALL_BLOCK_HEADER
                + 2 * vec_unit(std::mem::size_of::<crate::pe_load_note::LoadNote>()))
}
/// What the relocation sites and the code bits hold once filled
/// (`Held::Relocations`): their buffers by capacity, and a block slack for
/// each of the sites' three buffers and each run of bits (C1b part 2).
fn relocation_bytes(reloc: &Sites, bits: &Bits) -> u64 {
    reloc.bytes() + bits.bytes() + (3 + bits.runs.len() as u64) * LARGE_BLOCK_SLACK
}
impl seh::RelocationSites for Sites {
    fn contains(&self, site: &u32) -> bool {
        Sites::contains(self, site)
    }
}

/// Bits `n..n + count` of the bitset `words` (bit k of word w is bit
/// 64 w + k), `count` at most 64, as the low bits of a word; bits past the
/// last word read as clear (S3-V lever 2: a word read, never a bit loop).
#[inline]
fn bit_span(words: &[u64], n: usize, count: usize) -> u64 {
    debug_assert!(count <= 64, "a span of {count} bits");
    let (word, shift) = (n / 64, n % 64);
    let mut bits = words.get(word).copied().unwrap_or(0) >> shift;
    if shift != 0 {
        bits |= words.get(word + 1).copied().unwrap_or(0) << (64 - shift);
    }
    if count < 64 {
        bits & ((1u64 << count) - 1)
    } else {
        bits
    }
}

/// One live bit per present executable byte: the HIGHLOW site. Holes do not
/// allocate SizeOfImage bytes. The round decode memo is a stamp in the decode
/// cache, so no per-round clear of these words is needed.
#[cfg_attr(all(rdex_x86_lab, any(test, rdex_x86_validation)), derive(Clone))]
struct Bits {
    runs: Vec<(u32, u32, Vec<u64>)>,
}
impl Bits {
    /// The code runs, `(lo, hi)`, each at most 64 KiB, whose bits
    /// [`new`](Self::new) makes: one chunk per piece, so a large section
    /// cannot hide a long fill.
    fn chunks(image: &PeImage, checkpoint: &Checkpoint<'_>) -> Vec<(u32, u32)> {
        let mut chunks = Vec::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for section in image.sections() {
            if !image.is_code_rva(section.rva) {
                continue;
            }
            for (at, bytes) in image
                .image()
                .runs(section.rva as usize..section.end_rva() as usize)
            {
                if stride.tick() {
                    break;
                }
                for offset in (0..bytes.len()).step_by(64 * 1024) {
                    if stride.tick() {
                        break;
                    }
                    let len = (bytes.len() - offset).min(64 * 1024);
                    chunks.push(((at + offset) as u32, (at + offset + len) as u32));
                }
            }
        }
        chunks
    }
    /// What [`chunks`](Self::chunks) and [`new`](Self::new) make, counted
    /// first without making it (C1c part 3): the chunks and their words.
    fn layout(image: &PeImage, checkpoint: &Checkpoint<'_>) -> (usize, usize) {
        let (mut chunks, mut words) = (0usize, 0usize);
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for section in image.sections() {
            if !image.is_code_rva(section.rva) {
                continue;
            }
            for (_, bytes) in image
                .image()
                .runs(section.rva as usize..section.end_rva() as usize)
            {
                if stride.tick() {
                    return (chunks, words);
                }
                for offset in (0..bytes.len()).step_by(64 * 1024) {
                    let len = (bytes.len() - offset).min(64 * 1024);
                    chunks += 1;
                    words += len.div_ceil(64);
                }
            }
        }
        (chunks, words)
    }
    /// The bytes it holds, by capacity.
    fn bytes(&self) -> u64 {
        let words: usize = self.runs.iter().map(|r| r.2.capacity()).sum();
        (self.runs.capacity() * std::mem::size_of::<(u32, u32, Vec<u64>)>() + words * 8) as u64
    }
    fn new(chunks: Vec<(u32, u32)>) -> Self {
        let mut runs: Vec<_> = chunks
            .into_iter()
            .map(|(lo, hi)| (lo, hi, vec![0; (hi - lo).div_ceil(64) as usize]))
            .collect();
        runs.sort_unstable_by_key(|r| r.0);
        Self { runs }
    }
    /// One binary search, then a forward cursor even across sparse chunk edges.
    fn relocation_window(&self, lo: u32, hi: u32) -> u32 {
        let mut i = self.runs.partition_point(|r| r.1 <= lo);
        let mut mask = 0;
        for at in lo..hi {
            while self.runs.get(i).is_some_and(|r| r.1 <= at) {
                i += 1;
            }
            if let Some((start, _, words)) = self.runs.get(i)
                && *start <= at
            {
                let n = (at - start) as usize;
                if words[n / 64] & (1 << (n % 64)) != 0 {
                    mask |= 1 << (at - lo);
                }
            }
        }
        mask
    }
    /// The bits of `[lo, lo+64)`: bit k is the site `lo+k`. S3-V lever 2:
    /// each run's overlap is read a word at a time, not a bit at a time.
    fn window64(&self, lo: u32) -> u64 {
        let hi = lo.saturating_add(64);
        let mut i = self.runs.partition_point(|r| r.1 <= lo);
        let mut mask = 0u64;
        while let Some((start, end, words)) = self.runs.get(i)
            && *start < hi
        {
            let (from, to) = (lo.max(*start), hi.min(*end));
            if from < to {
                mask |=
                    bit_span(words, (from - start) as usize, (to - from) as usize) << (from - lo);
            }
            i += 1;
        }
        mask
    }
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    fn get(&self, at: u32) -> bool {
        let i = self.runs.partition_point(|run| run.1 <= at);
        self.runs.get(i).is_some_and(|(lo, _, words)| {
            at >= *lo && {
                let n = (at - lo) as usize;
                words[n / 64] & (1 << (n % 64)) != 0
            }
        })
    }
    fn set(&mut self, at: u32) {
        let i = self.runs.partition_point(|run| run.1 <= at);
        if let Some((lo, hi, words)) = self.runs.get_mut(i)
            && *lo <= at
            && at < *hi
        {
            let n = (at - *lo) as usize;
            words[n / 64] |= 1 << (n % 64);
        }
    }
}

/// Auxiliary decode stages, in `STAGES` order.
#[derive(Clone, Copy)]
enum Stage {
    Scan,
    TouchesFs,
    AnchoredMov,
    Following,
    R3,
    R4,
}
const STAGES: [&str; 6] = [
    "scan",
    "touches_fs",
    "anchored_mov",
    "following",
    "R3",
    "R4",
];
/// The stages that ran at least once, by name, as the trace reports them.
fn by_stage(
    counts: &[u64; STAGES.len()],
    visits: &[u64; STAGES.len()],
) -> BTreeMap<&'static str, u64> {
    STAGES
        .iter()
        .zip(counts.iter().zip(visits))
        .filter(|&(_, (_, &visits))| visits != 0)
        .map(|(&name, (&count, _))| (name, count))
        .collect()
}

/// A dispatch table read through one indirect jump: the length of its
/// code-pointer prefix, complete once a read stopped at a non-pointer slot,
/// an overflow or the 1024-entry allowance (never at a local cut). The
/// targets themselves are not copied per jump: every slot of a complete
/// prefix, and its terminating read, is held once in `Engine::tables`,
/// which a replay reads. 12 bytes per distinct indirect jump visited, and
/// `Copy`, so it cannot own heap storage.
#[derive(Clone, Copy)]
struct Jump {
    table: u32,
    /// Entries in the complete prefix; meaningful once `complete`. At most
    /// `MAX_X86_JUMP_TABLE_ENTRIES`.
    len: u16,
    /// X86-NOCF-D2a: the most entries this jump's own read takes: the
    /// proven bound of a register switch, else the whole allowance.
    /// X86-TABLE-ORDER (the revision nocf-k, which caches a table's read per
    /// table and reading dispatch's own cap): every read and replay of this
    /// jump takes this cap, whichever jump read the table first, so what a
    /// jump follows does not depend on the walk order.
    bound: u16,
    complete: bool,
    /// Complete with 1024 entries and a further code pointer: the table cut.
    cut_next: bool,
}
// Review H1: a jump entry is fixed-size and `Copy`, and needs no drop, so
// no field can own heap storage.
const _: () = assert!(std::mem::size_of::<Jump>() == 12);
const _: () = assert!(MAX_X86_JUMP_TABLE_ENTRIES <= u16::MAX as usize);
const _: () = assert!(!std::mem::needs_drop::<Jump>());
const fn copy<T: Copy>() {}
const _: () = copy::<Jump>();

/// Test-only counters, read by the fixtures through the round trace.
#[cfg(test)]
#[cfg(rdex_x86_lab)]
#[derive(Clone, Copy, Default)]
struct Probes {
    /// R4's measured stride units and its closed-form passes.
    r4: r4::Units,
    /// The largest capacity a walk's stack reached before it was released.
    walk_pending_peak: usize,
    /// Funclet targets handed to the next judgement, and pushed onto a walk
    /// stack.
    funclet_judged: u64,
    funclet_walked: u64,
    /// Decodes the fast decoder answered for an instruction with a memory
    /// operand.
    fast_memory: u64,
}
/// A proposal target's immutable R2/R3 inputs, by node id: its EH4 owner,
/// and once decoded, its decode entry and facts. Storage includes a chain
/// mark and is bounded by the candidate cap.
#[derive(Clone, Copy)]
struct R3Row {
    /// A chain's first proposal index plus one. Marked only after append, so
    /// the next chain has a distinct token without a separate seen collection.
    /// This field is charged by the per-node Option<R3Row> weight.
    chain: usize,
    eh4: Option<u32>,
    decode: Option<(u32, Facts)>,
}
/// Retained capacity of the reused walk stack between walks: 8 bytes per
/// entry, so at most 32 KiB is kept. A walk that grew the stack further
/// releases the excess when it finishes.
const WALK_PENDING_RETAINED: usize = 4096;
/// The longest walk geometry the stable sort orders (S3-V lever 6): the rows
/// its 4 KiB stack scratch holds (`core::slice::sort::stable`, which takes
/// the heap only for a longer slice).
const STACK_SORTED_ROWS: usize = 4096 / std::mem::size_of::<(u32, u8)>();

/// A stored image piece: its RVA range, its bytes and a decoder over them.
type Stretch<'a> = (usize, usize, &'a [u8], Decoder<'a>);

pub(super) struct Output {
    pub accepted: Vec<(u32, Evidence)>,
    pub candidates: Vec<Candidate>,
    pub diagnostics: Diagnostics,
    pub rules: BTreeMap<u32, &'static str>,
    pub usage: super::X86DiscoveryTrace,
}

struct Engine<'a, 'c, 'p> {
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    round_profile: validation::RoundProfile,
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    validation_enabled: bool,
    /// The shadow's own record of each proposal, by address (C1d part 3):
    /// the walk's start and the call's target, taken where they are met,
    /// never through the node ids, which `propose` checks against it; and
    /// the round it was made in (X86-REVERSE-KEY: the reference's reported
    /// refusal is the least by round, owner and position).
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    proposal_rvas: Vec<(u32, u32, usize)>,
    /// The start of the walk being made, for `proposal_rvas`.
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    walking: u32,
    relations: Option<Relations<'c, 'p>>,
    profile: Profile,
    /// The immutable PE and its readers-layer facts.
    image: &'a PeImage,
    /// Cancellation and deferred destruction shared by the entire map build.
    checkpoint: &'c Checkpoint<'p>,
    /// Polling stride for per-entry loops.
    stride: Stride<'c, 'p>,
    /// The oracle-shared charged-decode and candidate allowances.
    budget: &'a mut Budget,
    /// One provisional decision per table root or proposed target.
    nodes: Nodes,
    views: Views,
    decoded: Decoded,
    components: Components,
    support: Support,
    judgement: Judgement,
    /// R4 entry membership, charges and immutable verdicts.
    entries: r4::Entries,
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    probes: Probes,
    /// Reused walk stack: (address, tail, weak, after-call, strong). Its
    /// capacity kept between walks is at most `WALK_PENDING_RETAINED`.
    walk_pending: Vec<PendingPath>,
    /// Reused dense instruction geometry; duplicate path flags merge at publication.
    walk_geometry: Vec<(u32, u8)>,
    /// Reused R9 journal lists (X86-NOCF-PERF): beyond the room a walk
    /// charges, between walks or during one, each holds at most its
    /// `R9_*_RETAINED` entries, uncharged (the constant term).
    walk_r9: R9Events,
    /// Independently proved seed rows, retained before proposal admission.
    root_count: usize,
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    validation_residue: usize,
    /// Completed or locally cut walks, indexed by their root's node id.
    bodies: Bodies,
    /// Owned sources and their sites; storage is bounded by proposal admission.
    proposals: Vec<Proposal>,
    root_proposals: Vec<sources::Root>,
    /// Root eligibility changes only with consumed slots or C++ slot facts.
    roots_dirty: bool,
    cxx_slots: BTreeMap<u32, (u32, u32)>,
    /// What the walk-time tail-boundary check remembers within a round
    /// (review I1): root verdicts and per-target counts of the admissible
    /// proposals not yet indexed, so that stops cost linear relation work.
    tail_memo: RefCell<sources::TailMemo>,
    has_cf: bool,
    /// Lowest observed site for each owned source per node (`u32::MAX`: none);
    /// 12 bytes per node, bounded by the candidate cap.
    first_sites: Vec<[u32; 3]>,
    /// Owner acceptance at support1, support2 and output (low three bits),
    /// and active publication predicates for the four decision points.
    source_inputs: Vec<u8>,
    /// Last explicit publication per decision point, four bytes per node.
    /// Unchanged active predicates inherit the completed pass's global tick.
    source_stamps: Vec<sources::Publication>,
    source_ticks: [u8; 4],
    source_clock: u8,
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    source_reference: validation::s3::SourceReference,
    /// Only the proposal prefix present at a saved publication can contribute.
    source_prefix: [usize; 4],
    /// Per node id, its immutable R2/R3 inputs once proposed.
    r3: Vec<Option<R3Row>>,
    /// Validated HIGHLOW sites, including read-only metadata fields.
    reloc: Sites,
    /// Whether the image permits promotion in the I386 domain.
    has_reloc: bool,
    /// The retained-bytes ceiling refused the relocation read (C1d part 4):
    /// the directory was not read, not found absent. The cut is the cause
    /// (PE0370), so no `NoRelocations` is said.
    reloc_refused: bool,
    /// Only HIGHLOW bits over present executable bytes.
    bits: Bits,
    /// Immutable data intervals published at the preceding round boundary.
    data: Vec<(u32, u32)>,
    /// Advanced whenever `data` is republished; stamps cached data verdicts.
    data_generation: u32,
    /// Bytes `data` covers: they only grow (review L6).
    data_bytes: u64,
    /// All consumed dispatch slots, published as data between rounds.
    table_slots: BTreeSet<u32>,
    /// Slot-address cache shared by overlapping dispatch tables.
    tables: AddressMap<Option<u32>>,
    /// Per indirect-jump instruction: its dispatch table and that table's
    /// prefix length, so a later visit replays it through `tables` without
    /// re-reading the image. One fixed-size entry per distinct indirect
    /// jump visited, whatever its table's length.
    jumps: AddressMap<Option<Jump>>,
    /// The last stored image piece a decode read through: its RVA range and
    /// a decoder over exactly its bytes.
    stretch: Option<Stretch<'a>>,
    /// Distinct dispatch starts for diagnostics, not the slot cache key.
    tables_seen: BTreeSet<u32>,
    /// Actual immutable slot reads; a negative cache entry is a read too.
    table_slot_reads: u64,
    /// X86-BOUNDS-a: uncached reads of the slot after a complete
    /// 1,024-entry prefix ([`lookahead`](Self::lookahead)).
    table_lookahead_reads: u64,
    /// Lazily read typed IAT and delay-IAT intervals.
    iat: Option<Vec<(u32, u32)>>,
    /// EH4 table cache; never aliases a C++ registration-thunk key.
    scope: BTreeMap<u32, seh::ScopeRead>,
    /// One strict FuncInfo record list per metadata table, shared by both routes.
    cxx: BTreeMap<u32, Option<Vec<(u32, u32)>>>,
    /// C++ registration-thunk targets, separate from EH4 metadata tables.
    anchors: BTreeMap<u32, Vec<u32>>,
    /// Memo of the bounded registration-prologue FS:[0] scan.
    fs: BTreeMap<u32, bool>,
    /// Referenced EH4 targets and their first metadata owner.
    eh4: BTreeMap<u32, u32>,
    /// Strong walked EH4 funclets and their lowest registration owner.
    funclets: BTreeMap<u32, u32>,
    /// Shared C++/EH4 record visits, including failed EH4 record reads.
    scope_visits: u64,
    /// Promotion rounds attempted, including the final no-work witness.
    rounds: usize,
    /// Largest dispatch prefix read; censored when the table is cut.
    max_table: usize,
    /// Unique dispatch starts cut by the shared 1024-entry allowance.
    table_cuts: BTreeSet<u32>,
    /// The first starts of the walks cut at `MAX_FUNCTION_DECODE_BYTES`, for
    /// the trace.
    long_walk_starts: Vec<u32>,
    /// Last judgement counts for support, containment and recheck.
    demotions: [usize; 3],
    /// At most four lowest demotion RVAs for PE0374.
    demoted_examples: BTreeSet<u32>,
    /// Source SCCs resolved by the last containment pass.
    cycles: usize,
    /// Containers removed by the final support recheck.
    residue: usize,
    /// A shared global allowance stopped further discovery rounds.
    capped: bool,
    /// The promotion-round bound was reached without a witness.
    rounds_cut: bool,
    /// Library-only guards; last complete judgement survives a local cut.
    work: Rc<Work>,
    /// Scope records charged by pre-walk scans, split by route.
    scan_scope: [u64; 2],
    /// Referenced tables and anchored thunks sharing an RVA (not a cache key).
    cache_collisions: BTreeSet<u32>,
    /// Instructions which reference each EH4 table, for actionable refusals.
    /// `(table, instruction)` pairs, unsorted, one per instruction (C1c
    /// part 3): only a refused table's anchors are ever read, once, for its
    /// diagnostic.
    scope_anchors: Vec<(u32, u32)>,
    /// What the EH metadata and anchor caches hold, counted with the
    /// dispatch caches (C1c part 3): `scope`, `cxx`, `anchors`, `fs`,
    /// `eh4`, `funclets`, `cache_collisions`, `scope_anchors`, and the IAT
    /// intervals with their sorting scratch.
    eh_bytes: u64,
    /// Peak per-walk fresh decode bytes, in the lab accounting.
    peak_walk: u64,
    /// Peak validated EH4 records in a single table.
    peak_scope_table: u32,
    /// Peak shared SCC work consumption over containment judgements.
    scc_used: u64,
    /// Largest applied 32*(V+E+1) SCC allowance.
    scc_limit: u64,
    /// A shared SCC pass actually refused more work, not just a peak count.
    scc_cut: bool,
    /// A record read was refused at the shared scope allowance.
    scope_cut: bool,
    /// A fresh decoder request was refused at the shared byte allowance.
    decode_cut: bool,
    /// Peak interval/group storage, without expanded owner pairs.
    peak_relation_entries: usize,
    /// Newly charged bytes attributed to each auxiliary decoder, by `Stage`.
    auxiliary_bytes: [u64; STAGES.len()],
    /// Auxiliary instruction visits, including memo hits, by `Stage`.
    auxiliary_visits: [u64; STAGES.len()],
    /// Initial metadata-scan scope visits by valid/refused record category.
    scan_spending: BTreeMap<&'static str, u64>,
    /// Named degraded reads, local cuts and summary accounting.
    diagnostics: Diagnostics,
}

/// The reference decode: a fresh decoder over `SparseImage::get`'s window.
/// Validation compares every cached fact against it.
#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
fn decode(image: &PeImage, at: u32) -> Option<(Instruction, ConstantOffsets)> {
    if !image.is_code_rva(at) {
        return None;
    }
    let end = (at as usize).saturating_add(15).min(image.image().len());
    let bytes = image.image().get(at as usize..end)?;
    let mut decoder = Decoder::with_ip(
        32,
        &bytes,
        image.base().saturating_add(u64::from(at)),
        DecoderOptions::NONE,
    );
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then(|| (instruction, decoder.get_constant_offsets(&instruction)))
}
fn data(ranges: &[(u32, u32)], at: u32) -> bool {
    let i = ranges.partition_point(|r| r.0 <= at);
    i > 0 && at < ranges[i - 1].1
}

impl<'a> Engine<'a, '_, '_> {
    /// `decode` as facts, reading the bytes through the last stored piece
    /// when it holds the whole 15-byte window: exactly the borrowed slice
    /// `SparseImage::get` would lend. Any other window takes `get` itself.
    fn decode_facts(&mut self, at: u32) -> Facts {
        if !self.image.is_code_rva(at) {
            return Facts::invalid();
        }
        let sparse = self.image.image();
        let at_usize = at as usize;
        let end = at_usize.saturating_add(15).min(sparse.len());
        let base = self.image.base();
        let covered = |stretch: &Option<Stretch<'a>>| {
            stretch
                .as_ref()
                .is_some_and(|&(lo, hi, _, _)| lo <= at_usize && end <= hi)
        };
        if !covered(&self.stretch)
            && let Some((start, bytes)) = sparse
                .runs(at_usize..at_usize.saturating_add(1 << 16))
                .next()
            && start == at_usize
        {
            let decoder = Decoder::with_ip(
                32,
                bytes,
                base.saturating_add(start as u64),
                DecoderOptions::NONE,
            );
            self.stretch = Some((start, start + bytes.len(), bytes, decoder));
        }
        // The common unprefixed opcodes are answered from the window itself;
        // everything else is iced's.
        if covered(&self.stretch)
            && let Some((lo, _, bytes, _)) = self.stretch.as_ref()
            && let Some(parts) = fast::parts(
                &bytes[at_usize - lo..end - lo],
                base.saturating_add(u64::from(at)),
            )
        {
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            {
                self.probes.fast_memory +=
                    u64::from(parts.base || parts.index || parts.displacement_at.1 != 0);
            }
            return Facts::from_parts(&parts, base);
        }
        let i;
        let offsets;
        if covered(&self.stretch)
            && let Some((lo, _, _, decoder)) = self.stretch.as_mut()
            && decoder.set_position(at_usize - *lo).is_ok()
        {
            // One decoder per stored piece: an instruction is at most 15
            // bytes, so the piece past `end` cannot change the decode.
            decoder.set_ip(base.saturating_add(u64::from(at)));
            i = decoder.decode();
            offsets = decoder.get_constant_offsets(&i);
        } else {
            let Some(bytes) = sparse.get(at_usize..end) else {
                return Facts::invalid();
            };
            if let Some(parts) = fast::parts(&bytes, base.saturating_add(u64::from(at))) {
                #[cfg(test)]
                #[cfg(rdex_x86_lab)]
                {
                    self.probes.fast_memory +=
                        u64::from(parts.base || parts.index || parts.displacement_at.1 != 0);
                }
                return Facts::from_parts(&parts, base);
            }
            let mut decoder = Decoder::with_ip(
                32,
                &bytes,
                base.saturating_add(u64::from(at)),
                DecoderOptions::NONE,
            );
            i = decoder.decode();
            offsets = decoder.get_constant_offsets(&i);
        }
        if i.is_invalid() {
            Facts::invalid()
        } else {
            Facts::from_raw(i, offsets, base)
        }
    }
    fn instruction(&mut self, at: u32) -> Option<(Facts, Offsets)> {
        if !self.work.instruction() {
            return None;
        }
        let id = self.entry_id(at)?;
        self.charged(id, at)
    }
    /// The decode entry of `at`, made only within the decode-cache allowance
    /// (review M1, C1 finding 2): `None`, with a local named cut, when a new
    /// entry or page at an unbacked RVA would exceed it. An entry already
    /// held is always answered.
    #[inline]
    fn entry_id(&mut self, at: u32) -> Option<usize> {
        // X86-NOCF-PERF: the hint page's entry, inline; anything else (the
        // previous page, the index, a new entry and its admission) is the
        // out-of-line `try_id`, which would answer this case the same way.
        if let Some(id) = self.decoded.hinted_id(at) {
            return Some(id);
        }
        self.entry_id_slow(at)
    }
    #[inline(never)]
    fn entry_id_slow(&mut self, at: u32) -> Option<usize> {
        let work = &self.work;
        self.decoded
            .try_id(at, |new_page, bytes| work.admit_entry(at, new_page, bytes))
    }
    /// The memo/budget gate and the shared charge of one instruction whose
    /// work unit was already taken; `id` is the decode entry of `at`.
    #[inline]
    fn charged(&mut self, id: usize, at: u32) -> Option<(Facts, Offsets)> {
        // X86-NOCF-PERF: an entry decoded and memoised in this round is
        // answered inline, as below: no allowance test, no charge, the same
        // facts (and, in the validation build, the same shadow check).
        if let Some(facts) = self.decoded.memo_known(id) {
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            if self.validation_enabled {
                let raw = decode(self.image, at);
                assert_eq!(
                    facts.len(),
                    raw.map_or(0, |(i, _)| i.len()),
                    "shadow raw decode length {at:#x}"
                );
                let expected = raw.map_or_else(Facts::invalid, |(i, o)| {
                    Facts::from_raw(i, o, self.image.base())
                });
                assert_eq!(facts, expected, "cached decode facts {at:#x}");
            }
            return facts.result();
        }
        self.charged_slow(id, at)
    }
    #[inline(never)]
    fn charged_slow(&mut self, id: usize, at: u32) -> Option<(Facts, Offsets)> {
        let memo = self.decoded.memo(id);
        if !memo && self.budget.left < 15 {
            self.decode_cut = true;
            return None;
        }
        let facts = self.decoded.known(id).unwrap_or_else(|| {
            let facts = self.decode_facts(at);
            self.decoded.store(id, facts);
            facts
        });
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        if self.validation_enabled {
            let raw = decode(self.image, at);
            assert_eq!(
                facts.len(),
                raw.map_or(0, |(i, _)| i.len()),
                "shadow raw decode length {at:#x}"
            );
            let expected = raw.map_or_else(Facts::invalid, |(i, o)| {
                Facts::from_raw(i, o, self.image.base())
            });
            assert_eq!(facts, expected, "cached decode facts {at:#x}");
        }
        if !memo {
            self.budget.charge(if facts.len() == 0 {
                15
            } else {
                facts.len() as u64
            });
            self.decoded.set_memo(id);
        }
        facts.result()
    }
    /// `charged` for an entry whose facts are already in hand: the round
    /// memo test, the allowance refusal and the shared charge, unchanged.
    fn charged_known(&mut self, id: usize, facts: Facts) -> Option<(Facts, Offsets)> {
        let memo = self.decoded.memo(id);
        if !memo && self.budget.left < 15 {
            self.decode_cut = true;
            return None;
        }
        if !memo {
            self.budget.charge(if facts.len() == 0 {
                15
            } else {
                facts.len() as u64
            });
            self.decoded.set_memo(id);
        }
        facts.result()
    }
    /// Whether `at` lies in the published data intervals; its decode page
    /// must be the cache's hint (`decoded.id(at)` was the last lookup).
    fn in_data(&mut self, at: u32) -> bool {
        self.decoded.data_at(at, &self.data, self.data_generation)
    }
    /// R9: a relocation site in `[at-3, next)` other than the 4-byte
    /// immediate or displacement. Immutable facts, so computed once per entry.
    fn r9_bad(&mut self, id: usize, at: u32, next: u32, offsets: Offsets) -> bool {
        let flags = self.decoded.flags(id);
        if flags & cache::R9_KNOWN != 0 {
            return flags & cache::R9_BAD != 0;
        }
        let mut bad = false;
        let lo = at.saturating_sub(3);
        // The decode page of `at` is the hint: its bits answer a window
        // inside it; a window crossing a page edge asks the bitmap.
        let mask = match self.decoded.reloc_window(lo, next, &self.bits) {
            Some(mask) => mask,
            None => self.bits.relocation_window(lo, next),
        };
        // S3-V lever 2: only the window's sites are visited, lowest first.
        let mut sites = mask;
        while sites != 0 {
            let site = lo + sites.trailing_zeros();
            sites &= sites - 1;
            if !(site == at.saturating_add(offsets.immediate_offset() as u32)
                && offsets.immediate_size() == 4)
                && !(site == at.saturating_add(offsets.displacement_offset() as u32)
                    && offsets.displacement_size() == 4)
            {
                bad = true;
                break;
            }
        }
        self.decoded
            .set_flags(id, cache::R9_KNOWN | if bad { cache::R9_BAD } else { 0 });
        bad
    }
    /// The anchored-funclet reader's first gate: `push imm32` whose immediate
    /// is a relocation site. Immutable facts, so computed once per entry.
    fn anchor(&mut self, id: usize, at: u32, i: &Facts, offsets: Offsets) -> bool {
        let flags = self.decoded.flags(id);
        if flags & cache::ANCHOR_KNOWN != 0 {
            return flags & cache::ANCHOR != 0;
        }
        let yes = i.mnemonic() == Mnemonic::Push
            && offsets.immediate_size() == 4
            && self
                .reloc
                .contains(&at.saturating_add(offsets.immediate_offset() as u32));
        self.decoded.set_flags(
            id,
            cache::ANCHOR_KNOWN | if yes { cache::ANCHOR } else { 0 },
        );
        yes
    }
    /// X86-H9 (the laboratory revision `x86_recall_h9.rs`, `h9-pre`): before
    /// the first round, every relocation site that is the displacement of a
    /// `jmp dword [disp32 + index*4]` (FF 24 with a SIB of scale 4, no base
    /// and an index) whose first byte, three bytes before the site, lies in
    /// an executable section names a dispatch table, read as
    /// a walk's first read of it reads one ([`dispatch`](Self::dispatch)):
    /// its relocated slots naming code, at most `MAX_X86_JUMP_TABLE_ENTRIES`.
    /// Its slots are table slots from the first judgement, so a case label a
    /// relocated pointer proposes is refused as `Data` before any walk. On an
    /// image with no CF table nothing else refuses those roots, and each
    /// label's walk is as large as the switch's reach (X86-H9 attribution:
    /// 1,518 such walks, 6.96 MB walked, on a clang-cl SQLite build). Each
    /// slot read is held within the dispatch-slot bound and the
    /// retained-bytes ceiling, and each slot iteration to the relation-visit
    /// bound (X86-BOUNDS-M2), as the walk's read is: a refusal is the named
    /// local cut (PE0370), and no round runs after it. The walk's own reads
    /// of these tables later find every slot cached and published.
    /// X86-NOCF-D2a: the same pass reads the tables of register switches
    /// with a proven bound ([`read_reg_switch_early`](Self::read_reg_switch_early)).
    fn read_dispatch_tables(&mut self) {
        let mut from = 0u32;
        loop {
            let stride = &mut self.stride;
            let Some(site) = self.reloc.next_from_checked(from, &mut || stride.tick()) else {
                break;
            };
            if self.stride.tick() || self.work.cut.get() {
                break;
            }
            let Some(jmp) = site.checked_sub(3) else {
                match site.checked_add(1) {
                    Some(next) => {
                        from = next;
                        continue;
                    }
                    None => break,
                }
            };
            if self.image.is_code_rva(jmp)
                && let Some(op) = self.image.image().read_array::<3>(jmp as usize)
            {
                if op[0] == 0xff
                    && op[1] == 0x24
                    && op[2] >> 6 == 2
                    && op[2] & 7 == 5
                    && (op[2] >> 3) & 7 != 4
                    && let Some(table) = pointer(self.image, site)
                    && !self.read_table_early(table)
                {
                    break;
                }
                // X86-NOCF-D2a: the load of a register switch, `mov r32,
                // [idx*4+disp32]`, is an 8B whose displacement is the site.
                if op[0] == 0x8b && !self.read_reg_switch_early(site) {
                    break;
                }
            }
            let Some(next) = site.checked_add(1) else {
                break;
            };
            from = next;
        }
    }
    /// X86-NOCF-D2a (the revision's `nocf_reg_bounded` pre-read): a
    /// relocation site that is the displacement of `mov r32,[idx*4+T]`
    /// followed by `jmp r32` (FF E0+r), whose range check proves an entry
    /// count equal to the table's relocated code-pointer run
    /// ([`reg_switch`](Self::reg_switch)): its slots, exactly that many, are
    /// table slots from the first judgement, as those of an `FF 24` table.
    /// Without a proven count nothing is consumed. False when a bound or a
    /// cancel stopped it. Task X86-L1B-L3 (the X86-BOUNDS-M2 Low 1 class):
    /// one stride tick and one relation unit per publication, as
    /// [`read_table_early`](Self::read_table_early) charges, so a replay of a
    /// cached table (many switches naming one table) is work the
    /// relation-visit bound sees. A refused unit is the named local cut
    /// (PE0370), and no round runs after it.
    fn read_reg_switch_early(&mut self, site: u32) -> bool {
        let Some(load_at) = site.checked_sub(3) else {
            return true;
        };
        let Some(jmp_at) = load_at.checked_add(7) else {
            return true;
        };
        if !self.image.is_code_rva(load_at)
            || self
                .image
                .image()
                .read_array::<2>(jmp_at as usize)
                .is_none_or(|b| b[0] != 0xff || b[1] & 0xf8 != 0xe0)
        {
            return true;
        }
        let guard = match self.reg_switch(jmp_at) {
            Ok((Some(guard), _)) => guard,
            Ok((None, false)) => return true,
            Ok((None, true)) => {
                if let (Some(op), Some(jmp), Some(table)) = (
                    self.image.image().read_array::<3>(load_at as usize),
                    self.image.image().read_array::<2>(jmp_at as usize),
                    pointer(self.image, site),
                ) && op[0] == 0x8b
                    && op[1] & 0xc7 == 4
                    && op[2] >> 6 == 2
                    && op[2] & 7 == 5
                    && (op[2] >> 3) & 7 != 4
                    && (op[1] >> 3) & 7 == jmp[1] & 7
                {
                    self.mark_dispatch_run(table, table);
                }
                return true;
            }
            Err(()) => return false,
        };
        for n in 0..guard.bound {
            if self.stride.tick() || !self.work.relation() {
                return false;
            }
            // In range: `reg_switch` read every one of these slots.
            let slot = guard.table + 4 * n as u32;
            self.publish_slot(slot);
        }
        if guard.bound == MAX_X86_JUMP_TABLE_ENTRIES
            && let Some(from) = guard.table.checked_add(4 * guard.bound as u32)
        {
            self.mark_dispatch_run(guard.table, from);
        }
        true
    }
    /// A dispatch slot becomes a table slot, journaled for the next
    /// judgement, as a table's first read publishes one.
    fn publish_slot(&mut self, slot: u32) {
        if !s3p2_probe!("m9c") && self.table_slots.insert(slot) {
            self.roots_dirty = true;
            self.forget_tail_roots();
            self.judgement.data_slots.push(slot);
            if s3p2_probe!("m7b") {
                self.data.push((slot, slot.saturating_add(4)));
                self.data.sort_unstable();
                self.data_generation += 1;
            }
        }
    }
    /// X86-NOCF-D2a (the revision's `nocf_reg_bound`): the register switch
    /// `jmp r32` at `jmp_at` with the entry count its range check proves
    /// ([`reg_switch::guard`]), held to the table's own relocated
    /// code-pointer run: `Some` only when the first `bound` slots are each a
    /// relocated pointer into code. Each slot is read through the slot cache
    /// `tables`, within the dispatch-slot bound and the retained-bytes
    /// ceiling, as a table's read is. X86-BOUNDS-a: the guard search ticks
    /// the engine's stride once per decode. Task X86-L1B-L3: each slot
    /// iteration, a cached slot included, takes one stride tick and one
    /// relation unit, as [`dispatch`](Self::dispatch) charges. `Err` when
    /// the dispatch-slot bound, the retained-bytes ceiling or the
    /// relation-visit bound refused, or a cancel stopped it: a named local
    /// cut.
    // The second value distinguishes a guard refusal from a later slot
    // validation failure, without decoding or scanning the guard again.
    fn reg_switch(&mut self, jmp_at: u32) -> Result<(Option<reg_switch::Guard>, bool), ()> {
        let Some(guard) = reg_switch::guard(
            self.image,
            &self.reloc,
            jmp_at,
            MAX_X86_JUMP_TABLE_ENTRIES,
            &mut self.stride,
        )?
        else {
            return Ok((None, true));
        };
        for n in 0..guard.bound {
            if self.stride.tick() || !self.work.relation() {
                return Err(());
            }
            let Some(slot) = guard.table.checked_add(4 * n as u32) else {
                return Ok((None, false));
            };
            let target = match self.tables.get(&slot) {
                Some(&target) => target,
                None => {
                    if !self.work.admit(
                        self.table_slot_reads,
                        self.work.slot_limit,
                        &self.work.slot_cut,
                    ) || !self.hold_dispatch(1, 0)
                    {
                        return Err(());
                    }
                    self.table_slot_reads += 1;
                    let target = self
                        .reloc
                        .contains(&slot)
                        .then(|| pointer(self.image, slot).filter(|&at| self.image.is_code_rva(at)))
                        .flatten();
                    self.tables.insert(slot, target);
                    target
                }
            };
            if target.is_none() {
                return Ok((None, false));
            }
        }
        Ok((Some(guard), false))
    }
    /// One table of [`read_dispatch_tables`](Self::read_dispatch_tables):
    /// false when a bound or a cancel stopped it. Task X86-BOUNDS-M2
    /// (adversarial review C, Low 1): one stride tick and one relation unit
    /// per slot iteration, the terminating read included, as
    /// [`dispatch`](Self::dispatch) charges, so a replay of cached slots
    /// (many sites naming one table, or overlapping tables) is work the
    /// relation-visit bound sees. A refused unit is the named local cut
    /// (PE0370), and no round runs after it.
    fn read_table_early(&mut self, table: u32) -> bool {
        let mut entries = 0;
        for n in 0..MAX_X86_JUMP_TABLE_ENTRIES {
            if self.stride.tick() || !self.work.relation() {
                return false;
            }
            let Some(slot) = table.checked_add(4 * n as u32) else {
                break;
            };
            let target = match self.tables.get(&slot) {
                Some(&target) => target,
                None => {
                    if !self.work.admit(
                        self.table_slot_reads,
                        self.work.slot_limit,
                        &self.work.slot_cut,
                    ) || !self.hold_dispatch(1, 0)
                    {
                        return false;
                    }
                    self.table_slot_reads += 1;
                    let target = self
                        .reloc
                        .contains(&slot)
                        .then(|| pointer(self.image, slot).filter(|&at| self.image.is_code_rva(at)))
                        .flatten();
                    self.tables.insert(slot, target);
                    target
                }
            };
            if target.is_none() {
                break;
            }
            entries += 1;
            // As the walk's first read publishes a slot (`dispatch`).
            if !s3p2_probe!("m9c") && self.table_slots.insert(slot) {
                self.roots_dirty = true;
                self.forget_tail_roots();
                self.judgement.data_slots.push(slot);
                if s3p2_probe!("m7b") {
                    self.data.push((slot, slot.saturating_add(4)));
                    self.data.sort_unstable();
                    self.data_generation += 1;
                }
            }
        }
        if entries == MAX_X86_JUMP_TABLE_ENTRIES
            && let Some(from) = table.checked_add(4 * entries as u32)
        {
            self.mark_dispatch_run(table, from);
        }
        true
    }
    /// Follow one dispatch table: one stride tick and one relation unit per
    /// slot iteration, the terminating read included, exactly as the first
    /// read. A complete prefix is replayed without reading slots again; its
    /// slots were all published to `table_slots` by that first read, and
    /// their targets are read back from the slot cache `tables`.
    /// Returns the entries followed and whether a local bound stopped it.
    fn dispatch(&mut self, jump: &mut Jump, mut push: impl FnMut(u32)) -> (usize, bool) {
        let mut entries = 0;
        if jump.complete {
            let len = jump.len as usize;
            let iterations = if len < jump.bound as usize {
                len + 1
            } else {
                len
            };
            for n in 0..iterations {
                if self.stride.tick() || !self.work.relation() {
                    return (entries, true);
                }
                if n == len {
                    break;
                }
                // Slot n < len was read as a code pointer by the complete
                // read, which stored it in `tables`; nothing removes it.
                // Broken, a named local cut (C1 finding 1).
                let Some(target) = self.work.found(
                    jump.table
                        .checked_add(4 * n as u32)
                        .and_then(|slot| self.tables.get(&slot).copied().flatten()),
                    Invariant::DispatchReplay,
                ) else {
                    return (entries, true);
                };
                entries += 1;
                push(target);
            }
            return (entries, false);
        }
        let table = jump.table;
        for n in 0..jump.bound as usize {
            if self.stride.tick() || !self.work.relation() {
                return (entries, true);
            }
            let Some(slot) = table.checked_add(4 * n as u32) else {
                break;
            };
            // A slot not yet cached is read and held only within the
            // dispatch-slot bound (review H1, r6b2): a local named cut.
            let target = match self.tables.get(&slot) {
                Some(&target) => target,
                None => {
                    if !self.work.admit(
                        self.table_slot_reads,
                        self.work.slot_limit,
                        &self.work.slot_cut,
                    ) || !self.hold_dispatch(1, 0)
                    {
                        return (entries, true);
                    }
                    self.table_slot_reads += 1;
                    let target = self
                        .reloc
                        .contains(&slot)
                        .then(|| pointer(self.image, slot).filter(|&at| self.image.is_code_rva(at)))
                        .flatten();
                    self.tables.insert(slot, target);
                    target
                }
            };
            let Some(target) = target else {
                break;
            };
            entries += 1;
            if !s3p2_probe!("m9c") && self.table_slots.insert(slot) {
                self.roots_dirty = true;
                self.forget_tail_roots();
                self.judgement.data_slots.push(slot);
                if s3p2_probe!("m7b") {
                    self.data.push((slot, slot.saturating_add(4)));
                    self.data.sort_unstable();
                    self.data_generation += 1;
                }
            }
            push(target);
        }
        jump.complete = true;
        jump.len = entries as u16;
        jump.cut_next = entries == MAX_X86_JUMP_TABLE_ENTRIES
            && table
                .checked_add(4 * entries as u32)
                .is_some_and(|slot| self.lookahead(slot));
        (entries, false)
    }
    /// X86-BOUNDS-a (Codex review of D2/D2a, finding 3): whether the slot
    /// after a complete 1,024-entry prefix is a relocated code pointer, so
    /// the table was cut. A cached slot is answered from the slot cache,
    /// whose value is this same test, with no read. An uncached slot is read
    /// and counted in `table_lookahead_reads`, outside the slot cache and
    /// outside the dispatch-slot allowance: that read is the one the
    /// revision makes unconditionally, so refusing it there would cut a walk
    /// the revision completes, and caching it would move the count that the
    /// allowance and the retained-bytes ceiling are held to. Its own bound
    /// holds by construction instead: each such read follows 1,024 relation
    /// units taken in the same call, so the reads are at most the relation
    /// allowance over 1,024 (the `dispatch_lookahead_reads` row), and every
    /// dispatch-slot read is within the two rows' limits together.
    fn lookahead(&mut self, slot: u32) -> bool {
        if let Some(&target) = self.tables.get(&slot) {
            return target.is_some();
        }
        self.table_lookahead_reads += 1;
        debug_assert!(
            self.table_lookahead_reads * MAX_X86_JUMP_TABLE_ENTRIES as u64
                <= self.work.relations.get()
        );
        self.reloc.contains(&slot)
            && pointer(self.image, slot).is_some_and(|r| self.image.is_code_rva(r))
    }
    fn auxiliary(&mut self, at: u32, stage: Stage) -> Option<(Facts, Offsets)> {
        let before = self.budget.decoded;
        let result = self.instruction(at);
        let bytes = self.budget.decoded - before;
        self.auxiliary_counts(stage, 1, bytes);
        result
    }
    fn auxiliary_counts(&mut self, stage: Stage, visits: u64, bytes: u64) {
        self.auxiliary_bytes[stage as usize] += bytes;
        self.auxiliary_visits[stage as usize] += visits;
    }
    fn cxx_records(&mut self, table: u32) -> Vec<u32> {
        if !self.cxx.contains_key(&table) {
            let key = tree_element(
                self.cxx.is_empty(),
                4,
                std::mem::size_of::<Option<Vec<(u32, u32)>>>(),
            );
            // C1d: the records are admitted before they are read, from the
            // header's counts each held to its ceiling: what the doubling
            // list holds at its last growth. Refused, nothing is read.
            let bound = seh::func_info_bound(self.image, table) as usize;
            if !self.hold_eh_while(key + growing_block(bound, std::mem::size_of::<(u32, u32)>())) {
                return Vec::new();
            }
            let mut cut = false;
            let records = seh::func_info(
                self.image,
                &self.reloc,
                table,
                &mut self.scope_visits,
                &mut cut,
                self.checkpoint,
            );
            self.scope_cut |= cut;
            self.capped |= cut && self.scope_visits >= MAX_SCOPE_RECORDS_PER_IMAGE;
            // C1c part 3: what is kept, the table's entry and its records,
            // within what was admitted for the read (a release).
            let rows = records.as_ref().map_or(0, |r| {
                exact_block(r.capacity(), std::mem::size_of::<(u32, u32)>())
            });
            if !self.hold_eh(key + rows) {
                return Vec::new();
            }
            if let Some(records) = &records {
                for &(site, target) in records {
                    if self.stride.tick() {
                        break;
                    }
                    if !self.cxx_slots.contains_key(&site)
                        && !self.hold_eh(tree_element(self.cxx_slots.is_empty(), 4, 8))
                    {
                        break;
                    }
                    self.roots_dirty = true;
                    self.forget_tail_roots();
                    let chosen = self.cxx_slots.entry(site).or_insert((table, target));
                    *chosen = (*chosen).min((table, target));
                }
            }
            self.cxx.insert(table, records);
        }
        // The targets handed to the caller: one list of exactly the records'
        // length, a term of the memory statement's constant.
        let records = self
            .cxx
            .get(&table)
            .and_then(Option::as_ref)
            .map_or(0, Vec::len);
        let mut out = Vec::with_capacity(records);
        if let Some(records) = self.cxx.get(&table).and_then(Option::as_ref) {
            for &(_, target) in records {
                if self.stride.tick() {
                    break;
                }
                out.push(target);
            }
        }
        out
    }
    fn scope_records(&mut self, table: u32) -> Vec<u32> {
        if !self.scope.contains_key(&table) {
            let key = tree_element(
                self.scope.is_empty(),
                4,
                std::mem::size_of::<seh::ScopeRead>(),
            );
            // C1d: the targets are admitted before they are read: at most
            // two per record, MAX_X86_SCOPE_RECORDS records, in a doubling
            // list at its last growth. Refused, nothing is read.
            let bound = 2 * crate::limits::MAX_X86_SCOPE_RECORDS as usize;
            if !self.hold_eh_while(key + growing_block(bound, 4)) {
                return Vec::new();
            }
            let read = seh::eh4(
                self.image,
                &self.reloc,
                table,
                &mut self.scope_visits,
                self.checkpoint,
            );
            self.scope_cut |= read.cut;
            self.peak_scope_table = self.peak_scope_table.max(read.records);
            // X86-FINALLY: the laboratory keeps no read that found no
            // target in an executable section, nor any read refused before
            // its records (no admitting section, or no room for the
            // header). Neither is kept here when the table is in code: the
            // next anchor reads it again, as the laboratory does, and a C++
            // EH thunk the anchored walk meets at that address is never
            // shadowed by it. A refused read of a table outside code is
            // kept, as before, for PE0372: a re-read would answer the same
            // (no target, no record visited), and the C++ route, which
            // reads this cache's keys as answers, needs a code address.
            let kept = !read.targets.is_empty()
                || read
                    .executable
                    .map_or(!self.image.is_code_rva(table), |executable| !executable);
            if !kept {
                return read.targets;
            }
            // C1c part 3: what is kept, the table's entry and its targets,
            // within what was admitted for the read (a release).
            let targets = exact_block(read.targets.capacity(), 4);
            if !self.hold_eh(key + targets) {
                return Vec::new();
            }
            self.scope.insert(table, read);
        }
        self.scope
            .get(&table)
            .map(|r| r.targets.clone())
            .unwrap_or_default()
    }
    fn facts(&mut self) {
        let mut referenced = Vec::new();
        // X86-NOCF-D2 rule (c): the referenced tables whose referencing
        // instruction reaches an FS:[0] access, read for EH3 records below.
        let mut eh3 = Vec::new();
        // The sites in ascending order straight from the bitset: no copy.
        let mut from = Some(0);
        while let Some(site) = from.and_then(|from| {
            self.reloc
                .next_from_checked(from, &mut || self.stride.tick())
        }) {
            from = site.checked_add(1);
            if self.stride.tick() || self.budget.left < 15 || self.work.cut.get() {
                break;
            }
            if !self.image.is_code_rva(site) {
                continue;
            }
            let Some(table) = pointer(self.image, site) else {
                continue;
            };
            // X86-FINALLY: a table may lie in an executable section, as
            // long as no section admitting it is writable; such a table is
            // read for EH4 records only (below), and a C++ EH thunk there
            // is no table at all.
            if !self.image.sections().iter().any(|s| {
                s.rva <= table && table < s.end_rva() && s.characteristics & 0x8000_0000 == 0
            }) {
                continue;
            }
            if self.code_table(table)
                && crate::pe_cxx_eh::x86_eh_thunk(&self.image.as_memory(), self.image.base(), table)
                    .is_some()
            {
                continue;
            }
            for delta in 1..=11 {
                if self.stride.tick() {
                    return;
                }
                let Some(at) = site.checked_sub(delta) else {
                    continue;
                };
                if let Some((_, off)) = self.auxiliary(at, Stage::Scan)
                    && off.immediate_size() == 4
                    && off.immediate_offset() as u32 == delta
                {
                    // C1c part 3: counted with its referenced-list place.
                    if !self.record_anchor(table, at) {
                        return;
                    }
                    referenced.push(table);
                    // X86-NOCF-D2 rule (c), as the laboratory asks it: from
                    // the referencing instruction, charged and memoised.
                    if self.touches_fs(at) {
                        eh3.push(table);
                    }
                    break;
                }
            }
        }
        // The ordered set's iteration order, without a tree.
        if !levels::sort_dedup_ids_under(&mut referenced, self.checkpoint) {
            return;
        }
        for table in referenced {
            if self.stride.tick() {
                return;
            }
            #[cfg(all(test, rdex_x86_lab))]
            if self.work.cxx_scan_skip == Some(table) {
                continue;
            }
            // X86-FINALLY: a table in an executable section is read for its
            // EH4 records only, never as a C++ FuncInfo.
            if !self.code_table(table) {
                let before = self.scope_visits;
                self.cxx_records(table);
                self.scan_scope[0] += self.scope_visits - before;
                let category = if self.cxx.get(&table).is_some_and(Option::is_some) {
                    "cpp_valid"
                } else {
                    "cpp_refused"
                };
                *self.scan_spending.entry(category).or_default() += self.scope_visits - before;
            }
            let before = self.scope_visits;
            let targets = self.scope_records(table);
            self.scan_scope[1] += self.scope_visits - before;
            let valid = self
                .scope
                .get(&table)
                .map_or(0, |read| u64::from(read.records));
            *self.scan_spending.entry("eh4_valid_records").or_default() += valid;
            *self
                .scan_spending
                .entry("eh4_failed_record_reads")
                .or_default() += self.scope_visits - before - valid;
            for target in targets {
                if self.stride.tick() {
                    return;
                }
                // C1c part 3: a new target within the ceiling.
                if !self.eh4.contains_key(&target)
                    && !self.hold_eh(tree_element(self.eh4.is_empty(), 4, 4))
                {
                    return;
                }
                self.eh4.entry(target).or_insert(table);
                self.forget_tail_roots();
            }
        }
        // X86-NOCF-D2 rule (c) (`x86_recall_nocf.rs`, `nocf_eh3_records`):
        // after every referenced table, each one an FS:[0]-registering
        // instruction names is read again as a header-less EH3 table. Its
        // handlers are scope funclets as EH4's are; its filters are not
        // (clang-cl outlines a filter as a function). The read is not kept
        // in the scope cache, as the laboratory keeps none: that cache's keys
        // are what the anchored route reads as EH4 answers.
        if !levels::sort_dedup_ids_under(&mut eh3, self.checkpoint) {
            return;
        }
        for table in eh3 {
            if self.stride.tick() {
                return;
            }
            // Admitted before it is read, as an EH4 read is: at most one
            // target per record, in a doubling list at its last growth.
            let bound = crate::limits::MAX_X86_SCOPE_RECORDS as usize;
            if !self.hold_eh_while(growing_block(bound, 4)) {
                return;
            }
            let before = self.scope_visits;
            let read = seh::eh3_handlers(
                self.image,
                &self.reloc,
                table,
                &mut self.scope_visits,
                self.checkpoint,
            );
            self.scope_cut |= read.cut;
            self.peak_scope_table = self.peak_scope_table.max(read.records);
            self.scan_scope[1] += self.scope_visits - before;
            let valid = u64::from(read.records);
            *self.scan_spending.entry("eh3_valid_records").or_default() += valid;
            *self
                .scan_spending
                .entry("eh3_failed_record_reads")
                .or_default() += self.scope_visits - before - valid;
            for target in read.targets {
                if self.stride.tick() {
                    return;
                }
                if !self.eh4.contains_key(&target)
                    && !self.hold_eh(tree_element(self.eh4.is_empty(), 4, 4))
                {
                    return;
                }
                self.eh4.entry(target).or_insert(table);
                self.forget_tail_roots();
            }
        }
    }
    /// X86-FINALLY: whether no section that holds `table` is both
    /// non-executable and non-writable, which is how the laboratory
    /// revision tells a scope table kept in code (read for EH4 records only)
    /// from one in read-only data.
    fn code_table(&self, table: u32) -> bool {
        !self
            .image
            .sections()
            .iter()
            .any(|s| s.rva <= table && table < s.end_rva() && s.characteristics & 0xa000_0000 == 0)
    }
    fn touches_fs(&mut self, start: u32) -> bool {
        if let Some(&yes) = self.fs.get(&start) {
            return yes;
        }
        let mut at = start;
        let mut yes = false;
        for _ in 0..64 {
            if self.stride.tick() {
                break;
            }
            let Some((i, _)) = self.auxiliary(at, Stage::TouchesFs) else {
                break;
            };
            if i.fs_zero() {
                yes = true;
                break;
            }
            if !matches!(
                i.flow_control(),
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
            ) {
                break;
            }
            let Some(next) = at.checked_add(i.len() as u32) else {
                break;
            };
            at = next;
        }
        // C1c part 3: the memo within the ceiling; refused, the answer
        // stands unmemoised and the cut stops the round.
        if self.hold_eh(tree_element(self.fs.is_empty(), 4, 1)) {
            self.fs.insert(start, yes);
        }
        yes
    }
    fn is_iat(&mut self, slot: u32) -> bool {
        if self.iat.is_none() {
            let mut ranges = Vec::new();
            let read =
                crate::loader_written::iat_intervals_with(self.image, self.checkpoint, |bytes| {
                    self.hold_eh(bytes)
                });
            match read {
                Ok(crate::loader_written::IatIntervals::Read(read)) => {
                    // The check's test-only injection is asked here.
                    if self.work.holds(true, Invariant::IatFillWalk) {
                        ranges = read;
                    }
                }
                // Admission recorded the retained-bytes cut.
                Ok(crate::loader_written::IatIntervals::Refused) => {}
                // C1e2 re-review P3-1: a broken invariant, named as one in
                // PE0370; the IAT evidence is off, as for any cut.
                Ok(crate::loader_written::IatIntervals::FillMismatch { .. }) => {
                    self.work.verdict(false, Invariant::IatFillWalk);
                }
                Err(error) => self.diagnostics.push(Refusal::degraded(
                    "x86 IAT evidence",
                    format!("loader_written failed; R4 cannot judge IAT membership: {error}"),
                    diagnostics::FUNCTION_MAP_SOURCE_REFUSED,
                )),
            }
            super::discovery::merge_in_place_under(&mut ranges, self.checkpoint);
            self.iat = Some(ranges);
        }
        self.iat.as_ref().is_some_and(|ranges| data(ranges, slot))
    }
    fn anchored(&mut self, at: u32, i: &Facts, off: &Offsets) -> (Vec<u32>, bool) {
        if i.mnemonic() != Mnemonic::Push || off.immediate_size() != 4 {
            return (Vec::new(), false);
        }
        let site = at.saturating_add(off.immediate_offset() as u32);
        if !self.reloc.contains(&site) {
            return (Vec::new(), false);
        }
        let Some(target) = pointer(self.image, site) else {
            return (Vec::new(), false);
        };
        let next = at.saturating_add(i.len() as u32);
        if self.image.is_code_rva(target) && self.touches_fs(next) {
            // Review L-a: the lab consults its one scope cache here, before
            // thunk detection, so an EH4 key met here is a collision whether
            // or not a thunk follows. X86-FINALLY: such a key is an EH4
            // table the scan read in a code section (ucrtbase restores
            // FS:[0] in straight-line code after its `push table`), and the
            // laboratory answers with its records, as SEH funclets.
            if self.scope.contains_key(&target) {
                if !self.collide(target) {
                    return (Vec::new(), false);
                }
                return (self.scope_records(target), false);
            }
            if let Some(targets) = self.anchors.get(&target) {
                return (targets.clone(), true);
            }
            let mut targets = Vec::new();
            if let Some(thunk) =
                crate::pe_cxx_eh::x86_eh_thunk(&self.image.as_memory(), self.image.base(), target)
            {
                let mov = target.saturating_add(thunk.mov_offset as u32);
                // Match the oracle's relocation gate and auxiliary decode charge.
                if self.reloc.contains(&mov.saturating_add(1))
                    && self
                        .auxiliary(mov, Stage::AnchoredMov)
                        .is_some_and(|(i, off)| {
                            i.mnemonic() == Mnemonic::Mov
                                && i.op0_register() == Register::EAX
                                && off.immediate_size() == 4
                                && off.immediate_offset() == 1
                        })
                {
                    targets = self.cxx_records(thunk.func_info_rva);
                }
            }
            // C1c part 3: the thunk's entry and its copy of the targets,
            // within the ceiling (thunks sharing a FuncInfo each hold one).
            let entry = tree_element(self.anchors.is_empty(), 4, std::mem::size_of::<Vec<u32>>())
                + exact_block(targets.len(), 4);
            if !self.hold_eh(entry) {
                return (Vec::new(), false);
            }
            self.anchors.insert(target, targets.clone());
            return (targets, true);
        }
        // X86-FINALLY: the laboratory reads the section the pushed address
        // lies in (the first that holds it), which may be executable but
        // not writable.
        if self
            .image
            .sections()
            .iter()
            .find(|s| s.rva <= target && target < s.end_rva())
            .is_none_or(|s| s.characteristics & 0x8000_0000 != 0)
        {
            return (Vec::new(), false);
        }
        let Some((following, offsets)) = self.auxiliary(next, Stage::Following) else {
            return (Vec::new(), false);
        };
        let callee = if following.flow_control() == FlowControl::Call {
            following.near()
        } else if following.mnemonic() == Mnemonic::Push
            && offsets.immediate_size() == 4
            && self
                .reloc
                .contains(&(next.saturating_add(offsets.immediate_offset() as u32)))
        {
            pointer(
                self.image,
                next.saturating_add(offsets.immediate_offset() as u32),
            )
        } else {
            None
        };
        if callee.is_some_and(|c| self.touches_fs(c)) {
            if !self.record_anchor(target, at) {
                return (Vec::new(), false);
            }
            // X86-FINALLY: with tables admitted in code, a thunk the
            // anchored walk already read is the laboratory's one cache
            // entry for this address, and it answers with the thunk's C++
            // funclets.
            if let Some(targets) = self.anchors.get(&target).cloned() {
                if !self.collide(target) {
                    return (Vec::new(), false);
                }
                return (targets, true);
            }
            (self.scope_records(target), false)
        } else {
            (Vec::new(), false)
        }
    }
    /// Room for `slots` more dispatch slot reads and `jumps` more jump rows
    /// within the retained-bytes ceiling (C1 part 2).
    fn hold_dispatch(&self, slots: u64, jumps: u64) -> bool {
        self.work.hold(
            Held::Dispatch,
            (self.table_slot_reads + slots) * SLOT_BYTES
                + (self.jumps.len() as u64 + jumps) * JUMP_BYTES
                + self.eh_bytes,
        )
    }
    /// Room for `more` bytes of the EH metadata and anchor caches (C1c part
    /// 3: their keys follow the anchoring instructions, not a constant),
    /// counted with the dispatch caches before they are made. False, a
    /// named cut, when the ceiling refuses.
    fn hold_eh(&mut self, more: u64) -> bool {
        let total = self.table_slot_reads * SLOT_BYTES
            + self.jumps.len() as u64 * JUMP_BYTES
            + self.eh_bytes
            + more;
        if !self.work.hold(Held::Dispatch, total) {
            return false;
        }
        self.eh_bytes += more;
        true
    }
    /// Room for `more` bytes beside the EH caches while one table is read
    /// (C1d): counted with them before the read, not kept. What the read
    /// keeps is then held through [`hold_eh`](Self::hold_eh), at most
    /// this, so a release. False, a named cut, when the ceiling refuses.
    fn hold_eh_while(&self, more: u64) -> bool {
        self.work.hold(
            Held::Dispatch,
            self.table_slot_reads * SLOT_BYTES
                + self.jumps.len() as u64 * JUMP_BYTES
                + self.eh_bytes
                + more,
        )
    }
    /// Note a referenced table and anchored thunk sharing `target`, within
    /// the ceiling (C1c part 3). False, a named cut, when it refuses.
    fn collide(&mut self, target: u32) -> bool {
        if self.cache_collisions.contains(&target) {
            return true;
        }
        if !self.hold_eh(tree_element(self.cache_collisions.is_empty(), 4, 0)) {
            return false;
        }
        self.cache_collisions.insert(target);
        true
    }
    /// Record that the `push imm32` at `at` anchors `table`, once per
    /// instruction (C1c part 3: it was one row per visit, bounded by the
    /// visits alone): its decode entry carries the mark. False, a named
    /// cut, when the ceiling refuses the row.
    fn record_anchor(&mut self, table: u32, at: u32) -> bool {
        let id = self.decoded.find(at);
        if id.is_some_and(|id| self.decoded.flags(id) & cache::ANCHOR_RECORDED != 0) {
            return true;
        }
        if !self.hold_eh(SCOPE_ANCHOR_BYTES) {
            return false;
        }
        if let Some(id) = id {
            self.decoded.set_flags(id, cache::ANCHOR_RECORDED);
        }
        self.scope_anchors.push((table, at));
        true
    }
    fn proposal_count(&self) -> usize {
        self.proposals.len() + self.root_proposals.len()
    }
    fn refresh_owned_sources(&mut self, phase: u8) {
        // A cancel seen before this pass: its lists are as long as the nodes.
        if self.checkpoint.was_cancelled() {
            return;
        }
        let eligible_only = phase != 0;
        let clock = self.profile.clock();
        let work = usize::from(eligible_only);
        let phase_index = usize::from(phase);
        self.source_inputs.resize(self.nodes.len(), 0);
        self.source_stamps
            .resize(self.nodes.len(), sources::Publication::default());
        self.source_clock = self
            .source_clock
            .checked_add(1)
            .expect("x86 source publication clock exhausted");
        let tick = self.source_clock;
        let mut visited = 0;
        if self.profile.enabled {
            self.profile.refresh_work[work][0] += 1;
        }
        for word in 0..self.nodes.len().div_ceil(64) {
            let mut dirty = if phase == 3 {
                u64::MAX
            } else {
                self.nodes.take_source_word(phase_index, word)
            };
            while dirty != 0 {
                let id = word * 64 + dirty.trailing_zeros() as usize;
                dirty &= dirty - 1;
                if id >= self.nodes.len() {
                    break;
                }
                if self.stride.tick() {
                    return;
                }
                visited += 1;
                if self.profile.enabled {
                    self.profile.refresh_work[work][1] += 1;
                }
                let node = self.nodes.by_id(id);
                if eligible_only {
                    let bit = 1 << (phase - 1);
                    self.source_inputs[id] =
                        (self.source_inputs[id] & !bit) | if node.accepted { bit } else { 0 };
                }
                let early = self.eh4.contains_key(&self.nodes.address(id))
                    || matches!(node.reason, Some(Reason::JumpThunkTarget { .. }));
                let clear = !node.table
                    && (!eligible_only || node.accepted)
                    && !early
                    && (eligible_only || self.support.evidence[id]);
                let publish = clear || (!eligible_only && early);
                if clear {
                    self.first_sites[id] = [u32::MAX; 3];
                }
                self.source_stamps[id].observe(
                    &mut self.source_inputs[id],
                    phase_index,
                    self.source_ticks[phase_index],
                    tick,
                    publish,
                );
            }
        }
        self.source_ticks[phase_index] = tick;
        if self.profile.enabled {
            eprintln!("x86 work call owned: phase={phase} nodes={visited}");
        }
        self.source_prefix[phase_index] = self.proposals.len();
        self.profile.source_refresh[work] += elapsed(clock);
    }

    /// Source sites are output data, never inputs to judgement, support or
    /// round convergence. Publish once using the last decision point that
    /// would refresh each target in the oracle. A containment refusal keeps
    /// support1's owner snapshot, including an owner removed by support2.
    fn materialize_owned_sources(&mut self) {
        let clock = self.profile.clock();
        for (index, p) in self.proposals.iter().enumerate() {
            if self.profile.enabled {
                self.profile.refresh_work[1][2] += 1;
            }
            if self.stride.tick() {
                return;
            }
            // A walk can cut before the first refresh has initialized these
            // arrays. Such targets have no completed source observation.
            let Some(stamp) = self.source_stamps.get(p.target_id as usize) else {
                continue;
            };
            let phase = stamp.phase(self.source_inputs[p.target_id as usize], &self.source_ticks);
            if phase < SOURCES_UNPUBLISHED
                && index < self.source_prefix[usize::from(phase)]
                && p.admissible()
                && (phase == 0 || self.source_inputs[p.owner_id as usize] & (1 << (phase - 1)) != 0)
            {
                let site = &mut self.first_sites[p.target_id as usize][p.source as usize];
                *site = (*site).min(p.site);
            }
        }
        if self.profile.enabled {
            eprintln!(
                "x86 work call materialize: proposals={}",
                self.proposals.len()
            );
        }
        self.profile.source_materialize += elapsed(clock);
    }
    /// One node lookup per call site. An existing node that this proposal
    /// does not edit is not journaled: no journal consumer reads a proposal
    /// through the node (support reads the proposal list itself).
    /// `false` when the proposal bound or the retained-bytes ceiling refused
    /// it (a local cut): the call is then not proposed.
    fn propose(&mut self, owner_id: u32, target: u32, site: u32) -> bool {
        self.propose_owned(owner_id, target, site, OwnedSource::DirectCall, true)
    }
    fn propose_owned(
        &mut self,
        owner_id: u32,
        target: u32,
        site: u32,
        source: OwnedSource,
        call_like: bool,
    ) -> bool {
        let clock = self.profile.clock();
        let result = self.propose_owned_inner(owner_id, target, site, source, call_like);
        self.profile.walk_sources += elapsed(clock);
        result
    }
    fn propose_owned_inner(
        &mut self,
        owner_id: u32,
        mut target: u32,
        site: u32,
        mut source: OwnedSource,
        call_like: bool,
    ) -> bool {
        let chain = self.proposals.len() + 1;
        loop {
            if self.stride.tick() {
                return false;
            }
            if !self.image.is_code_rva(target) {
                return true;
            }
            // A repeated thunk consumes no new proposal or decode allowance.
            if self
                .nodes
                .id(target)
                .and_then(|id| self.r3.get(id))
                .and_then(|row| *row)
                .is_some_and(|row| row.chain == chain)
            {
                return true;
            }
            if !self.work.admit(
                (self.proposals.len() + self.root_proposals.len()) as u64,
                self.work.proposal_limit,
                &self.work.proposal_cut,
            ) {
                return false;
            }
            let id = match self.nodes.id(target) {
                Some(id) => id,
                None if self.nodes.len() >= self.budget.candidate_limit => {
                    self.capped = true;
                    self.budget.candidates_capped = true;
                    return true;
                }
                None => {
                    // C1 part 2: a node is made only within the ceiling.
                    if !self
                        .work
                        .hold(Held::Nodes, (self.nodes.len() as u64 + 1) * NODE_BYTES)
                    {
                        return false;
                    }
                    self.nodes.insert(target, Node::default());
                    self.nodes.len() - 1
                }
            };
            if self.nodes.by_id(id).table {
                return true;
            }
            if self.first_sites.len() <= id {
                self.first_sites.resize(self.nodes.len(), [u32::MAX; 3]);
            }
            if self.r3.len() <= id {
                self.r3.resize(self.nodes.len(), None);
            }
            let row = match self.r3[id] {
                Some(row) => row,
                None => {
                    // The EH4 targets are fixed by the metadata scan, before any
                    // walk; the decode is filled in by the first charged one.
                    let row = R3Row {
                        chain: 0,
                        eh4: self.eh4.get(&target).copied(),
                        decode: None,
                    };
                    self.r3[id] = Some(row);
                    row
                }
            };
            if let Some(owner) = row.eh4 {
                self.first_sites[id][source as usize] =
                    self.first_sites[id][source as usize].min(site);
                #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
                self.source_reference.early(target, source, site);

                let node = self.nodes.by_id_mut(id);
                node.reason = Some(Reason::ScopeFunclet { owner });
                node.rule = Some(Rule::R2);
                return true;
            }
            // The same work unit, memo test and shared charge as a fresh R3
            // decode; only the decode itself is replayed from this node's row.
            let decoded = match row.decode {
                Some((entry, facts)) => {
                    let before = self.budget.decoded;
                    let result = if self.work.instruction() {
                        self.charged_known(entry as usize, facts)
                    } else {
                        None
                    };
                    let bytes = self.budget.decoded - before;
                    self.auxiliary_counts(Stage::R3, 1, bytes);
                    result
                }
                None => {
                    let result = self.auxiliary(target, Stage::R3);
                    // Never makes an entry: a refused decode (work or the
                    // decode-cache allowance) has none to record.
                    if let Some(entry) = self.decoded.find(target)
                        && let Some(facts) = self.decoded.known(entry)
                        && let Some(Some(row)) = self.r3.get_mut(id)
                    {
                        row.decode = Some((entry as u32, facts));
                    }
                    result
                }
            };
            let mut forward = None;
            if let Some((i, _)) = decoded
                && i.mnemonic() == Mnemonic::Jmp
                && i.len() == 5
                && !s3p2_probe!("m4-forward")
                && let Some(destination) = i.near()
            {
                self.first_sites[id][source as usize] =
                    self.first_sites[id][source as usize].min(site);
                #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
                self.source_reference.early(target, source, site);
                let node = self.nodes.by_id_mut(id);
                node.reason = Some(Reason::JumpThunkTarget {
                    target: destination,
                });
                node.rule = Some(Rule::R3);
                #[cfg(test)]
                #[cfg(rdex_x86_lab)]
                if self.work.s2_sources {
                    return true;
                }
                forward = Some(destination);
            }
            // C1 part 2: the proposal and its support edges within the ceiling.
            // C1b part 2: while the list grows, its old block too.
            let capacity = grown(self.proposals.len(), self.proposals.capacity());
            let bytes = proposal_bytes(capacity, self.proposals.len() + 1);
            let old = if capacity == self.proposals.capacity() {
                0
            } else {
                self.proposals.capacity() * std::mem::size_of::<Proposal>()
            };
            if !self.work.grow(Held::Proposals, bytes + old as u64, bytes) {
                return false;
            }
            self.proposals
                .reserve_exact(capacity - self.proposals.len());
            let proposal = Proposal {
                site,
                source,
                call_like,
                guard: !call_like && self.guard_refuses(target),
                owner_id,
                target_id: id as u32,
                status: if s3p2_probe!("m9i") && source == OwnedSource::JumpThunkTarget {
                    PROPOSAL_INVALID
                } else {
                    0
                },
            };
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            self.record_proposal(&proposal, target);
            self.proposals.push(proposal);
            self.r3[id]
                .as_mut()
                .expect("a proposed node has an R3 row")
                .chain = chain;
            if let Some(destination) = forward {
                target = destination;
                source = OwnedSource::JumpThunkTarget;
            } else {
                return true;
            }
        }
    }
    /// C1d part 3: the shadow's record of a proposal about to be pushed, by
    /// address, and the check that its ids name those addresses: the owner
    /// the walk being made, the target the call's.
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    fn record_proposal(&mut self, proposal: &Proposal, target: u32) {
        let named = |id: u32| {
            let id = id as usize;
            (id < self.nodes.len()).then(|| self.nodes.address(id))
        };
        assert_eq!(
            named(proposal.owner_id),
            Some(self.walking),
            "a proposal's owner id does not name the walk's start"
        );
        assert_eq!(
            named(proposal.target_id),
            Some(target),
            "a proposal's target id does not name the call's target"
        );
        self.proposal_rvas.push((self.walking, target, self.rounds));
    }

    /// Walk the body of `start` straight into the body arena.
    fn walk(&mut self, start: u32, known: &views::IdSet) {
        self.walk_inner(start, known, false);
    }

    fn walk_scheduled(&mut self, start: u32, known: &views::IdSet) {
        // Admission to the queue authorizes replacement. Support may have
        // returned since scheduling, but the stored body still needs a replay.
        // Only a body marked with a losable stop is ever queued again
        // (`schedule_lost_tails`); any other walked owner in the queue is a
        // judgement defect, and `BodyOnce` still names it.
        let revisit = self
            .nodes
            .id(start)
            .is_some_and(|id| self.bodies.walked(id) && self.bodies.stops(id));
        if revisit {
            self.walk_inner(start, known, true);
        } else {
            self.walk(start, known);
        }
    }

    fn walk_inner(&mut self, start: u32, known: &views::IdSet, revisit: bool) {
        if revisit {
            // The strong marks stay: with no index, the next judgement's
            // rebuild clears them once (`demote`), however many owners this
            // round replays. A clear here would be one uncharged traversal
            // of every decode page per replayed owner.
            if let Some(graph) = self.relations.take() {
                graph.release();
            }
            self.components = Components::default();
            self.work.hold(Held::Components, 0);
            // That wait may have ended in a cancel, and a walk is growth.
            if self.checkpoint.was_cancelled() {
                return;
            }
        }
        let mut body = bodies::Scalars::default();
        self.bodies.begin();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        {
            self.walking = start;
        }
        let first_proposal = self.proposals.len();
        // Every walked start is a node: a table root or an accepted candidate.
        let start_id = self.nodes.id(start).map_or(u32::MAX, |id| id as u32);
        // tail-owned, after-call ownership, call-fall history, entry strength,
        // reached from an SEH scope funclet (X86-FINALLY, `PendingPath`).
        // The stack's storage is reused across walks.
        let mut pending = std::mem::take(&mut self.walk_pending);
        pending.clear();
        let mut geometry = std::mem::take(&mut self.walk_geometry);
        geometry.clear();
        // X86-NOCF-PERF: the journal's lists are reused from walk to walk.
        let mut r9 = std::mem::take(&mut self.walk_r9);
        r9.begin();
        if walk_room(&self.work, &mut pending, geometry.capacity(), 1, &r9) {
            pending.push(PendingPath::new(
                start, false, false, false, true, false, false,
            ));
        } else {
            body.cut = true;
        }
        // C1c lever 5: the walk state is this walk's own, in the cache.
        self.decoded.begin_walk();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let mut expected_visited = BTreeMap::<u32, u16>::new();
        let mut local = 0u64;
        while let Some(path) = pending.pop() {
            let (mut at, mut tail, mut weak, mut after_call, mut strong, funclet, from_cxx) =
                path.parts();
            let mut segment = self.proposals.len();
            loop {
                if self.stride.tick() {
                    body.cut = true;
                    break;
                }
                // Every stop below only breaks the path, so their order is
                // free: the cheap code-page bit first, then one entry lookup
                // whose cached bits answer the table-root and data stops.
                if !self.image.is_code_rva(at) {
                    break;
                }
                let Some(visit_id) = self.entry_id(at) else {
                    body.cut = true;
                    break;
                };
                if at != start && self.decoded.flags(visit_id) & cache::TABLE_ROOT != 0 {
                    break;
                }
                if self.in_data(at) {
                    break;
                }
                let index = usize::from(tail) * 8
                    + usize::from(weak) * 4
                    + usize::from(after_call) * 2
                    + usize::from(!strong);
                const DOMINATES: [u16; 16] = [
                    1, 3, 5, 15, 17, 51, 85, 255, 257, 771, 1285, 3855, 4369, 13107, 21845, 65535,
                ];
                // C1c lever 5: the walk state of `at`, whose page the entry
                // lookup above made the hint; a new state block only within
                // the ceiling.
                let work = &self.work;
                let visit =
                    match self
                        .decoded
                        .visit(at, DOMINATES[index], 1 << index, |during, after| {
                            work.grow(Held::Decode, during, after)
                        }) {
                        cache::Visit::Refused => {
                            body.cut = true;
                            break;
                        }
                        // C1d2: a broken invariant, named as one; never the
                        // retained-bytes cut. Its injection was asked in
                        // the cache.
                        cache::Visit::Missing => {
                            work.verdict(false, Invariant::WalkStatePage);
                            body.cut = true;
                            break;
                        }
                        cache::Visit::Dominated => None,
                        cache::Visit::Made(fresh, state) => Some((fresh, state)),
                    };
                #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
                if self.validation_enabled {
                    assert_eq!(
                        self.decoded.flags(visit_id) & cache::TABLE_ROOT != 0,
                        self.nodes.get(&at).is_some_and(|n| n.table),
                        "cached table root {at:#x}"
                    );
                    assert!(!data(&self.data, at), "cached data verdict {at:#x}");
                    let seen = expected_visited.entry(at).or_default();
                    let expected = *seen & DOMINATES[index] == 0;
                    assert_eq!(
                        visit.is_some(),
                        expected,
                        "shadow visited generation {at:#x}"
                    );
                    if let Some((fresh, _)) = visit {
                        assert_eq!(fresh, *seen == 0, "shadow fresh visit {at:#x}");
                        *seen |= 1 << index;
                    }
                }
                let Some((fresh, state)) = visit else {
                    break;
                };
                if fresh
                    && (local + 15 > u64::from(MAX_FUNCTION_DECODE_BYTES) || self.budget.left < 15)
                {
                    body.cut = true;
                    if self.budget.left < 15 {
                        self.budget.walks_not_made += 1;
                    } else {
                        self.budget.long_walks += 1;
                        if self.long_walk_starts.len() < TRACED_CUT_STARTS {
                            self.long_walk_starts.push(start);
                        }
                    }
                    break;
                }
                // One entry lookup per visit: the visit's id also indexes
                // the decode facts and the round memo bit.
                let decoded = if self.work.instruction() {
                    self.charged(visit_id, at)
                } else {
                    None
                };
                let Some((i, offsets)) = decoded else {
                    // A work refusal is a local cut even where another walk
                    // memoised this address in the same round.
                    if self.work.cut.get() {
                        body.cut = true;
                    } else if self.decoded.memo(visit_id) {
                        if strong {
                            body.bad(at, Rule::R6a);
                        }
                    } else {
                        body.cut = true;
                    }
                    break;
                };
                let len = i.len() as u32;
                if fresh {
                    local += u64::from(len);
                }
                let Some(next) = at.checked_add(len) else {
                    body.bad(at, Rule::R6a);
                    break;
                };
                if self.r9_bad(visit_id, at, next, offsets) && !s3p2_probe!("m9b") {
                    if segment < self.proposals.len()
                        && !r9.push(
                            R9Event::Violation {
                                at,
                                begin: segment,
                                end: self.proposals.len(),
                            },
                            &self.work,
                            pending.capacity(),
                            geometry.capacity(),
                        )
                    {
                        body.cut = true;
                        break;
                    }
                    if !after_call || s3p2_probe!("m9g") {
                        body.bad(at, Rule::R9);
                    }
                    break;
                }
                let flags = len as u8 | if weak { 0x20 } else { 0x10 };
                // C1d part 4: where the visit recorded `at`'s state, with no
                // second lookup.
                let geometry_index = self.decoded.geometry_of(state);
                if geometry_index == u32::MAX && geometry.len() == geometry.capacity() {
                    // One row per fresh instruction of this walk, so at most
                    // MAX_FUNCTION_DECODE_BYTES rows (review M3: stated in
                    // limits.rs, not charged to the relation entries; C1
                    // part 2: grown within the retained-bytes ceiling).
                    let capacity = geometry.capacity().max(2).saturating_mul(2);
                    let bytes = walk_bytes(pending.capacity(), capacity) + r9.bytes();
                    let old = geometry.capacity() * std::mem::size_of::<(u32, u8)>();
                    if !self.work.grow(Held::Walk, bytes + old as u64, bytes) {
                        body.cut = true;
                        break;
                    }
                    geometry.reserve_exact(capacity - geometry.len());
                }
                if geometry_index == u32::MAX {
                    self.decoded.set_geometry_of(state, geometry.len());
                    geometry.push((at, flags));
                } else {
                    geometry[geometry_index as usize].1 |= flags;
                }
                let work = &self.work;
                if !self.bodies.cover(at, next, tail, weak, |during, bytes| {
                    work.grow(Held::Bodies, during, bytes)
                }) {
                    body.cut = true;
                    break;
                }
                if i.mnemonic() == Mnemonic::Hlt {
                    break;
                }
                let (funclets, cxx) = if self.anchor(visit_id, at, &i, offsets) {
                    self.anchored(at, &i, &offsets)
                } else if at == start && s3p2_probe!("m8") {
                    (self.eh4.keys().copied().collect(), false)
                } else {
                    (Vec::new(), false)
                };
                if !walk_room(
                    &self.work,
                    &mut pending,
                    geometry.capacity(),
                    funclets.len(),
                    &r9,
                ) {
                    body.cut = true;
                    break;
                }
                for target in funclets {
                    // P2: each pushed target is one relation unit, as each
                    // dispatch slot followed is, so a FuncInfo with many
                    // targets reached by many walks stays within that bound.
                    if self.stride.tick() || !self.work.relation() {
                        body.cut = true;
                        break;
                    }
                    if !cxx {
                        // M4: a target's local judgement reads only its
                        // lowest owner, so it is handed to the next judgement
                        // only when its entry is inserted or its owner drops.
                        // C1c part 3: a new funclet within the ceiling.
                        if !self.funclets.contains_key(&target)
                            && !self.hold_eh(tree_element(self.funclets.is_empty(), 4, 4))
                        {
                            body.cut = true;
                            break;
                        }
                        let changed = match self.funclets.entry(target) {
                            std::collections::btree_map::Entry::Vacant(slot) => {
                                slot.insert(start);
                                true
                            }
                            std::collections::btree_map::Entry::Occupied(mut slot) => {
                                let lower = start < *slot.get();
                                if lower {
                                    slot.insert(start);
                                }
                                lower
                            }
                        };
                        if changed {
                            self.judgement.pending.push(target);
                            #[cfg(test)]
                            #[cfg(rdex_x86_lab)]
                            {
                                self.probes.funclet_judged += 1;
                            }
                        }
                    }
                    // X86-FINALLY: an SEH funclet (EH4 filter, handler or
                    // `__finally`) owns what its five-byte jumps reach; a C++
                    // funclet does not. X86-NOCF-D2: a C++ funclet's paths
                    // carry that they came from one (rule (b)).
                    pending.push(PendingPath::new(
                        target, false, false, false, false, !cxx, cxx,
                    ));
                    #[cfg(test)]
                    #[cfg(rdex_x86_lab)]
                    {
                        self.probes.funclet_walked += 1;
                    }
                }
                #[cfg(not(all(test, rdex_x86_lab)))]
                let collect_immediates = true;
                #[cfg(test)]
                #[cfg(rdex_x86_lab)]
                let collect_immediates = !self.work.s2_sources;
                if collect_immediates
                    && offsets.immediate_size() == 4
                    && matches!(i.mnemonic(), Mnemonic::Push | Mnemonic::Mov)
                {
                    if self.profile.enabled {
                        self.profile.walk_work[4] += 1;
                    }
                    let site = at + offsets.immediate_offset() as u32;
                    // X86-NOCF-D2 rule (b) (`x86_recall_nocf.rs`,
                    // `nocf_cont`): on a path an anchored C++ funclet reached,
                    // `mov eax,imm32; ret` returns the continuation of a
                    // catch, which is code of the parent function. It
                    // proposes nothing; the walk goes on there, owned. The
                    // look-ahead decode is charged as the laboratory's is.
                    let continuation = from_cxx
                        && i.mnemonic() == Mnemonic::Mov
                        && i.op0_kind() == OpKind::Register
                        && i.op0_register() == Register::EAX
                        && self
                            .instruction(next)
                            .is_some_and(|(r, _)| r.flow_control() == FlowControl::Return);
                    if continuation
                        && self.reloc.contains(&site)
                        && let Some(target) =
                            pointer(self.image, site).filter(|&t| self.image.is_code_rva(t))
                    {
                        if !walk_room(&self.work, &mut pending, geometry.capacity(), 1, &r9) {
                            body.cut = true;
                            break;
                        }
                        pending.push(PendingPath::new(
                            target, false, false, false, false, false, false,
                        ));
                    } else if self.reloc.contains(&site)
                        && let Some(target) = pointer(self.image, site)
                        && !self.propose_owned(
                            start_id,
                            target,
                            site,
                            OwnedSource::CodeImmediate,
                            false,
                        )
                    {
                        body.cut = true;
                        break;
                    }
                }
                // X86-NOCF-D2 rule (l) (`x86_recall_nocf.rs`, `nocf_lea`):
                // `lea r32,[disp32]` with a relocated displacement and no
                // base or index names an address as `mov r32,imm32` does, so
                // it is proposed as a code immediate through the same
                // refusals. clang-cl `/Od` takes callback addresses this way.
                if collect_immediates
                    && i.mnemonic() == Mnemonic::Lea
                    && i.memory_base() == Register::None
                    && i.memory_index() == Register::None
                    && offsets.displacement_size() == 4
                {
                    let site = at + offsets.displacement_offset() as u32;
                    if self.reloc.contains(&site)
                        && let Some(target) = pointer(self.image, site)
                        && !self.propose_owned(
                            start_id,
                            target,
                            site,
                            OwnedSource::CodeImmediate,
                            false,
                        )
                    {
                        body.cut = true;
                        break;
                    }
                }
                match i.flow_control() {
                    FlowControl::Call => {
                        if let Some(target) = i
                            .near()
                            .filter(|t| *t != next && self.image.is_code_rva(*t))
                            && !self.propose(start_id, target, at)
                        {
                            body.cut = true;
                            break;
                        }
                        segment = self.proposals.len();
                        weak = true;
                        after_call = true;
                        strong = false;
                        at = next;
                    }
                    FlowControl::IndirectCall => {
                        segment = self.proposals.len();
                        weak = true;
                        after_call = true;
                        strong = false;
                        at = next;
                    }
                    FlowControl::ConditionalBranch => {
                        if !s3p2_probe!("m1")
                            && let Some(target) = i.near()
                        {
                            if !r9.push(
                                R9Event::Target(target),
                                &self.work,
                                pending.capacity(),
                                geometry.capacity(),
                            ) {
                                body.cut = true;
                                break;
                            }
                            if !walk_room(&self.work, &mut pending, geometry.capacity(), 1, &r9) {
                                body.cut = true;
                                break;
                            }
                            pending.push(PendingPath::new(
                                target, tail, weak, after_call, false, funclet, from_cxx,
                            ));
                        }
                        strong = false;
                        at = next;
                    }
                    FlowControl::UnconditionalBranch => {
                        let Some(target) = i.near() else {
                            break;
                        };
                        if !r9.push(
                            R9Event::Target(target),
                            &self.work,
                            pending.capacity(),
                            geometry.capacity(),
                        ) {
                            body.cut = true;
                            break;
                        }
                        if i.len() == 5 {
                            if self.nodes.id(target).is_some_and(|id| known.contains(id))
                                && self.unified_tail_boundary(target)
                                // S3's frozen baseline already stops at any
                                // known start. M9(h) restores the older P-1
                                // table/DirectCall-only rule in tests.
                                && (!s3p2_probe!("m9h")
                                    || self.nodes.get(&target).is_some_and(|n| n.table || n.call))
                                && !s3p2_probe!("m10")
                            {
                                let row = self.decoded.geometry_of(state) as usize;
                                // Review M2: only a stop at a root-proposed
                                // start can lose its boundary, so only its
                                // row is read again (`lost_tail_stop`).
                                if self.has_root_proposal(target) {
                                    geometry[row].1 |= STOPPED_TAIL;
                                    body.stops = true;
                                }
                                break;
                            }
                            // X86-FINALLY: not on a path an SEH scope funclet
                            // reached: there it enters the shared `__finally`
                            // body its function owns.
                            tail = !s3p2_probe!("m3") && !funclet;
                        }
                        if !walk_room(&self.work, &mut pending, geometry.capacity(), 1, &r9) {
                            body.cut = true;
                            break;
                        }
                        pending.push(PendingPath::new(
                            target, tail, weak, after_call, false, funclet, from_cxx,
                        ));
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        if !self.jumps.contains_key(&at) {
                            let site = at.saturating_add(offsets.displacement_offset() as u32);
                            let ff24 = i.memory_index_scale() == 4
                                && i.memory_index() != Register::None
                                && i.memory_base() == Register::None
                                && offsets.displacement_size() == 4
                                && self.reloc.contains(&site);
                            // X86-NOCF-D2a: a register switch with a proven
                            // bound follows its table too, at most that many
                            // entries; its bound is read once, here.
                            let (table, bound) = if ff24 {
                                (pointer(self.image, site), None)
                            } else if i.op0_kind() == OpKind::Register {
                                match self.reg_switch(at) {
                                    Ok((Some(g), _)) => (Some(g.table), Some(g.bound as u16)),
                                    Ok((None, _)) => (None, None),
                                    Err(()) => {
                                        body.cut = true;
                                        break;
                                    }
                                }
                            } else {
                                (None, None)
                            };
                            let bound = bound.unwrap_or(MAX_X86_JUMP_TABLE_ENTRIES as u16);
                            // A new jump adds one row (C1 part 2).
                            if !self.hold_dispatch(0, 1) {
                                body.cut = true;
                                break;
                            }
                            if let Some(table) = table {
                                self.tables_seen.insert(table);
                            }
                            self.jumps.insert(
                                at,
                                table.map(|table| Jump {
                                    table,
                                    len: 0,
                                    bound,
                                    complete: false,
                                    cut_next: false,
                                }),
                            );
                        }
                        if let Some(Some(mut jump)) = self.jumps.get(&at).copied() {
                            // X86-TABLE-ORDER: the jump reads under its own
                            // cap (`Jump::bound`), as the revision nocf-k
                            // caches a table's read per (table, cap): what it
                            // follows is what it would follow had it read
                            // the table first. A replay pushes its prefix; a
                            // first read at most its cap.
                            let most = if jump.complete {
                                jump.len as usize
                            } else {
                                jump.bound as usize
                            };
                            if !walk_room(&self.work, &mut pending, geometry.capacity(), most, &r9)
                            {
                                body.cut = true;
                                break;
                            }
                            let work = self.work.clone();
                            let pending_capacity = pending.capacity();
                            let geometry_capacity = geometry.capacity();
                            let mut r9_cut = false;
                            let (entries, cut) = self.dispatch(&mut jump, |target| {
                                if r9.push(
                                    R9Event::Target(target),
                                    &work,
                                    pending_capacity,
                                    geometry_capacity,
                                ) {
                                    pending.push(PendingPath::new(
                                        target, false, weak, after_call, false, funclet, from_cxx,
                                    ));
                                } else {
                                    r9_cut = true;
                                }
                            });
                            body.cut |= cut || r9_cut;
                            self.max_table = self.max_table.max(entries);
                            if entries == MAX_X86_JUMP_TABLE_ENTRIES && jump.cut_next {
                                self.table_cuts.insert(jump.table);
                                body.cut = true;
                            }
                            self.jumps.insert(at, Some(jump));
                        }
                        break;
                    }
                    FlowControl::Next | FlowControl::XbeginXabortXend => at = next,
                    FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                }
            }
            if body.cut {
                break;
            }
        }
        let mut pc = self.profile.clock();
        // Immutable bytes give one length per address. OR the path strength
        // flags exactly as the previous BTreeMap did, in the same RVA order.
        if self.profile.enabled {
            self.profile.walk_work[0] += 1;
            self.profile.walk_work[1] +=
                u64::from(!r9.targets.is_empty() || !r9.violations.is_empty());
            self.profile.walk_work[2] += (r9.targets.len() + r9.violations.len()) as u64;
            self.profile.walk_work[3] += r9.violations.len() as u64;
        }
        let clock = self.profile.clock();
        // R9 can mark proposals this walk made, which a check during the walk
        // may have counted: each is taken off the count first (review I1).
        body.cut |= !r9.finish(
            &mut self.proposals,
            &mut self.stride,
            self.tail_memo.get_mut(),
            &self.nodes,
        );
        self.release_tail_memo();
        self.profile.walk_r9 += elapsed(clock);
        r9.end();
        self.walk_r9 = r9;
        self.work.hold(
            Held::Walk,
            walk_bytes(pending.capacity(), geometry.capacity()),
        );
        // S3-V lever 6: a walk's rows are a few ascending runs (each path
        // pushes its fresh instructions in address order), which the stable
        // sort merges rather than partitions. Up to `STACK_SORTED_ROWS` rows
        // its scratch is its own 4 KiB on the stack, never the heap; a longer
        // walk keeps the in-place sort. Equal keys would be one address,
        // whose flags the loop below ORs in any order, so the rows kept are
        // the same either way.
        if geometry.len() <= STACK_SORTED_ROWS {
            geometry.sort_by_key(|&(at, _)| at);
        } else {
            geometry.sort_unstable_by_key(|&(at, _)| at);
        }
        // The claim above, checked: a walk pushes a row only for a state with
        // none (`geometry_of`), so the keys are unique and the sorted rows are
        // strictly ascending; the two sorts give one permutation.
        debug_assert!(
            geometry.windows(2).all(|w| w[0].0 < w[1].0),
            "a walk's geometry rows are not strictly ascending by address"
        );
        let mut kept = 0;
        for index in 0..geometry.len() {
            let (at, flags) = geometry[index];
            if kept != 0 && geometry[kept - 1].0 == at {
                geometry[kept - 1].1 |= flags;
            } else {
                geometry[kept] = (at, flags);
                kept += 1;
            }
        }
        geometry.truncate(kept);
        let mut previous_end = None;
        // C1c part 1: the body's room in the arena, once, within the
        // ceiling; refused, the body is cut with none of its instructions.
        let work = &self.work;
        if !self.bodies.room(geometry.len(), |during, bytes| {
            work.grow(Held::Bodies, during, bytes)
        }) {
            body.cut = true;
        } else {
            for &(at, flags) in &geometry {
                if self.stride.tick() {
                    body.cut = true;
                    break;
                }
                // X86-H9: a stop row is found again by its address, not by
                // a scan of every row (`lost_tail_stop`).
                if flags & STOPPED_TAIL != 0 {
                    body.stop_rows.push(at);
                }
                let end = at.saturating_add(u32::from(flags & 15));
                if flags & 0x10 != 0 && body.self_bad.is_none() {
                    if previous_end.is_some_and(|old| old > at) {
                        body.self_bad = Some(at);
                    }
                    previous_end = Some(end);
                }
                self.bodies.push_reserved(at, flags);
            }
        }
        self.peak_walk = self.peak_walk.max(local);
        body.bytes = local;
        // Review L6: a cut is set only on this walk's own proposals, which
        // support has not indexed yet, so an indexed proposal's cut is final.
        // Review M3: a broken check cuts locally and marks no indexed one.
        let indexed = self.support.indexed();
        if !self
            .work
            .holds(first_proposal >= indexed, Invariant::ProposalsAfterWalk)
        {
            body.cut = true;
        }
        // C1 finding 1: the start's node, found at the walk's start.
        let node = self.work.found(
            (start_id != u32::MAX).then_some(start_id as usize),
            Invariant::WalkedStartIsNode,
        );
        // C1 finding 4: a second walk of a node is refused before its
        // proposals could be published, so they are cut as a cut walk's are.
        let first = node.is_some_and(|id| {
            self.work
                .holds(!self.bodies.walked(id) || revisit, Invariant::BodyOnce)
        });
        if !first {
            body.cut = true;
        }
        if body.cut {
            let from = first_proposal.max(indexed);
            let memo = self.tail_memo.get_mut();
            for (index, proposal) in self.proposals[from..].iter_mut().enumerate() {
                if self.stride.tick() {
                    break;
                }
                memo.lost(from + index, proposal, &self.nodes);
                proposal.status |= PROPOSAL_CUT;
            }
            self.release_tail_memo();
        }
        geometry.clear();
        self.walk_geometry = geometry;
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        {
            self.probes.walk_pending_peak = self.probes.walk_pending_peak.max(pending.capacity());
        }
        pending.clear();
        pending.shrink_to(WALK_PENDING_RETAINED);
        // A release: what the stack keeps between walks.
        self.work.hold(
            Held::Walk,
            walk_bytes(pending.capacity(), self.walk_geometry.capacity()),
        );
        self.walk_pending = pending;
        // Review M3: a second walk of a node is refused (its rows dropped),
        // never stored over the first; so is a walk with no node.
        match node {
            Some(id) if first => {
                let limit = if invariant_injected(Invariant::ArenaIndex) {
                    0
                } else {
                    u32::MAX as usize
                };
                let work = &self.work;
                let hold = |during, bytes| work.grow(Held::Bodies, during, bytes);
                let finished = if revisit {
                    self.bodies.finish_again(id, start, body, limit, hold)
                } else {
                    self.bodies.finish(id, start, body, limit, hold)
                };
                self.work
                    .verdict(finished != bodies::Finish::Overflow, Invariant::ArenaIndex);
            }
            _ => self.bodies.discard(),
        }
        self.profile.part("w_tail", &mut pc);
    }

    /// Bytes held by the per-jump dispatch cache and the reused walk stack.
    /// `Jump` is `Copy`, so the map's own table is all the jumps hold.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    fn retained_dispatch_bytes(&self) -> usize {
        self.jumps.capacity() * std::mem::size_of::<(u32, Option<Jump>)>()
            + self.walk_pending.capacity() * std::mem::size_of::<PendingPath>()
    }

    /// The bytes held by the structures whose counts follow instruction
    /// work and decodes (the memory statement in `limits.rs`): the decode
    /// cache, the body arena, the proposals and their adjacency, and the
    /// dispatch caches, each from its own capacities. The hostile fixtures'
    /// memory figure.
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    fn retained_bytes(&self) -> u64 {
        use std::mem::size_of;
        self.decoded.retained_bytes()
            + self.bodies.retained_bytes()
            + (self.proposals.capacity() * size_of::<Proposal>()) as u64
            + (self.root_proposals.capacity() * size_of::<sources::Root>()) as u64
            + self.support.retained_bytes()
            + (self.tables.capacity() * size_of::<(u32, Option<u32>)>()) as u64
            + self.retained_dispatch_bytes() as u64
    }

    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    fn state(&mut self) -> Vec<(u32, Node)> {
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        let mut out = Vec::new();
        for (&at, node) in &self.nodes {
            if self.stride.tick() {
                break;
            }
            out.push((at, node.clone()));
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::State, clock);
        out
    }

    /// Rejudge proposals against immutable published facts, then resolve support,
    /// containment and support again. A returned address needs its first walk.
    fn judge(&mut self) -> Vec<u32> {
        let mut pc = self.profile.clock();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        // Review L6/M3: proposals are append-only, so the indexed prefix is
        // still there; broken, a local named cut.
        if !self.work.holds(
            self.support.indexed() <= self.proposals.len(),
            Invariant::ProposalsAppendOnly,
        ) || !self.support.sync(
            &self.proposals,
            &self.nodes,
            &mut self.stride,
            &self.table_slots,
        ) {
            return Vec::new();
        }
        self.profile.part("support_sync", &mut pc);
        for &id in self.support.source_changes() {
            self.nodes.note_source(id as usize);
        }
        self.refresh_roots();
        self.profile.part("roots", &mut pc);
        self.refresh_owned_sources(0);
        self.profile.part("owned_all", &mut pc);
        // `tick` asks only every so often, so a pass entered after a cancel
        // would run on: a pass that makes a list as long as the nodes is not
        // entered. Here `prepare`; `demote` stops at its refresh, and the last
        // refresh below stands before the next walks' list.
        if self.checkpoint.was_cancelled()
            || !self
                .judgement
                .prepare(&self.nodes, &mut self.support, &mut self.stride)
        {
            return Vec::new();
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Evidence, clock);
        self.profile.part("sync", &mut pc);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        // Each node's local judgement is independent of every other node's.
        // A node neither dirty nor edited since the last pass already holds
        // what this pass would restore, so only those two journals are read.
        let mut ids = self.nodes.drain(nodes::REASON);
        ids.extend(self.support.take_dirty());
        // A cancel leaves the list partial: the loop below has none to read.
        if !levels::sort_dedup_ids_under(&mut ids, self.checkpoint) {
            ids.clear();
        }
        for id in ids {
            if self.stride.tick() {
                break;
            }
            let id = id as usize;
            let at = self.nodes.address(id);
            self.nodes.edit(id, |node| {
                if node.table {
                    return;
                }
                if !self.support.evidence[id]
                    && let Some(
                        reason @ (Reason::ScopeFunclet { .. } | Reason::ProposerDemoted { .. }),
                    ) = self.support.root_reason[id]
                {
                    node.reason = Some(reason);
                    node.rule = reason_rule(reason);
                    node.accepted = false;
                    self.first_sites[id] = [u32::MAX; 3];
                    self.source_inputs[id] &= 7;
                    self.source_stamps[id] = sources::Publication::default();
                    self.judgement.local[id] = Some(node.clone());
                    self.support.dirty[id] = false;
                    return;
                }
                if let Some(Some(R3Row {
                    decode: Some((_, facts)),
                    ..
                })) = self.r3.get(id)
                    && facts.mnemonic() == Mnemonic::Jmp
                    && facts.len() == 5
                    && !(s3p2_probe!("m4-forward") && self.support.has_calls(id))
                    && let Some(target) = facts.near()
                {
                    node.reason = Some(Reason::JumpThunkTarget { target });
                    node.rule = Some(Rule::R3);
                    node.accepted = false;
                    // Publish and settle the R3 decision as every other
                    // early return here does, so a later judgement reads it
                    // from the journal rather than recomputing a stale node.
                    self.judgement.local[id] = Some(node.clone());
                    self.support.dirty[id] = false;
                    return;
                }
                if matches!(node.reason, Some(Reason::JumpThunkTarget { .. })) {
                    return;
                }
                if !self.support.dirty[id] {
                    // C1 finding 1: broken, a named local cut; the node is
                    // left as it is and this round's judgement discarded.
                    let Some(local) = self
                        .work
                        .found(self.judgement.local[id].as_ref(), Invariant::LocalJudgement)
                    else {
                        return;
                    };
                    let previous_call = node.call;
                    *node = local.clone();
                    if !self.support.evidence[id] {
                        node.call = previous_call;
                    }
                    return;
                }
                let body = self.bodies.get(id);
                node.reason = body
                    .and_then(|b| b.self_bad)
                    .map(|at| Reason::BodyInconsistent { at })
                    .or_else(|| {
                        self.eh4
                            .get(&at)
                            .copied()
                            .map(|owner| Reason::ScopeFunclet { owner })
                    })
                    .or_else(|| data(&self.data, at).then_some(Reason::Data))
                    .or_else(|| {
                        self.funclets
                            .get(&at)
                            .copied()
                            .map(|owner| Reason::ScopeFunclet { owner })
                    })
                    .or_else(|| {
                        body.and_then(|b| {
                            b.bad
                                .map(|at| Reason::BodyInconsistent { at })
                                .or_else(|| b.cut.then_some(Reason::NotJudged))
                        })
                    })
                    .or_else(|| {
                        (!self.support.evidence[id])
                            .then_some(self.support.root_reason[id])
                            .flatten()
                    })
                    .or_else(|| {
                        (!self.support.evidence[id])
                            .then(|| self.support.refusal(id))
                            .flatten()
                    });
                node.rule = node.reason.and_then(|reason| match reason {
                    Reason::BodyInconsistent { .. } => body
                        .and_then(|b| {
                            if b.self_bad.is_some() {
                                Some(Rule::R6b)
                            } else {
                                b.bad_rule
                            }
                        })
                        .or_else(|| self.support.invalid[id].then_some(Rule::R9)),
                    other => reason_rule(other),
                });
                node.accepted = node.reason.is_none() && self.support.evidence[id];
                if self.support.evidence[id] {
                    node.call = self.support.has_call_evidence(id);
                }
                self.judgement.local[id] = Some(node.clone());
                self.support.dirty[id] = false;
            });
        }
        // This pass's own edits are exactly the restored or recomputed state.
        self.nodes.clear(nodes::REASON);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Reason, clock);
        self.profile.part("reason", &mut pc);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        self.r4();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::R4, clock);
        self.profile.part("r4", &mut pc);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        self.nodes.set_viable(&mut self.stride);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Viable, clock);
        self.profile.part("viable", &mut pc);
        self.demote();
        let mut pc = self.profile.clock();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = self.round_profile.clock();
        // C1 finding 3: a refresh stopped part way (cancelled, or a named
        // cut) leaves the views half-refreshed: no walk is read from them.
        if self.checkpoint.was_cancelled()
            || !self.views.refresh(
                &mut self.nodes,
                &mut self.stride,
                &self.work,
                Invariant::TableBitsNext,
            )
        {
            return Vec::new();
        }
        let next = self.views.next.addresses(&self.nodes);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Next, phase_clock);
        self.profile.part("next", &mut pc);
        next
    }

    /// Three ordered passes: rooted support, implicit containment/SCC selection,
    /// then support recheck. Complete decisions are frozen on a local work cut.
    fn demote(&mut self) {
        if s3p2_probe!("m9d") {
            return;
        }
        self.demotions = [0; 3];
        self.demoted_examples.clear();
        self.residue = 0;
        // `cycles` is assigned only from a complete selection below; a cut
        // round keeps the last complete value.
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::SupportGraph, clock);
        let mut pc = self.profile.clock();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        self.demotions[0] += self.support.apply(
            &mut self.nodes,
            &mut self.demoted_examples,
            &mut self.stride,
        );
        self.refresh_owned_sources(1);
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        if self.work.cut_after_source_phase1 == Some(self.rounds) {
            self.work.cut.set(true);
            return;
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Support1, clock);
        self.profile.part("support1", &mut pc);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = self.round_profile.clock();
        if self.checkpoint.was_cancelled()
            || !self.views.refresh(
                &mut self.nodes,
                &mut self.stride,
                &self.work,
                Invariant::TableBitsSelection,
            )
        {
            return;
        }
        let mut live = std::mem::take(&mut self.views.live);
        let mut relation_changes = self.views.relation_changes(&self.nodes);
        if self.relations.is_none() {
            // A replacement discarded the complete geometry index. Rebuild
            // all owners even when their accepted/call/table inputs are equal.
            relation_changes.clear();
            relation_changes.extend((&self.nodes).into_iter().map(|(&at, _)| at));
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::LiveTables, phase_clock);
        self.profile.part("views", &mut pc);
        let clock = self.profile.clock();
        let mut graph = self.relations.take().unwrap_or_else(|| {
            // A new index starts from no marked strong starts.
            self.decoded.clear_strong();
            Relations::empty(self.work.clone(), self.checkpoint)
        });
        graph.sync_changed(
            &self.nodes,
            &self.bodies,
            &relation_changes,
            &mut self.decoded,
            self.profile.enabled,
        );
        let duration = elapsed(clock);
        self.profile.build += duration;
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.add(Phase::Relations, duration);
        self.peak_relation_entries = self
            .peak_relation_entries
            .max(self.work.entries_peak.get() as usize);
        if self.work.cut.get() || self.checkpoint.was_cancelled() {
            // A cancelled or locally bounded sync must never publish its prefix.
            graph.release();
            self.relations = None;
            return;
        }
        self.peak_relation_entries = self.peak_relation_entries.max(graph.entries());
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = self.round_profile.clock();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        if self.round_profile.clock().is_some() {
            self.round_profile.components = graph.component_diagnostic(&live);
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Diagnostics, phase_clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let graph = validation::CheckedGraph::new(graph, &self.nodes, &self.bodies, self.rounds);
        let clock = self.profile.clock();
        let selection = self.components.select(
            &live,
            &graph,
            &self.views.tables,
            &relation_changes,
            self.checkpoint,
        );
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        if let Some(object) = self.round_profile.components.as_object_mut() {
            object.insert("scc_used".into(), selection.scc_used.into());
            object.insert("scc_limit".into(), selection.scc_limit.into());
        }

        let duration = elapsed(clock);
        self.profile.select += duration;
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.add(Phase::Select, duration);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        {
            let proof_clock = self.round_profile.clock();
            graph.compare_selection(&selection, &live, &self.views.tables);
            self.round_profile.finish(Phase::Shadow, proof_clock);
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = self.round_profile.clock();
        // A locally cut or cancelled selection publishes nothing: not its
        // decisions, not its SCC accounting, not its cycle count. The
        // accounting is published only once the whole pass finished uncut.
        if self.work.cut.get() || self.checkpoint.was_cancelled() {
            self.relations = Some(retained_graph(graph));
            return;
        }
        let accounting = (
            selection.scc_used,
            selection.scc_limit,
            !selection.pending.is_empty() && selection.scc_used == selection.scc_limit,
            selection.cycles,
        );
        let demoted = selection.demoted;
        if !selection.pending.is_empty() {
            self.capped = true;
            for at in selection.pending {
                live.remove(&at);
                if self.stride.tick() {
                    self.relations = Some(retained_graph(graph));
                    return;
                }
                if let Some(n) = self.nodes.get_mut(&at)
                    && !n.table
                {
                    n.accepted = false;
                    n.reason = Some(Reason::NotJudged);
                    n.rule = Some(Rule::R7);
                }
            }
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile
            .finish(Phase::SelectMetadata, phase_clock);
        let mut pc = self.profile.clock();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = self.round_profile.clock();
        for at in demoted.keys() {
            live.remove(at);
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Survivors, phase_clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = self.round_profile.clock();
        for (&target, &owner) in &demoted {
            // A query asks on its own count, so one may have seen the cancel:
            // this loop's `tick` would make a witness a target until it asks.
            if self.stride.tick() || self.checkpoint.was_cancelled() {
                self.relations = Some(retained_graph(graph));
                return;
            }
            let reason = self.views.best(
                target,
                owner,
                &live,
                || graph.incoming(target),
                |container| graph.cause(container, target),
            );
            if let Some(n) = self.nodes.get_mut(&target) {
                n.accepted = false;
                n.reason = Some(reason);
                n.rule = if matches!(n.reason, Some(Reason::BodyInconsistent { .. })) {
                    Some(Rule::R6b)
                } else {
                    n.reason.and_then(reason_rule)
                };
                self.demotions[1] += 1;
                self.demoted_examples.insert(target);
                if self.demoted_examples.len() > 4 {
                    self.demoted_examples.pop_last();
                }
            }
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::BestCause, phase_clock);
        self.profile.part("best", &mut pc);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = self.round_profile.clock();
        self.views.live = live;
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Before, phase_clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = self.round_profile.clock();
        self.demotions[2] += if s3p2_probe!("m9j") {
            0
        } else {
            self.support.apply(
                &mut self.nodes,
                &mut self.demoted_examples,
                &mut self.stride,
            )
        };
        self.refresh_owned_sources(2);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Support2, clock);
        self.profile.part("support2", &mut pc);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = self.round_profile.clock();
        // Exactly the owners accepted before support2 and demoted by it.
        // No enumeration of every graph key and no pre-pass full snapshot.
        for &owner in &self.support.demoted {
            if self.stride.tick() {
                self.relations = Some(retained_graph(graph));
                return;
            }
            for target in graph.targets(owner) {
                if self.stride.tick() {
                    self.relations = Some(retained_graph(graph));
                    return;
                }
                self.residue += usize::from(!self.nodes.get(&target).is_some_and(|n| n.accepted));
            }
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        self.round_profile.finish(Phase::Residue, phase_clock);
        self.profile.part("residue", &mut pc);
        if !self.work.cut.get() && !self.checkpoint.was_cancelled() {
            let (used, limit, cut, cycles) = accounting;
            if u128::from(used) * u128::from(self.scc_limit.max(1))
                >= u128::from(self.scc_used) * u128::from(limit.max(1))
            {
                self.scc_used = used;
                self.scc_limit = limit;
            }
            self.scc_cut |= cut;
            self.cycles = cycles;
        }
        self.relations = Some(retained_graph(graph));
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn containment(
    live: &BTreeSet<u32>,
    graph: &BTreeMap<u32, BTreeSet<u32>>,
    tables: &BTreeSet<u32>,
    checkpoint: &Checkpoint<'_>,
) -> (BTreeMap<u32, u32>, usize, BTreeSet<u32>) {
    let result = relations::select(live, graph, tables, checkpoint);
    let frozen = validation::frozen_selection(live, graph, tables, checkpoint);
    assert_eq!(
        (
            &result.demoted,
            result.cycles,
            &result.pending,
            result.scc_used,
            result.scc_limit
        ),
        (
            &frozen.demoted,
            frozen.cycles,
            &frozen.pending,
            frozen.scc_used,
            frozen.scc_limit
        ),
        "hand graph fixture against frozen 21136b05 selection"
    );

    (result.demoted, result.cycles, result.pending)
}

fn reason_rule(reason: Reason) -> Option<Rule> {
    match reason {
        Reason::NoRelocations | Reason::MachineNotI386 => None,
        Reason::Unproven | Reason::ProposerDemoted { .. } => Some(Rule::SupportDomain),
        Reason::InsideBody { .. } | Reason::Data => Some(Rule::R1),
        Reason::ScopeFunclet { .. } => Some(Rule::R2),
        Reason::JumpThunkTarget { .. } => Some(Rule::R3),
        Reason::ImportThunk { .. } => Some(Rule::R4),
        Reason::Overlap { .. } => Some(Rule::R5),
        Reason::BodyInconsistent { .. } => None,
        Reason::NotJudged => Some(Rule::R7),
        Reason::NotInGuardTable => Some(Rule::R8),
    }
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
pub(super) fn discover(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
) -> Output {
    discover_ordered(image, known, budget, checkpoint, false)
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn discover_ordered(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    reverse: bool,
) -> Output {
    discover_with_work(
        image,
        known,
        budget,
        checkpoint,
        reverse,
        Rc::new(Work::for_image(image, budget.byte_limit)),
        0,
    )
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn discover_with_work(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    reverse: bool,
    work: Rc<Work>,
    initial_scope: u64,
) -> Output {
    discover_with_metadata(
        image,
        known,
        budget,
        checkpoint,
        reverse,
        work,
        initial_scope,
        &[],
        false,
    )
}

/// Private corpus order control; ordinary builds have no environment seam.
#[cfg(any(test, rdex_x86_order_probe))]
fn reverse_walks(value: Option<&str>) -> bool {
    value == Some("1")
}

#[cfg(test)]
#[cfg(rdex_x86_lab)]
fn discover_metadata(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    metadata: &[super::DataSymbol],
    has_cf: bool,
) -> Output {
    discover_scaled(image, known, budget, checkpoint, metadata, has_cf, 1)
}

/// Discovery of `image` at the caller's `work_scale` (`Work::scaled`).
pub(super) fn discover_scaled(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    metadata: &[super::DataSymbol],
    has_cf: bool,
    work_scale: u32,
) -> Output {
    #[cfg(any(test, rdex_x86_order_probe))]
    let reverse = reverse_walks(std::env::var("RDEX_X86_REVERSE_WALKS").ok().as_deref());
    #[cfg(not(any(test, rdex_x86_order_probe)))]
    let reverse = false;
    discover_with_metadata(
        image,
        known,
        budget,
        checkpoint,
        reverse,
        Rc::new(Work::for_image(image, budget.byte_limit).scaled(work_scale)),
        0,
        metadata,
        has_cf,
    )
}

#[allow(clippy::too_many_arguments)]
fn discover_with_metadata(
    image: &PeImage,
    known: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
    reverse: bool,
    work: Rc<Work>,
    initial_scope: u64,
    metadata: &[super::DataSymbol],
    has_cf: bool,
) -> Output {
    let total_clock = std::env::var_os("RDEX_X86_PROFILE").map(|_| Instant::now());
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    let scale_is_default = work.scale == 1;
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    let s3_shadow_enabled = validation::shadow_enabled() && scale_is_default;
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    let s3_shadow_enabled = s3_shadow_enabled && work.s3_shadow;
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    let mut s3_shadow = s3_shadow_enabled.then(|| {
        validation::s3::Shadow::new(image, known, budget, metadata, initial_scope, reverse)
    });
    work.watch(checkpoint);
    round_probe(&work);
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut nodes = Nodes::default();
    for &at in known {
        if stride.tick() {
            break;
        }
        // C1 part 2: a root is a node within the retained-bytes ceiling; a
        // refusal is the named local cut, and no round runs after it.
        if !work.hold(Held::Nodes, (nodes.len() as u64 + 1) * NODE_BYTES) {
            break;
        }
        nodes.insert(
            at,
            Node {
                table: true,
                accepted: true,
                ..Node::default()
            },
        );
    }
    nodes.seal_roots();
    // C1 part 2: the sites go straight from the blocks into a bitset over
    // the held bytes, and its bits and the code bits are made only within
    // the retained-bytes ceiling. C1c part 3: all of it, the blocks read
    // from .reloc included, is admitted before any of it is made, from
    // sizes known first: the stretches and code chunks counted over the
    // image's runs, and the read bounded by the directory's declared size,
    // which lies inside the image. Refused, nothing is read and the round
    // loop never starts.
    let (stretches, words) = Sites::layout(image, checkpoint);
    let (chunk_count, bit_words) = Bits::layout(image, checkpoint);
    let directory = image.data_directory(5).map_or(0, |(_, size)| size);
    let made = work.hold(
        Held::Relocations,
        relocation_read_bound(directory)
            + stretches as u64 * vec_unit(std::mem::size_of::<(u32, u32, usize)>())
            + words as u64 * 8
            + chunk_count as u64
                * (vec_unit(8) + std::mem::size_of::<(u32, u32, Vec<u64>)>() as u64)
            + bit_words as u64 * 8
            + (4 + chunk_count as u64) * LARGE_BLOCK_SLACK,
    );
    let (readable, blocks, notes) = if made {
        let read = relocation_blocks(image);
        let readable = read.is_ok();
        let (blocks, notes) = read.unwrap_or_default();
        (readable, blocks, notes)
    } else {
        (false, Vec::new(), Vec::new())
    };
    let degraded = notes
        .iter()
        .any(|n| Refusal::from(n.clone()).severity >= diagnostics::Severity::Degraded);
    let mut reloc = if made {
        Sites::over(image, checkpoint)
    } else {
        Sites::default()
    };
    let mut bits = Bits::new(if made {
        Bits::chunks(image, checkpoint)
    } else {
        Vec::new()
    });
    // Refused, the round loop never starts and no candidate is made, so
    // the domain, which only names candidates, reads nothing.
    let any_highlow = false;
    if made {
        reloc.fill(blocks, &mut stride);
        // The sites in zero fill, known only now, by their capacity; the
        // blocks are freed.
        work.hold(Held::Relocations, relocation_bytes(&reloc, &bits));
        let mut at = 0;
        while let Some(site) = reloc.next_from_checked(at, &mut || stride.tick()) {
            if stride.tick() {
                break;
            }
            bits.set(site);
            let Some(next) = site.checked_add(1) else {
                break;
            };
            at = next;
        }
    }
    let has_reloc = readable
        && !degraded
        && !image.relocations_are_stripped()
        && image.data_directory(5).is_some()
        && (!reloc.is_empty() || any_highlow);
    // C1d part 3: a boundary of the counted-bytes probe, so the read's
    // admission is held to its own interval, not to the scan's.
    round_probe(&work);
    let mut e = Engine {
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        round_profile: validation::RoundProfile::new(),
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        validation_enabled: validation::shadow_enabled() && scale_is_default,
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        proposal_rvas: Vec::new(),
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        walking: 0,
        relations: None,
        profile: Profile {
            enabled: total_clock.is_some(),
            ..Profile::default()
        },
        image,
        checkpoint,
        stride,
        budget,
        nodes,
        views: Views::default(),
        decoded: Decoded::default(),
        components: Components::default(),
        support: Support::default(),
        judgement: Judgement::default(),
        entries: r4::Entries::default(),
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        probes: Probes::default(),
        walk_pending: Vec::new(),
        walk_geometry: Vec::new(),
        walk_r9: R9Events::default(),
        root_count: known.len(),
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        validation_residue: 0,
        bodies: Bodies::default(),
        proposals: Vec::new(),
        root_proposals: Vec::new(),
        roots_dirty: true,
        cxx_slots: BTreeMap::new(),
        tail_memo: RefCell::new(sources::TailMemo::default()),
        has_cf,
        first_sites: Vec::new(),
        source_inputs: Vec::new(),
        source_stamps: Vec::new(),
        source_ticks: [0; 4],
        source_clock: 0,
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        source_reference: validation::s3::SourceReference::default(),
        source_prefix: [0; 4],
        r3: Vec::new(),
        reloc,
        has_reloc,
        reloc_refused: !made,
        bits,
        data: Vec::new(),
        data_generation: 1,
        data_bytes: 0,
        table_slots: BTreeSet::new(),
        tables: AddressMap::default(),
        jumps: AddressMap::default(),
        stretch: None,
        tables_seen: BTreeSet::new(),
        table_slot_reads: 0,
        table_lookahead_reads: 0,
        iat: None,
        scope: BTreeMap::new(),
        cxx: BTreeMap::new(),
        anchors: BTreeMap::new(),
        fs: BTreeMap::new(),
        eh4: BTreeMap::new(),
        funclets: BTreeMap::new(),
        scope_visits: initial_scope,
        rounds: 0,
        max_table: 0,
        table_cuts: BTreeSet::new(),
        long_walk_starts: Vec::new(),
        demotions: [0; 3],
        demoted_examples: BTreeSet::new(),
        cycles: 0,
        residue: 0,
        capped: false,
        rounds_cut: false,
        work,
        scan_scope: [0; 2],
        cache_collisions: BTreeSet::new(),
        scope_anchors: Vec::new(),
        eh_bytes: 0,
        peak_walk: 0,
        peak_scope_table: 0,
        scc_used: 0,
        scc_limit: 0,
        scc_cut: false,
        scope_cut: false,
        decode_cut: false,
        peak_relation_entries: 0,
        auxiliary_bytes: [0; STAGES.len()],
        auxiliary_visits: [0; STAGES.len()],
        scan_spending: BTreeMap::new(),
        diagnostics: Diagnostics::new(),
    };
    // Table roots are immutable: the walk reads their bit from the entry.
    // Their entries go through the allowance too (C1 finding 6): a refusal
    // is the named local cut, and no round runs after it.
    for &at in known {
        let Some(id) = e.entry_id(at) else {
            break;
        };
        e.decoded.set_flags(id, cache::TABLE_ROOT);
    }
    let facts_clock = e.profile.clock();
    e.facts();
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    let collect_sources = !e.work.s2_sources;
    #[cfg(not(all(test, rdex_x86_lab)))]
    let collect_sources = true;
    if collect_sources {
        let mut clock = e.profile.clock();
        e.relocated(metadata);
        // X86-H9 (`x86_recall_h9.rs`, `h9-pre`): every dispatch table a
        // relocated `jmp [disp32 + index*4]` names is read before the first
        // round.
        e.read_dispatch_tables();
        sources::order_root_sources(&mut e.root_proposals, checkpoint);
        e.profile.part("source_init", &mut clock);
    }
    // C1d part 3: the scan's interval ends here for the probe.
    round_probe(&e.work);
    if let Some(clock) = facts_clock {
        eprintln!(
            "x86 facts: {:.6}s {}",
            clock.elapsed().as_secs_f64(),
            e.decoded.stats()
        );
    }
    let mut pending = Vec::new();
    for &at in known {
        if e.stride.tick() {
            break;
        }
        pending.push(at);
    }
    // Review L6: the EH4 targets are fixed by the scan, before any round:
    // the count in every build, the whole map in the tests.
    let eh4_targets = e.eh4.len();
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    let eh4_scanned = e.eh4.clone();
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    let mut proposals_seen: Vec<(u32, u32, bool)> = Vec::new();
    let mut converged = false;
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    if let Some(seam) = e.work.round_seam {
        seam(&mut e, Some(&mut pending));
    }
    for round in 0..MAX_X86_PROMOTION_ROUNDS {
        // Review M3: checked in every build; broken, a local named cut. The
        // tests break it by corrupting the targets themselves.
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        if invariant_injected(Invariant::Eh4Fixed) {
            e.eh4.insert(u32::MAX, 0);
        }
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        let by_value = e.eh4 == eh4_scanned;
        #[cfg(not(all(test, rdex_x86_lab)))]
        let by_value = true;
        let fixed = e.eh4.len() == eh4_targets && by_value;
        if !e.work.verdict(fixed, Invariant::Eh4Fixed) {
            break;
        }
        // Review L6, in the tests: every proposal of an earlier round,
        // its cut flag included, is unchanged; new ones are appended.
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        {
            let now: Vec<_> = e
                .proposals
                .iter()
                .map(|p| (p.owner(&e.nodes), p.target(&e.nodes), p.cut()))
                .collect();
            assert!(
                now.starts_with(&proposals_seen),
                "proposals are append-only, with a final cut"
            );
            proposals_seen = now;
        }
        if checkpoint.poll() || e.budget.left < 15 || e.work.cut.get() {
            break;
        }
        // Opt-in per-round wall split for ordinary builds (RDEX_X86_PROFILE).
        let round_clock = e.profile.clock();
        let round_start = (
            e.profile.walk,
            e.profile.judge,
            e.profile.build,
            e.profile.select,
            e.bodies.len(),
            e.proposals.len(),
        );
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.reset();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let proposals_before = e.proposals.len();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = e.round_profile.clock();
        e.rounds = round + 1;
        if round != 0 {
            // One stamp advance expires the shared per-round decode memo.
            // Slot contents are immutable; keep positive and negative cache
            // entries across rounds, unlike that memo.
            e.decoded.next_round();
        }
        // Held bytes at their count at each round's start: this releases a
        // read-time reservation (`hold_eh_while`) that a read kept nothing
        // from. Since X86-NOCF-D2a; X86-TABLE-ORDER removed the round caps it
        // also released, and keeps the release.
        let released = e.hold_dispatch(0, 0);
        debug_assert!(released, "a release is always held");
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        if e.validation_enabled {
            e.reference_round_entry();
        }
        e.nodes.begin();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let before = e.state();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.finish(Phase::RoundBegin, phase_clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = e.round_profile.clock();
        // C1 finding 3: a refresh stopped part way (cancelled, or a named
        // cut) leaves the boundaries half-refreshed: no walk reads them. A
        // cut goes on to the rollback below; a cancel stops here.
        if !e.views.refresh(
            &mut e.nodes,
            &mut e.stride,
            &e.work,
            Invariant::TableBitsRoundStart,
        ) {
            if !e.work.cut.get() {
                break;
            }
            pending.clear();
        }
        let boundaries = std::mem::take(&mut e.views.boundaries);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.finish(Phase::Boundaries, phase_clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = e.round_profile.clock();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.finish(Phase::Settled, phase_clock);
        let had_walks = !pending.is_empty();
        if reverse {
            pending.reverse();
        }
        let clock = e.profile.clock();
        let round_walks = std::mem::take(&mut pending);
        for &at in &round_walks {
            if e.stride.tick() {
                break;
            }
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            {
                e.round_profile.walks += 1;
            }
            e.walk_scheduled(at, &boundaries);
            if checkpoint.was_cancelled() {
                break;
            }
            let mut pc = e.profile.clock();
            e.views.body_added(&mut e.nodes, at);
            e.judgement.pending.push(at);
            if s3p2_probe!("m7a") {
                e.nodes.order();
                let _ = e.judge();
            }
            e.profile.part("w_store", &mut pc);
            if e.work.cut.get() {
                break;
            }
        }
        e.views.boundaries = boundaries;
        // A cancel ends the round here: no judgement, nothing captured for one.
        if checkpoint.was_cancelled() {
            break;
        }
        let duration = elapsed(clock);
        e.profile.walk += duration;
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.add(Phase::Walk, duration);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let clock = e.round_profile.clock();
        let mut pc = e.profile.clock();
        // Slots only accumulate, and every new one is journaled for the next
        // judgement: without one, the published intervals are unchanged.
        if !e.judgement.data_slots.is_empty() {
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            let previous = e.data.clone();
            let mut marks = Vec::new();
            for &slot in &e.table_slots {
                if e.stride.tick() {
                    break;
                }
                marks.push((slot, slot.saturating_add(4)));
            }
            e.data = super::discovery::merged_under(marks, checkpoint);
            // A cancel in that merge: the node order and the judgement's
            // lists are as long as the nodes, and the intervals are partial.
            if checkpoint.was_cancelled() {
                break;
            }
            e.data_generation += 1;
            // Review L6: slots only accumulate, so the published data bytes
            // only grow (one pass over intervals just built).
            let bytes: u64 = e.data.iter().map(|&(lo, hi)| u64::from(hi - lo)).sum();
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            let superset = previous.iter().all(|&(lo, hi)| {
                let i = e.data.partition_point(|r| r.0 <= lo);
                i > 0 && hi <= e.data[i - 1].1
            });
            #[cfg(not(all(test, rdex_x86_lab)))]
            let superset = true;
            let grew = bytes >= e.data_bytes && superset;
            // Review M3: broken, a local named cut (the judgement below is
            // skipped and the last complete one kept).
            e.work.holds(grew, Invariant::DataMarksGrow);
            e.data_bytes = bytes;
        }
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.finish(Phase::Data, clock);
        e.profile.part("data", &mut pc);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = e.round_profile.clock();
        e.nodes.order();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.finish(Phase::Order, phase_clock);
        e.profile.part("order", &mut pc);

        let source_rollback = if !e.work.cut.get() {
            source_rollback::SourceRollback::capture(&mut e)
        } else {
            None
        };
        if !e.work.cut.get() {
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            let mut shadow_budget = e.budget.clone();
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            let mut shadow = e.validation_enabled.then(|| e.fork(&mut shadow_budget));
            let clock = e.profile.clock();
            pending = e.judge();
            // As the frozen lab does, every judgement re-examines the accepted
            // owners' remembered stops, not only one that found a new slot: an
            // owner refused when its stop's boundary was lost and accepted in a
            // later round still owes its replay. With no slot, none is lost.
            if !e.cxx_slots.is_empty() {
                e.schedule_lost_tails(&mut pending);
            }
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            {
                e.validation_residue += e.residue;
            }
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            if let Some(reference) = shadow.as_mut() {
                #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
                let phase_clock = e.round_profile.clock();
                let mut expected_next = reference.judge_full();
                if !reference.cxx_slots.is_empty() {
                    reference.schedule_lost_tails(&mut expected_next);
                }
                validation::compare(&e, reference, &pending, &expected_next);
                if !e.work.cut.get() && !reference.work.cut.get() {
                    reference.remember_reference_decisions();
                    e.source_reference = reference.source_reference.clone();
                }
                #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
                e.round_profile.finish(Phase::Shadow, phase_clock);
            }
            e.profile.judge += elapsed(clock);
        } else {
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            if e.validation_enabled {
                eprintln!(
                    "x86 shadow: round={} local cut; checking rollback contract",
                    e.rounds
                );
            }
        }
        #[cfg(test)]
        #[cfg(rdex_x86_lab)]
        validation::record(&e, &pending);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        if let Some(shadow) = s3_shadow.as_mut().filter(|_| !e.work.cut.get()) {
            shadow.check(e.rounds, &e.state(), &pending);
            #[cfg(test)]
            #[cfg(rdex_x86_lab)]
            e.work.s3_shadow_rounds.set(shadow.checked());
        }
        // A cancel in the judgement, a wait in a cut sync's release included:
        // nothing of this round is kept, so neither a rollback's lists, as long
        // as the round and the bodies, nor the next round's publication.
        if checkpoint.was_cancelled() {
            checkpoint.release(source_rollback);
            break;
        }
        if e.work.cut.get() {
            if let Some(saved) = source_rollback {
                saved.restore(&mut e);
            }
            e.work.hold(Held::SourceRollback, 0);
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            let cut_state = e
                .validation_enabled
                .then(|| validation::s3::CutState::new(&e, &round_walks));
            // Freeze the last complete judgement. Only unsettled work is refused.
            // Only a cut needs a frozen rollback set. A body first walked in
            // this round was not settled at its entry, even if it finished.
            let new_walks: BTreeSet<_> = round_walks.into_iter().collect();
            let settled_bodies = e
                .bodies
                .iter()
                .filter_map(|(at, b)| {
                    (!b.cut
                        && !new_walks.contains(&at)
                        && e.nodes.published(at).is_some_and(|n| n.accepted))
                    .then_some(at)
                })
                .collect();
            e.nodes.rollback(&settled_bodies, &e.eh4, &mut e.stride);
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            if let Some(expected) = cut_state.filter(|_| !checkpoint.was_cancelled()) {
                expected.check(&e);
            }
            #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
            {
                s3_shadow = None;
            }
            e.capped = true;
            break;
        }
        drop(source_rollback);
        e.work.hold(Held::SourceRollback, 0);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = e.round_profile.clock();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let after = e.state();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.finish(Phase::After, phase_clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        if let Some(graph) = &e.relations
            && let Some(object) = e.round_profile.components.as_object_mut()
        {
            object.insert(
                "incoming_from_linear_calls".into(),
                graph.linear_calls.get().into(),
            );
            object.insert(
                "incoming_from_index_calls".into(),
                graph.index_calls.get().into(),
            );
            object.insert("non_call_rebuilds".into(), graph.rebuilds().into());
            object.insert("cycle_events".into(), e.cycles.into());
            object.insert("engine_scc_peak_used".into(), e.scc_used.into());
        }

        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        let phase_clock = e.round_profile.clock();
        let changed = e.nodes.finish();
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.finish(Phase::Publish, phase_clock);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        e.round_profile.write(
            e.rounds,
            &before,
            &after,
            e.proposals.len() - proposals_before,
        );
        if let Some(clock) = round_clock {
            let (walk, judge, build, select, bodies, proposals) = round_start;
            eprintln!(
                "x86 round {}: wall={:.6} walk={:.6} judge={:.6} relations={:.6} select={:.6} walks={} proposals={} nodes={}",
                e.rounds,
                clock.elapsed().as_secs_f64(),
                (e.profile.walk - walk).as_secs_f64(),
                (e.profile.judge - judge).as_secs_f64(),
                (e.profile.build - build).as_secs_f64(),
                (e.profile.select - select).as_secs_f64(),
                e.bodies.len() - bodies,
                e.proposals.len() - proposals,
                e.nodes.len()
            );
        }
        round_probe(&e.work);
        if !had_walks && pending.is_empty() && !changed {
            converged = true;
            break;
        }
        if e.budget.left < 15 || e.capped {
            break;
        }
    }
    #[cfg(test)]
    #[cfg(rdex_x86_lab)]
    if let Some(seam) = e.work.round_seam {
        seam(&mut e, None);
    }
    round_probe(&e.work);
    e.rounds_cut = e.rounds == MAX_X86_PROMOTION_ROUNDS && !converged;
    // Id order: the mutable node iteration yields rows by id.
    for (id, (_, n)) in (&mut e.nodes).into_iter().enumerate() {
        if e.stride.tick() {
            break;
        }
        let body = e.bodies.get(id);
        if !n.table
            && ((body.is_some_and(|b| b.cut) && n.reason.is_none())
                || (n.accepted && body.is_none()))
        {
            n.accepted = false;
            n.reason = Some(Reason::NotJudged);
            n.rule = Some(Rule::R7);
        }
    }
    // X86-FINISH: nothing after the last round reads the decode cache or
    // the containment index (the output reads the nodes, their sources and
    // the proposals; the notes and the profile read the counts kept here),
    // so both are freed before the output is made, not after it: the
    // output's rows no longer sit on top of them at the build's peak. What
    // they held stays counted as before (the containment index's count ends
    // where it used to, below; the decode cache's never did), so the
    // retained-bytes ceiling, PE0372's admission and PE0370 answer exactly
    // as they did: the count stays an upper bound on what is live.
    let decoded_counts = (e.decoded.entries(), e.decoded.pages());
    let decoded_stats = total_clock.map(|_| e.decoded.stats()).unwrap_or_default();
    let rebuilds = e.relations.as_ref().map_or(0, Relations::rebuilds);
    let had_relations = e.relations.is_some();
    if let Some(graph) = e.relations.take() {
        graph.free_counted();
    }
    checkpoint.release(std::mem::take(&mut e.decoded));
    if !e.work.cut.get() && !checkpoint.was_cancelled() {
        e.refresh_owned_sources(3);
        #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
        if e.validation_enabled {
            e.reference_sources(3);
            e.compare_source_sites();
        }
    }
    e.materialize_owned_sources();
    let mut out = Output {
        accepted: Vec::new(),
        candidates: Vec::new(),
        diagnostics: Diagnostics::new(),
        rules: BTreeMap::new(),
        usage: super::X86DiscoveryTrace::default(),
    };
    let mut output_clock = e.profile.clock();
    let mut root_comparisons = 0u64;
    let mut reasons = BTreeMap::new();
    let mut suspect_starts = 0usize;
    let mut suspect_first = [0u32; 4];
    for (&at, n) in &e.nodes {
        if e.stride.tick() || checkpoint.was_cancelled() {
            break;
        }
        if n.table {
            continue;
        }
        let mut evidence = Vec::new();
        if let Some(sites) = e.nodes.id(at).and_then(|id| e.first_sites.get(id)) {
            for (source, &site) in [
                OwnedSource::DirectCall,
                OwnedSource::CodeImmediate,
                OwnedSource::JumpThunkTarget,
            ]
            .iter()
            .zip(sites)
            {
                if site != u32::MAX {
                    evidence.push(source.evidence(site));
                }
            }
        }
        let begin = e.root_proposals.partition_point(|p| {
            if e.profile.enabled {
                root_comparisons += 1;
            }
            p.target < at
        });
        let mut suspect_root = false;
        // The existing per-root flags distinguish independent observed support;
        // one unmarked pointer suffices to make run-only attribution false.
        let mut unmarked_root = false;
        for p in e.root_proposals[begin..]
            .iter()
            .take_while(|p| p.target == at)
        {
            if e.stride.tick() {
                break;
            }
            if p.observed() {
                suspect_root |= !p.forwarded() && p.suspect();
                unmarked_root |= !p.forwarded() && !p.suspect();
                evidence.push(p.evidence());
            }
        }
        let mut reason = if n.accepted {
            domain_reason(image.machine(), e.has_reloc, e.reloc_refused)
        } else {
            Some(n.reason.unwrap_or(Reason::NotJudged))
        };
        // Low 3 (task X86-REVIEWFIX): an accepted start with no evidence
        // to publish would vanish (neither a start nor a candidate); it is
        // a named cut and a `NotJudged` candidate instead. A cancel can
        // leave the list short, and publishes nothing.
        if reason.is_none()
            && !checkpoint.was_cancelled()
            && !e
                .work
                .holds(!evidence.is_empty(), Invariant::AcceptedHasEvidence)
        {
            reason = Some(Reason::NotJudged);
        }
        if let Some(reason) = reason {
            let rule = if n.accepted {
                None
            } else {
                n.rule.or_else(|| reason_rule(reason))
            };
            if let Some(rule) = rule {
                out.rules.insert(at, rule.name());
            }
            *reasons.entry(reason_label(reason)).or_insert(0usize) += 1;
            out.candidates.push(Candidate {
                start: at,
                evidence,
                reason,
            });
        } else {
            if suspect_root
                && !unmarked_root
                && evidence
                    .iter()
                    .all(|e| matches!(e, Evidence::RelocatedPointer { .. }))
            {
                if suspect_starts < suspect_first.len() {
                    suspect_first[suspect_starts] = at;
                }
                suspect_starts += 1;
            }
            out.accepted
                .extend(evidence.into_iter().map(|evidence| (at, evidence)));
        }
    }
    e.profile.part("source_output", &mut output_clock);
    if e.profile.enabled {
        eprintln!("x86 output root comparisons={root_comparisons}");
    }
    // C1e2: PE0372's text is admitted before the bounds and PE0370 are
    // read, so a refusal there is their cut and an admission is inside
    // their peak.
    let scope_text = e.scope_text();
    let usage = &mut out.usage;
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    {
        usage.validation_call_viable = e
            .nodes
            .iter()
            .map(|(&at, n)| (at, (n.call, n.viable)))
            .collect();
        usage.validation_cycles = e.cycles;
        usage.validation_residue = e.validation_residue;
    }
    // A cancelled build's trace is never read, and this copy is as long as
    // the rows the output got to.
    if !checkpoint.was_cancelled() {
        usage.rules = out.rules.clone();
    }
    usage.scan_scope = e.scan_scope;
    usage.scope_visits = e.scope_visits;
    usage.l1_collisions = e.cache_collisions.len();
    for (name, used, limit, bound) in [
        (
            "instruction_visits",
            e.work.instructions.get(),
            e.work.instruction_limit,
            e.work.instruction_cut.get(),
        ),
        (
            "relation_visits",
            e.work.relations.get(),
            e.work.relation_limit,
            e.work.relation_cut.get(),
        ),
        (
            "relation_entries",
            e.work.entries_peak.get(),
            e.work.entry_limit,
            e.work.entry_cut.get(),
        ),
        (
            "proposals",
            (e.proposals.len() + e.root_proposals.len()) as u64,
            e.work.proposal_limit,
            e.work.proposal_cut.get(),
        ),
        (
            "dispatch_slot_reads",
            e.table_slot_reads,
            e.work.slot_limit,
            e.work.slot_cut.get(),
        ),
        // X86-BOUNDS-a: never refused; its limit holds by construction
        // (`Engine::lookahead`).
        (
            "dispatch_lookahead_reads",
            e.table_lookahead_reads,
            e.work.relation_limit / MAX_X86_JUMP_TABLE_ENTRIES as u64,
            false,
        ),
        (
            "unbacked_decode_entries",
            e.work.unbacked_entries.get() as u64,
            e.work.cache_entry_limit as u64,
            e.work.cache_entry_cut.get(),
        ),
        (
            "unbacked_decode_pages",
            e.work.unbacked_pages.get() as u64,
            e.work.cache_page_limit as u64,
            e.work.cache_page_cut.get(),
        ),
        (
            "decode_bytes",
            e.budget.decoded,
            e.budget.byte_limit,
            e.decode_cut || e.budget.walks_not_made > 0 || (!converged && e.budget.left < 15),
        ),
        (
            "walk_bytes",
            e.peak_walk,
            u64::from(MAX_FUNCTION_DECODE_BYTES),
            e.budget.long_walks > 0,
        ),
        (
            "candidates_including_roots",
            e.nodes.len() as u64,
            e.budget.candidate_limit as u64,
            e.budget.candidates_capped,
        ),
        (
            "scope_records",
            e.scope_visits,
            MAX_SCOPE_RECORDS_PER_IMAGE,
            e.scope_cut,
        ),
        (
            "eh4_records_per_table",
            u64::from(e.peak_scope_table),
            u64::from(crate::limits::MAX_X86_SCOPE_RECORDS),
            e.peak_scope_table == crate::limits::MAX_X86_SCOPE_RECORDS,
        ),
        (
            "jump_entries_per_table",
            e.max_table as u64,
            MAX_X86_JUMP_TABLE_ENTRIES as u64,
            !e.table_cuts.is_empty(),
        ),
        (
            "promotion_rounds",
            e.rounds as u64,
            MAX_X86_PROMOTION_ROUNDS as u64,
            e.rounds_cut,
        ),
        ("scc_work", e.scc_used, e.scc_limit, e.scc_cut),
        // No check may fail, so its allowance is none: a failure is one used
        // over a limit of zero, a local cut no other row names.
        (
            "invariant_checks",
            u64::from(e.work.invariant.get().is_some()),
            0,
            e.work.invariant.get().is_some(),
        ),
        (
            "retained_bytes",
            e.work.held_peak.get(),
            e.work.held_limit,
            e.work.held_cut.get(),
        ),
    ] {
        usage
            .bounds
            .insert(name, super::DiscoveryBound { used, limit, bound });
    }
    usage.relation_entries = e.peak_relation_entries;
    usage.auxiliary_bytes = by_stage(&e.auxiliary_bytes, &e.auxiliary_visits);
    usage.auxiliary_visits = by_stage(&e.auxiliary_visits, &e.auxiliary_visits);
    usage.scan_spending = e.scan_spending.clone();
    usage.table_slot_reads = e.table_slot_reads;
    usage.long_walks = e.budget.long_walks;
    usage.long_walk_starts = e.long_walk_starts.clone();
    usage.work_scale = e.work.scale as u32;
    usage.jump_table_cuts = e.table_cuts.len();
    usage.jump_table_cut_starts = e
        .table_cuts
        .iter()
        .take(TRACED_CUT_STARTS)
        .copied()
        .collect();
    e.notes(&out, reasons, converged, scope_text, decoded_counts);
    // C1d part 3 (Codex P2-5): a probe boundary once the output is made,
    // while every structure it reads is still held (the node weight's `output`
    // phase).
    round_probe(&e.work);
    if let Some(total_clock) = total_clock {
        let p = &e.profile;
        eprintln!(
            "x86 walk additions: sources={:.6} r9_finish={:.6} walks={} allocated_journals={} events={} violations={}",
            e.profile.walk_sources.as_secs_f64(),
            e.profile.walk_r9.as_secs_f64(),
            e.profile.walk_work[0],
            e.profile.walk_work[1],
            e.profile.walk_work[2],
            e.profile.walk_work[3]
        );
        eprintln!(
            "x86 immediate qualification: checks={}",
            e.profile.walk_work[4]
        );
        for (name, counts) in ["owned_all", "owned_eligible", "roots"]
            .iter()
            .zip(p.refresh_work)
        {
            eprintln!(
                "x86 work {name}: calls={} nodes={} proposals={}",
                counts[0], counts[1], counts[2]
            );
        }
        eprintln!(
            "x86 sources: all={:.6} eligible={:.6} materialize={:.6}",
            p.source_refresh[0].as_secs_f64(),
            p.source_refresh[1].as_secs_f64(),
            p.source_materialize.as_secs_f64()
        );
        let total = total_clock.elapsed();
        eprintln!(
            "x86 phases: walk={:.6} judge={:.6} relations_build={:.6} select={:.6} other={:.6} total={:.6}",
            p.walk.as_secs_f64(),
            (p.judge - p.build - p.select).as_secs_f64(),
            p.build.as_secs_f64(),
            p.select.as_secs_f64(),
            (total - p.walk - p.judge).as_secs_f64(),
            total.as_secs_f64()
        );
        let parts: Vec<_> = PARTS
            .iter()
            .zip(&p.parts)
            .map(|(name, time)| format!("{name}={:.6}", time.as_secs_f64()))
            .collect();
        eprintln!(
            "x86 parts: {} non_call_rebuilds={} {} walks={} proposals={}",
            parts.join(" "),
            rebuilds,
            decoded_stats,
            e.bodies.len(),
            e.proposal_count()
        );
    }
    if suspect_starts != 0 {
        e.diagnostics.push(Refusal::degraded(
            "x86 relocated dispatch labels",
            format!("{suspect_starts} start(s), first RVAs {:x?}, accepted only from relocated pointers in a run following a dispatch table saturated at its limit or refused by reg_switch::guard; they may be case labels; their walks may be the only path to real callees, so they stay", &suspect_first[..suspect_starts.min(suspect_first.len())]),
            diagnostics::X86_DISPATCH_LABEL_STARTS,
        ));
    }
    out.diagnostics = std::mem::take(&mut e.diagnostics);
    #[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
    if let Some(shadow) = s3_shadow
        .as_ref()
        .filter(|_| !e.work.cut.get() && !checkpoint.was_cancelled())
    {
        shadow.finish(&out);
    }
    // X86-FINISH: the containment index was freed before the output; its
    // count ends here, as its release did.
    if had_relations {
        e.work.hold(Held::Relations, 0);
    }
    // Engine borrows image and budget; release its owned, large collections
    // through the checkpoint rather than retaining borrowed state there.
    checkpoint.release((
        e.bodies,
        e.proposals,
        e.root_proposals,
        e.cxx_slots,
        e.nodes,
        e.bits,
        e.reloc,
        e.first_sites,
        e.source_inputs,
        e.source_stamps,
        e.data,
        e.table_slots,
        e.tables,
        e.jumps,
        e.tables_seen,
        e.iat,
        e.scope,
        e.cxx,
        e.anchors,
        e.fs,
        e.eh4,
        e.funclets,
        e.table_cuts,
        // Task X86-DUMP-BOUNDS fix round 5: left to the end of this function
        // these were the build's last stretch without an ask, 94 ms on
        // chrome.dll, and they grow with the nodes.
        e.views,
        e.components,
        e.support,
        e.judgement,
        e.entries,
        e.tail_memo,
        e.demotions,
    ));
    out
}

/// Why an accepted node of this image is not promoted, if it is not. A
/// relocation read the ceiling refused (C1d part 4) leaves the domain
/// unjudged, not without relocations: the cut is named in PE0370.
fn domain_reason(machine: u16, has_reloc: bool, reloc_refused: bool) -> Option<Reason> {
    if machine != 0x14c {
        Some(Reason::MachineNotI386)
    } else if reloc_refused {
        Some(Reason::NotJudged)
    } else if !has_reloc {
        Some(Reason::NoRelocations)
    } else {
        None
    }
}

pub(super) fn reason_label(reason: Reason) -> &'static str {
    match reason {
        Reason::Unproven => "Unproven",
        Reason::InsideBody { .. } => "InsideBody",
        Reason::ProposerDemoted { .. } => "ProposerDemoted",
        Reason::ScopeFunclet { .. } => "ScopeFunclet",
        Reason::JumpThunkTarget { .. } => "JumpThunkTarget",
        Reason::ImportThunk { .. } => "ImportThunk",
        Reason::Overlap { .. } => "Overlap",
        Reason::BodyInconsistent { .. } => "BodyInconsistent",
        Reason::NotJudged => "NotJudged",
        Reason::NotInGuardTable => "NotInGuardTable",
        Reason::NoRelocations => "NoRelocations",
        Reason::MachineNotI386 => "MachineNotI386",
        Reason::Data => "Data",
    }
}

/// PE0372's inputs, read and admitted before the bounds are (C1e2): the
/// first four refused tables, each with its anchor rows and its parser's
/// reason; the anchored tables' counts; and whether the retained-bytes
/// ceiling admitted the whole text.
struct ScopeText {
    failing: [(u32, usize, &'static str); 4],
    failed: usize,
    records: u64,
    reads: usize,
    refused: usize,
    full: bool,
}

impl Engine<'_, '_, '_> {
    /// Read the scope tables for PE0372 and admit its text (C1d2) with the
    /// EH caches, before anything reports the retained-bytes peak or cut
    /// (C1e2). None when cancelled.
    fn scope_text(&mut self) -> Option<ScopeText> {
        // The first four refused tables: each one's anchor rows, counted
        // without a copy, and its parser's reason.
        let mut failing = [(0u32, 0usize, ""); 4];
        let mut failed = 0usize;
        let mut records = 0u64;
        let mut reads = 0usize;
        let mut refused = 0usize;
        for (&table, read) in &self.scope {
            if self.stride.tick() {
                return None;
            }
            records += u64::from(read.records);
            reads += usize::from(read.records != 0);
            refused += usize::from(read.refused);
            if read.refused && failed < 4 {
                let rows = self
                    .scope_anchors
                    .iter()
                    .filter(|&&(t, _)| t == table)
                    .count();
                failing[failed] = (table, rows, read.failure.unwrap_or("record 0 refused"));
                failed += 1;
            }
        }
        // C1d2: the text's bytes, the anchor set and each line while it is
        // made, are admitted with the EH caches first; only a refusal there
        // bounds a table's line to its first four anchors and says so.
        let full = !(refused > 0 || self.scope_cut)
            || failed == 0
            || self.hold_eh_while(failure_text_bytes(&failing[..failed]));
        Some(ScopeText {
            failing,
            failed,
            records,
            reads,
            refused,
            full,
        })
    }
    fn notes(
        &mut self,
        out: &Output,
        reasons: BTreeMap<&'static str, usize>,
        converged: bool,
        scope_text: Option<ScopeText>,
        // The decode cache's entries and pages, read before it was freed.
        (decoded_entries, decoded_pages): (usize, usize),
    ) {
        // The row `decode_bytes` can be bound with every walk made: the
        // allowance ran out in an auxiliary decode, or at a walk's last
        // instruction with the next round's work still to do.
        let decode_spent = self.decode_cut || (!converged && self.budget.left < 15);
        // An EH4 table has no count: the read stops at the ceiling with
        // nothing to say whether records follow, so it may be short. A table
        // of exactly that many records reads the same, and is reported too.
        let eh4_ceiling = self.peak_scope_table == crate::limits::MAX_X86_SCOPE_RECORDS;
        if self.budget.long_walks > 0
            || self.budget.walks_not_made > 0
            || self.budget.candidates_capped
            || self.work.cut.get()
            || self.scc_cut
            || decode_spent
            || eh4_ceiling
        {
            let scc_share = match self.work.scale {
                1 => "32*(V+E+1)".to_owned(),
                scale => format!("{scale}*32*(V+E+1)"),
            };
            self.diagnostics.push(Refusal::degraded("function discovery", format!(
                "function discovery reached a ceiling: {} walk(s) cut at MAX_FUNCTION_DECODE_BYTES ({}), {} walk(s) not made or cut at image decode allowance {}; MAX_FUNCTION_CANDIDATES ({}){}; independent work bound reached={}; SCC work {}/{} ({scc_share}), cut={}{}{}",
                self.budget.long_walks, MAX_FUNCTION_DECODE_BYTES, self.budget.walks_not_made,
                self.budget.byte_limit, self.budget.candidate_limit,
                if self.budget.candidates_capped { " candidates held (including table roots) and the rest dropped" } else { " not reached" }, self.work.cut.get(),self.scc_used,self.scc_limit,self.scc_cut,
                if decode_spent { "; the image decode allowance ran out with the work unfinished" } else { "" },
                if eh4_ceiling { "; an anchored EH4 table reached MAX_X86_SCOPE_RECORDS, where its read stops" } else { "" }),
                diagnostics::FUNCTION_DISCOVERY_CEILING));
        }
        let mut walk_bytes = 0u64;
        for (_, body) in self.bodies.iter() {
            if self.stride.tick() {
                return;
            }
            walk_bytes += body.bytes;
        }
        let work_note = format!(
            "MAX_X86_DISCOVERY_VISITS={}: used {}; MAX_X86_RELATION_VISITS={}: used {}; local cut={}; relation entries {}; scan scope C++/EH4={:?}; total scope {}; L1 collisions={}; table roots={}; MAX_X86_RELATION_ENTRIES={}: peak {}, cut={}; SCC work={}/{}, cut={}; proposals {}/{}, cut={}; dispatch slot reads {}/{}, cut={}; decode cache allowance over {} backed executable bytes: unbacked entries {}/{}, cut={}, unbacked pages {}/{}, cut={}; decode cache holds {} entries, {} pages; MAX_X86_RETAINED_BYTES={}: peak {}, cut={}; at the peak by kind (decode, bodies, walk, proposals, relations, dispatch and EH caches, nodes, relocations, selection, component plans, root sources, source rollback) {:?}; invariant check failed={}",
            self.work.instruction_limit,
            self.work.instructions.get(),
            self.work.relation_limit,
            self.work.relations.get(),
            self.work.cut.get(),
            self.peak_relation_entries,
            self.scan_scope,
            self.scope_visits,
            self.cache_collisions.len(),
            self.root_count,
            self.work.entry_limit,
            self.work.entries_peak.get(),
            self.work.entry_cut.get(),
            self.scc_used,
            self.scc_limit,
            self.scc_cut,
            self.proposal_count(),
            self.work.proposal_limit,
            self.work.proposal_cut.get(),
            self.table_slot_reads,
            self.work.slot_limit,
            self.work.slot_cut.get(),
            self.work.backed.bytes,
            self.work.unbacked_entries.get(),
            self.work.cache_entry_limit,
            self.work.cache_entry_cut.get(),
            self.work.unbacked_pages.get(),
            self.work.cache_page_limit,
            self.work.cache_page_cut.get(),
            decoded_entries,
            decoded_pages,
            self.work.held_limit,
            self.work.held_peak.get(),
            self.work.held_cut.get(),
            self.work.held_at_peak(),
            self.work.invariant.get().unwrap_or("none")
        );
        let work_note = match self.work.scale {
            1 => work_note,
            scale => format!("{work_note}; caller work scale={scale}, in every work limit above"),
        };
        let Some(ScopeText {
            failing,
            failed,
            records,
            reads,
            refused,
            full,
        }) = scope_text
        else {
            return;
        };
        if reads > 0 {
            self.diagnostics.push(Refusal::note(
                "x86 scope tables",
                format!(
                    "{reads} anchored EH4 table(s), {records} record(s); {} total EH visits",
                    self.scope_visits
                ),
                diagnostics::X86_SCOPE_TABLE_READ,
            ));
        }
        if refused > 0 || self.scope_cut {
            // C1d2: PE0372 reports a parser's refusal, not a cut, so every
            // anchor of a failed table is named, as before C1d, unless the
            // admission in `scope_text` refused the text.
            let failing = &failing[..failed];
            let mut failures = Vec::new();
            for &(table, rows, reason) in failing {
                if full {
                    let anchors: BTreeSet<u32> = self
                        .scope_anchors
                        .iter()
                        .filter(|&&(t, _)| t == table)
                        .map(|&(_, at)| at)
                        .collect();
                    failures.push(format!(
                        "table {table:#x}, anchors {:?}: {}",
                        (!anchors.is_empty()).then_some(&anchors),
                        reason
                    ));
                } else {
                    let mut anchors = BTreeSet::new();
                    for &(t, at) in &self.scope_anchors {
                        if t == table {
                            anchors.insert(at);
                            if anchors.len() > 4 {
                                anchors.pop_last();
                            }
                        }
                    }
                    failures.push(format!(
                        "table {table:#x}, anchors {:?} of {rows} rows (the rest not named: MAX_X86_RETAINED_BYTES refused the text): {}",
                        (!anchors.is_empty()).then_some(&anchors),
                        reason
                    ));
                }
            }
            let message = format!(
                "{refused} anchor table(s) failed record 0/header; {} records charged, MAX_SCOPE_RECORDS_PER_IMAGE={MAX_SCOPE_RECORDS_PER_IMAGE}; first failures {failures:?}",
                self.scope_visits
            );
            drop(failures);
            // What the diagnostic keeps stays counted (a release of the
            // admission above, never a growth).
            let kept = heap_block(message.capacity());
            self.diagnostics.push(Refusal::degraded(
                "x86 scope tables",
                message,
                diagnostics::X86_SCOPE_TABLE_REFUSED,
            ));
            if full && !failing.is_empty() {
                self.hold_eh(kept);
            }
        }
        if !self.table_cuts.is_empty() {
            self.diagnostics.push(Refusal::degraded("x86 jump tables",
                format!("{} table(s) cut at MAX_X86_JUMP_TABLE_ENTRIES={MAX_X86_JUMP_TABLE_ENTRIES}; first {:?}", self.table_cuts.len(), self.table_cuts.first()), diagnostics::X86_JUMP_TABLE_CEILING));
        }
        if self.demotions != [0; 3] || self.cycles != 0 {
            self.diagnostics.push(Refusal::note("x86 discovery",
                format!("final demotions support/containment/recheck={:?}; first {:?}; mutual-containment components {}; residual pass-3 containers {}", self.demotions, self.demoted_examples, self.cycles, self.residue), diagnostics::X86_PROMOTION_DEMOTED));
        }
        if self.rounds_cut {
            self.diagnostics.push(Refusal::degraded("x86 discovery",
                format!("MAX_X86_PROMOTION_ROUNDS={MAX_X86_PROMOTION_ROUNDS} reached without an unchanged round"), diagnostics::X86_PROMOTION_ROUNDS_CEILING));
        }
        // C1d part 4: a read the ceiling refused is the PE0370 cut's, not
        // an absent directory.
        if !self.has_reloc && !self.reloc_refused {
            self.diagnostics.push(Refusal::degraded("x86 discovery",
                "No usable HIGHLOW relocation directory; no discovered entry is promoted (NoRelocations). A dump needs the directory from capture or its matched file.", diagnostics::X86_DISCOVERY_NO_RELOCATIONS));
        }
        self.diagnostics.push(Refusal::note("x86 discovery", format!(
            "{} rounds; witness={converged}; walk_bytes={walk_bytes}; {} proposals; {} starts promoted; candidates by reason {:?}; {} byte(s) decoded; {} unique jump tables, {} entry slots followed (maximum read {}), {} table cuts; ceilings: walk={}, image={}, candidates={}, scopes={}, rounds={}, local work={}; refusal reasons follow the first inadmissible proposal in walk order; cuts retain the last complete judgement; {work_note}",
            self.rounds, self.proposal_count(), out.accepted.len(), reasons, self.budget.decoded,
            self.tables_seen.len(), self.table_slots.len(), self.max_table, self.table_cuts.len(),
            self.budget.long_walks, self.budget.walks_not_made, self.budget.candidates_capped,
            self.scope_cut, self.rounds_cut, self.work.cut.get()), diagnostics::X86_DISCOVERY_SUMMARY));
    }
}

#[cfg(all(rdex_x86_lab, any(test, rdex_x86_validation)))]
#[allow(
    dead_code,
    clippy::single_element_loop,
    clippy::useless_vec,
    clippy::type_complexity,
    clippy::question_mark,
    reason = "The test-only decision oracle (the frozen file, or a later revision of it) includes unused reporting fields and historical fixture style; its source remains unchanged"
)]
mod oracle {
    include!(concat!(env!("OUT_DIR"), "/x86_shadow_oracle.rs"));
}
#[cfg(test)]
#[cfg(rdex_x86_lab)]
mod tests;
