//! Walked bodies in one arena, by node id. A body is built once, by its walk,
//! straight into the arena: its owner runs, then its instruction geometry in
//! address order. Nothing is copied afterwards; readers borrow slices.
//!
//! Per body, one 64-byte record. Per run, 12 bytes; per instruction start,
//! 5 bytes. Runs and starts are bounded by the walk's fresh decode bytes
//! (each run and start covers at least one byte the walk decoded), which
//! the shared decode allowance bounds; bodies by the walked nodes.
use super::*;

/// A body's scalar facts and its slices of the arena.
#[derive(Clone, Copy)]
struct Record {
    at: u32,
    runs: (u32, u32),
    code: (u32, u32),
    bad: Option<u32>,
    bad_rule: Option<&'static str>,
    self_bad: Option<u32>,
    cut: bool,
    bytes: u64,
}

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
    pub bad_rule: Option<&'static str>,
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
    pub bad_rule: Option<&'static str>,
    pub self_bad: Option<u32>,
    pub cut: bool,
    pub bytes: u64,
}
impl Scalars {
    pub fn bad(&mut self, at: u32, rule: &'static str) {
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

#[derive(Default)]
#[cfg_attr(any(test, rdex_x86_validation), derive(Clone))]
pub(super) struct Bodies {
    /// Per node id: its record, `u32::MAX` while it has no body.
    by_node: Vec<u32>,
    records: Vec<Record>,
    runs: Vec<Run>,
    starts: Vec<u32>,
    flags: Vec<u8>,
    /// Where the body being walked begins in `runs`.
    open: usize,
}
impl Bodies {
    pub fn len(&self) -> usize {
        self.records.len()
    }
    /// The bytes the arena holds, from its own capacities.
    #[cfg(test)]
    pub fn retained_bytes(&self) -> u64 {
        use std::mem::size_of;
        (self.by_node.capacity() * size_of::<u32>()
            + self.records.capacity() * size_of::<Record>()
            + self.runs.capacity() * size_of::<Run>()
            + self.starts.capacity() * size_of::<u32>()
            + self.flags.capacity()) as u64
    }
    /// The bytes the arena holds (C1 part 2's `Held::Bodies`), by capacity.
    /// The tests check the count against it.
    #[cfg(test)]
    pub fn held(&self) -> u64 {
        self.held_with([
            self.runs.capacity(),
            self.starts.capacity(),
            self.flags.capacity(),
            self.records.capacity(),
            self.by_node.capacity(),
        ])
    }
    /// The bytes held at these capacities of runs, starts, flags, records
    /// and the per-node index.
    fn held_with(&self, [runs, starts, flags, records, by_node]: [usize; 5]) -> u64 {
        use std::mem::size_of;
        (runs * size_of::<Run>()
            + starts * size_of::<u32>()
            + flags
            + records * size_of::<Record>()
            + by_node * size_of::<u32>()) as u64
    }
    /// Start the next body's runs.
    pub fn begin(&mut self) {
        self.open = self.runs.len();
    }
    /// Extend the open body's last run or add one. A full vector grows only
    /// when `hold` admits the bytes the arena would then hold; `false`, and
    /// nothing added, when it refuses.
    pub fn cover(
        &mut self,
        lo: u32,
        hi: u32,
        tail: bool,
        weak: bool,
        hold: impl FnOnce(u64) -> bool,
    ) -> bool {
        if self.runs.len() > self.open
            && let Some(last) = self.runs.last_mut()
            && last.hi == lo
            && last.tail == tail
            && last.weak == weak
        {
            last.hi = hi;
            return true;
        }
        let runs = grown(self.runs.len(), self.runs.capacity());
        if runs != self.runs.capacity() {
            let bytes = self.held_with([
                runs,
                self.starts.capacity(),
                self.flags.capacity(),
                self.records.capacity(),
                self.by_node.capacity(),
            ]);
            if !hold(bytes) {
                return false;
            }
            self.runs.reserve_exact(runs - self.runs.len());
        }
        self.runs.push(Run { lo, hi, tail, weak });
        true
    }
    /// Add the open body's next instruction, in address order; growth as
    /// [`cover`](Self::cover)'s.
    pub fn push(&mut self, at: u32, flags: u8, hold: impl FnOnce(u64) -> bool) -> bool {
        let starts = grown(self.starts.len(), self.starts.capacity());
        let flag_bytes = grown(self.flags.len(), self.flags.capacity());
        if starts != self.starts.capacity() || flag_bytes != self.flags.capacity() {
            let bytes = self.held_with([
                self.runs.capacity(),
                starts,
                flag_bytes,
                self.records.capacity(),
                self.by_node.capacity(),
            ]);
            if !hold(bytes) {
                return false;
            }
            self.starts.reserve_exact(starts - self.starts.len());
            self.flags.reserve_exact(flag_bytes - self.flags.len());
        }
        self.starts.push(at);
        self.flags.push(flags);
        true
    }
    /// Whether node `node` has a body.
    pub fn walked(&self, node: usize) -> bool {
        self.by_node.get(node).is_some_and(|&r| r != u32::MAX)
    }
    /// Drop the open body's rows.
    pub fn discard(&mut self) {
        let code_lo = self.records.last().map_or(0, |r| r.code.1) as usize;
        self.runs.truncate(self.open);
        self.starts.truncate(code_lo);
        self.flags.truncate(code_lo);
    }
    /// Close the open body as node `node`'s, walked from `at`. Not stored,
    /// and the open body's rows dropped, when the node already has a body
    /// (review L6: a body is walked once; M3: the caller cuts, it does not
    /// panic), when an arena position would exceed `limit` (`u32::MAX` but
    /// in the tests; C1 finding 1: runs and starts are at most one per
    /// instruction visit, at most `MAX_X86_DISCOVERY_VISITS`, and records
    /// one per node, so no input reaches it), or when `hold` refuses the
    /// bytes its record would add (C1 part 2).
    pub fn finish(
        &mut self,
        node: usize,
        at: u32,
        scalars: Scalars,
        limit: usize,
        hold: impl FnOnce(u64) -> bool,
    ) -> Finish {
        let code_lo = self.records.last().map_or(0, |r| r.code.1);
        if self.walked(node)
            || self.runs.len() > limit
            || self.starts.len() > limit
            || self.records.len() > limit
        {
            self.discard();
            return Finish::Overflow;
        }
        let records = grown(self.records.len(), self.records.capacity());
        let by_node = if self.by_node.len() <= node {
            grown(node, self.by_node.capacity()).max(node + 1)
        } else {
            self.by_node.capacity()
        };
        if records != self.records.capacity() || by_node != self.by_node.capacity() {
            let bytes = self.held_with([
                self.runs.capacity(),
                self.starts.capacity(),
                self.flags.capacity(),
                records,
                by_node,
            ]);
            if !hold(bytes) {
                self.discard();
                return Finish::Refused;
            }
            self.records.reserve_exact(records - self.records.len());
            self.by_node.reserve_exact(by_node - self.by_node.len());
        }
        let index = |n: usize| n as u32;
        let record = Record {
            at,
            runs: (index(self.open), index(self.runs.len())),
            code: (code_lo, index(self.starts.len())),
            bad: scalars.bad,
            bad_rule: scalars.bad_rule,
            self_bad: scalars.self_bad,
            cut: scalars.cut,
            bytes: scalars.bytes,
        };
        if self.by_node.len() <= node {
            self.by_node.resize(node + 1, u32::MAX);
        }
        self.by_node[node] = index(self.records.len());
        self.records.push(record);
        Finish::Stored
    }
    fn view(&self, record: &Record) -> BodyRef<'_> {
        let runs = record.runs.0 as usize..record.runs.1 as usize;
        let code = record.code.0 as usize..record.code.1 as usize;
        BodyRef {
            owners: &self.runs[runs],
            starts: &self.starts[code.clone()],
            flags: &self.flags[code],
            strong: None,
            bad: record.bad,
            bad_rule: record.bad_rule,
            self_bad: record.self_bad,
            cut: record.cut,
            bytes: record.bytes,
        }
    }
    /// Node `node`'s body, once walked.
    pub fn get(&self, node: usize) -> Option<BodyRef<'_>> {
        let &index = self.by_node.get(node)?;
        (index != u32::MAX).then(|| self.view(&self.records[index as usize]))
    }
    /// Every body's start and view, in walk order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, BodyRef<'_>)> {
        self.records.iter().map(|r| (r.at, self.view(r)))
    }
    /// The owned copies the frozen validation readers take.
    #[cfg(any(test, rdex_x86_validation))]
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
