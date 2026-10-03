//! Task K2: a census of C++ objects in a dump.
//!
//! A word that equals a known vftable head is a candidate. It becomes an
//! object only when a proof says so, and each object carries the state,
//! the tier and the proofs the method in
//! `docs/superpowers/plans/2026-10-02-k2-objects-method.md` names. A bare
//! vptr word stays unverified and is not reported as an object. A copied
//! vptr in a zeroed heap block is unverified when a real instance of the
//! same vftable, on a stack or in a global, has a non-zero tail. No
//! program-owned object table is read.
//!
//! # Threads and their stacks
//!
//! A stack is read from the thread's stack pointer up to `StackBase`: the
//! words below the pointer are frames that have returned. A world whose
//! stack pointer the dump does not hold (the 32-bit world of a WOW64
//! thread, written by a 64-bit writer) is read whole, and is said to be:
//! `PE0191`, `object.stack.unbounded` on what was found there, and no
//! construction or destruction judged from it (`object.lifecycle.unknown`).
//!
//! # Construction and destruction
//!
//! An object is under construction or destruction when one thread's live
//! stack (or its registers) holds a pointer to it **and** a return address
//! into a function that stores one of the vptrs the object holds. That
//! function is a destructor when a vftable's first slot reaches it within a
//! few direct calls ([`Prepared::is_destructor`]), else a constructor. The
//! innermost such frame decides. A return address is a code word the
//! instruction before which is a call.
//!
//! The function a return address is in is named by the map's measured
//! extent when it has one (x64 `.pdata`). A map of starts alone (x86) is
//! not believed by its nearest start: a start discovery missed would put
//! the return address, and every vptr store after it, into the function
//! before. There the function is the nearest entry (a map start, a
//! destructor, or the target of a direct call before another return
//! address on the stack) whose own flow reaches the call, and its stores
//! are those its flow reaches. A return address no entry reaches, whose
//! call a store of the object's vptr does reach by flow, is in a function
//! that stores the vptr and cannot be named: `object.lifecycle.unknown`.
//!
//! A function does not judge an object in its own frame: when the object
//! lies above the deciding return address's slot and below the next
//! return address above it, the function built the object in place, and
//! the object stays `live`.
//!
//! [`census_of_dump`] is the door for a dump; [`census`] is the same rule
//! over inputs a caller gathered.

mod dump;
mod prepare;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use remu64::memory::MemoryTrait;

use crate::diagnostics::{CENSUS_CAPPED, CENSUS_STACK_UNBOUNDED, Refusal};
use crate::dump_heap::{BlockState, DumpHeaps, HeapPlace};
use crate::rtti::TypeInfo;

pub use dump::{CensusOptions, census_of_dump};
pub use prepare::{function_spans, heads_of, prepare};

/// One vftable head the census matches words against.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VftableHead {
    /// The address a vptr holds.
    pub head: u64,
    /// The class's first vftable: the identity the census names the class by.
    pub class_key: u64,
    /// `COL.offset` (MSVC) or the equivalent: subtracted from the word's
    /// address to reach the complete object.
    pub offset: i64,
    /// `COL.cdOffset` when the image has one, else 0.
    pub cd_offset: i32,
    /// 4 or 8.
    pub width: u8,
    /// How many complete vftables the class has.
    pub class_tables: u16,
    /// The vftable's first slot, 0 when it has none: the destructor walk
    /// starts there.
    pub slot0: u64,
}

impl VftableHead {
    /// A complete class's only vftable, at offset 0.
    #[must_use]
    pub fn primary(head: u64, width: u8) -> Self {
        Self {
            head,
            class_key: head,
            offset: 0,
            cd_offset: 0,
            width,
            class_tables: 1,
            slot0: 0,
        }
    }
}

/// Where a constructor or a destructor writes `head`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VptrStore {
    /// The instruction.
    pub at: u64,
    /// The vftable it writes.
    pub head: u64,
    /// The function holding the store is a destructor
    /// ([`Prepared::is_destructor`]).
    pub destructor: bool,
}

/// One section of a module, as the census uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageSpan {
    /// First byte.
    pub start: u64,
    /// One past the last byte.
    pub end: u64,
    /// `IMAGE_SCN_MEM_EXECUTE`.
    pub executable: bool,
    /// `IMAGE_SCN_MEM_WRITE`.
    pub writable: bool,
}

/// One function, or one chained fragment of one, as the census uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FunctionSpan {
    /// First byte.
    pub start: u64,
    /// One past the last byte, when the function map measured it (x64
    /// `.pdata`); `None` when it holds a start alone (x86).
    pub end: Option<u64>,
    /// The function's start: the identity of the function this span is
    /// part of.
    pub owner: u64,
}

impl FunctionSpan {
    /// A function from `start`, to `end` when it is known.
    #[must_use]
    pub fn new(start: u64, end: Option<u64>) -> Self {
        Self {
            start,
            end,
            owner: start,
        }
    }
}

/// One module's recovered types and functions.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ImageTypes<'a> {
    /// The module's mapped base.
    pub base: u64,
    /// `SizeOfImage`.
    pub size: u64,
    /// What [`crate::rtti::recover_types_from_memory`] said.
    pub types: &'a TypeInfo,
    /// Its functions ([`function_spans`]); empty when no map was built, and
    /// then no construction or destruction is judged in its code.
    pub functions: &'a [FunctionSpan],
}

impl<'a> ImageTypes<'a> {
    /// One module, with no functions.
    #[must_use]
    pub fn new(base: u64, size: u64, types: &'a TypeInfo) -> Self {
        Self {
            base,
            size,
            types,
            functions: &[],
        }
    }

    /// The same module with its functions.
    #[must_use]
    pub fn with_functions(mut self, functions: &'a [FunctionSpan]) -> Self {
        self.functions = functions;
        self
    }
}

/// What [`prepare`] lifts out of the modules, for [`census`] to borrow.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Prepared {
    /// Every complete vftable.
    pub heads: Vec<VftableHead>,
    /// Every store of one of those heads found in an executable section.
    pub stores: Vec<VptrStore>,
    /// The sections, ascending by start.
    pub spans: Vec<ImageSpan>,
    /// The functions, ascending by start.
    pub functions: Vec<FunctionSpan>,
    /// The destructors' starts, ascending.
    pub destructors: Vec<u64>,
}

impl Prepared {
    /// A catalog of heads, with no stores, sections or functions.
    #[must_use]
    pub fn from_heads(heads: Vec<VftableHead>) -> Self {
        Self {
            heads,
            ..Self::default()
        }
    }
}

/// One thread's stack in one world, and what the dump holds of its state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ThreadRoots {
    /// The thread, as the thread list names it.
    pub thread_id: u32,
    /// The world's pointer width: 4 or 8.
    pub width: u8,
    /// `[StackLimit, StackBase)`.
    pub stack: (u64, u64),
    /// The world's stack pointer, when the dump holds it.
    pub sp: Option<u64>,
    /// The world's general registers; empty when the dump holds none.
    pub registers: Vec<u64>,
}

impl ThreadRoots {
    /// A thread's stack in one world.
    #[must_use]
    pub fn new(thread_id: u32, width: u8, stack: (u64, u64)) -> Self {
        Self {
            thread_id,
            width,
            stack,
            sp: None,
            registers: Vec::new(),
        }
    }

    /// The same, with the world's stack pointer and registers.
    #[must_use]
    pub fn with_context(mut self, sp: u64, registers: Vec<u64>) -> Self {
        self.sp = Some(sp);
        self.registers = registers;
        self
    }

    /// `[sp, StackBase)` when the stack pointer is known and inside the
    /// stack; `None` otherwise.
    fn live(&self) -> Option<(u64, u64)> {
        let (low, high) = self.stack;
        let sp = self.sp?;
        (low <= sp && sp <= high).then_some((sp, high))
    }
}

/// The bytes, heaps and roots one census reads.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct CensusInput<'a> {
    /// Captured ranges, in any order: `(start, bytes)`. The data the scan
    /// reads: only what the dump holds.
    pub regions: &'a [(u64, &'a [u8])],
    /// The heap walk.
    pub heaps: &'a DumpHeaps,
    /// From [`prepare`].
    pub prepared: &'a Prepared,
    /// Every thread's stack in every world the dump shows.
    pub threads: &'a [ThreadRoots],
    /// Code, read to tell a return address from another code pointer: the
    /// memory [`prepare`] read.
    pub code: &'a dyn MemoryTrait,
}

impl<'a> CensusInput<'a> {
    /// The inputs of one census.
    #[must_use]
    pub fn new(
        regions: &'a [(u64, &'a [u8])],
        heaps: &'a DumpHeaps,
        prepared: &'a Prepared,
        threads: &'a [ThreadRoots],
        code: &'a dyn MemoryTrait,
    ) -> Self {
        Self {
            regions,
            heaps,
            prepared,
            threads,
            code,
        }
    }
}

/// One reported object, in the words `corpus_facts` writes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReportedObject {
    /// 4 or 8.
    pub width: u8,
    /// The complete object's start.
    pub start: u64,
    /// `live`, `stale`, `in_construction`, `in_destruction`, `embedded`,
    /// `array_element`.
    pub state: &'static str,
    /// `proven`, `observed`, `candidate`.
    pub tier: &'static str,
    /// `heap`, `stack`, `global`, `pool`, `array`, `embedded`.
    pub location: &'static str,
    /// The vftable of the class named, at that class's first vfptr.
    pub class_vftable: u64,
    /// `exact` or `at_least`.
    pub exactness: &'static str,
    /// The proofs' rule ids.
    pub proofs: Vec<&'static str>,
}

/// The census of one dump.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Census {
    /// `ok`, or `refused:cap` when [`MAX_CANDIDATE_WORDS`] stopped the scan.
    pub status: &'static str,
    /// Vptr-like words.
    pub candidates: u64,
    /// Of those, words no proof made an object.
    pub unverified: u64,
    /// The objects, ascending by start.
    pub objects: Vec<ReportedObject>,
    /// `(width, address, value)` of every candidate word.
    pub words: Vec<(u8, u64, u64)>,
    /// What the census could not judge, each by its code: `PE0190` to
    /// `PE0193`.
    pub refusals: Vec<Refusal>,
}

/// The most candidate words one census keeps. Past it the scan stops and
/// the status says so, rather than growing with a hostile dump.
pub const MAX_CANDIDATE_WORDS: u64 = 2_000_000;

/// The most words read from one thread's stack in one world.
const MAX_STACK_WORDS: u64 = 1 << 18;
const TAIL: usize = 12;

/// The census of `input`.
#[must_use]
pub fn census(input: &CensusInput<'_>) -> Census {
    census_under(input, &crate::cancel::Checkpoint::never()).unwrap_or_else(|_| Census {
        status: "ok",
        candidates: 0,
        unverified: 0,
        objects: Vec::new(),
        words: Vec::new(),
        refusals: Vec::new(),
    })
}

pub(crate) fn census_under(
    input: &CensusInput<'_>,
    checkpoint: &crate::cancel::Checkpoint<'_>,
) -> Result<Census, crate::cancel::Cancelled> {
    let prepared = input.prepared;
    let mut sorted = input.regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let mem = Mem { regions: &sorted };
    let mut by_head: HashMap<(u8, u64), usize> = HashMap::new();
    for (i, head) in prepared.heads.iter().enumerate() {
        if head.head >= 0x1_0000 {
            by_head.insert((head.width, head.head), i);
        }
    }
    let widths: BTreeSet<u8> = prepared.heads.iter().map(|h| h.width).collect();
    let mut refusals = Vec::new();
    let mut words: Vec<(u8, u64, u64)> = Vec::new();
    let mut hits: Vec<(u64, usize)> = Vec::new();
    let mut stopped = false;
    'scan: for &(start, bytes) in &sorted {
        checkpoint.check()?;
        for &width in &widths {
            let step = u64::from(width);
            // A range that reaches past the top of the address space, or whose
            // first aligned word would, is read up to where it still fits.
            let end = start.saturating_add(bytes.len() as u64);
            let Some(mut at) = start.checked_next_multiple_of(step) else {
                continue;
            };
            while at.checked_add(step).is_some_and(|next| next <= end) {
                let value = read_width(&bytes[(at - start) as usize..], width);
                if let Some(&index) = by_head.get(&(width, value)) {
                    if words.len() as u64 >= MAX_CANDIDATE_WORDS {
                        stopped = true;
                        break 'scan;
                    }
                    words.push((width, at, value));
                    hits.push((at, index));
                }
                at += step;
            }
        }
    }
    if stopped {
        refusals.push(refused(
            CENSUS_CAPPED,
            "census",
            format!("the scan stopped at {MAX_CANDIDATE_WORDS} vptr-like words; the objects past them are not reported"),
        ));
    }
    words.sort_by_key(|&(w, a, _)| (a, w));
    words.dedup();

    let stacks = read_stacks(input.threads, &mem);
    for s in stacks.iter().filter(|s| !s.bounded) {
        refusals.push(refused(
            CENSUS_STACK_UNBOUNDED,
            format!("thread {} {}-bit stack", s.thread_id, u32::from(s.width) * 8),
            "the dump holds no stack pointer for this world, so the whole stack is read: objects found on it are marked object.stack.unbounded, it reaches nothing, and no construction or destruction is judged from it".to_string(),
        ));
    }

    let mut groups: BTreeMap<(u8, u64), Vec<(u64, usize)>> = BTreeMap::new();
    for (addr, index) in hits {
        let head = &prepared.heads[index];
        let start = object_start(addr, head, &mem);
        if span_has(start, &prepared.spans, true) {
            continue;
        }
        groups
            .entry((head.width, start))
            .or_default()
            .push((addr, index));
    }

    let mut drafts = Vec::new();
    for ((width, start), group) in &groups {
        if let Some(draft) = draft_of(*width, *start, group, prepared, &mem, input.heaps, &stacks) {
            drafts.push(draft);
        }
    }
    let mut strong_tail: HashMap<(u8, u64), bool> = HashMap::new();
    for d in &drafts {
        if d.head_vas.len() >= 2 || d.place == Place::Stack || d.place == Place::Global {
            let nonzero = tail_nonzero(&mem, d.start, d.width);
            let e = strong_tail.entry((d.width, d.class_key)).or_default();
            *e = *e || nonzero;
        }
    }
    tag_containers(&mut drafts, &mem);

    let stored_by: HashMap<u64, BTreeSet<u64>> = {
        let mut m: HashMap<u64, BTreeSet<u64>> = HashMap::new();
        for s in &prepared.stores {
            if let Some(f) = prepared.function_of(s.at) {
                m.entry(f).or_default().insert(s.head);
            }
        }
        m
    };
    let data_spans: Vec<(u64, u64)> = prepared
        .spans
        .iter()
        .filter(|s| s.writable && !s.executable)
        .map(|s| (s.start, s.end))
        .collect();
    let global_set: BTreeSet<u64> = pointers_in(&mem, &data_spans).into_iter().collect();
    let stack_set: BTreeSet<u64> = stacks
        .iter()
        .filter(|s| s.bounded)
        .flat_map(|s| s.words.iter().map(|&(_, v)| v))
        .collect();
    let register_set: BTreeSet<u64> = stacks
        .iter()
        .filter(|s| s.bounded)
        .flat_map(|s| s.registers.iter().copied())
        .collect();
    let life = Lifecycle {
        prepared,
        stacks: &stacks,
        stored_by: &stored_by,
        code: input.code,
        flows: RefCell::default(),
        targets: RefCell::default(),
    };

    let mut objects = Vec::new();
    let mut used = 0u64;
    for d in &drafts {
        checkpoint.check()?;
        if suppress_decoy(d, &strong_tail, &mem) || isolated_unbounded_stack(d, &drafts) {
            continue;
        }
        let mut state = d.state;
        let mut exactness = d.exactness;
        let mut proofs = d.proofs.clone();
        if matches!(state, "live" | "array_element" | "embedded") {
            match life.judge(d) {
                Judged::None => {}
                Judged::Unknown => {
                    exactness = "at_least";
                    proofs.push("object.lifecycle.unknown");
                }
                Judged::Construction => {
                    state = "in_construction";
                    exactness = "at_least";
                    proofs.push("object.lifecycle.ctor");
                }
                Judged::Destruction => {
                    state = "in_destruction";
                    exactness = "at_least";
                    proofs.push("object.lifecycle.dtor");
                }
            }
        }
        if stack_set.contains(&d.start) || (d.place == Place::Stack && d.bounded) {
            proofs.push("object.reach.stack");
        }
        if global_set.contains(&d.start) || d.place == Place::Global {
            proofs.push("object.reach.global");
        }
        if register_set.contains(&d.start) {
            proofs.push("object.reach.register");
        }
        if d.place == Place::Stack && !d.bounded {
            proofs.push("object.stack.unbounded");
        }
        proofs.sort_unstable();
        proofs.dedup();
        let tier = tier_of(&proofs, d.head_vas.len(), state);
        objects.push(ReportedObject {
            width: d.width,
            start: d.start,
            state,
            tier,
            location: d.location,
            class_vftable: if exactness == "exact" {
                d.class_key
            } else {
                d.seen_head
            },
            exactness,
            proofs,
        });
        used += d.head_vas.len() as u64;
    }
    objects.sort_by_key(|o| (o.start, o.width));
    Ok(Census {
        status: if stopped { "refused:cap" } else { "ok" },
        candidates: words.len() as u64,
        unverified: words.len() as u64 - used.min(words.len() as u64),
        objects,
        words,
        refusals,
    })
}

/// `corpus_facts` names a word's width the way the heap lines do: 64 or 32,
/// not 8 or 4. The census itself counts bytes.
fn fact_width(width: u8) -> u8 {
    if width == 8 || width == 64 { 64 } else { 32 }
}

/// The `census`, `cobject`, `vword` and `crefusal` lines.
pub fn write_facts(out: &mut String, census: &Census) {
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "census\t{}\t{:x}\t{:x}",
        census.status, census.candidates, census.unverified
    );
    for o in &census.objects {
        let proofs = if o.proofs.is_empty() {
            "-".to_string()
        } else {
            o.proofs.join(",")
        };
        let _ = writeln!(
            out,
            "cobject\t{}\t{:x}\t{}\t{}\t{}\t{:x}\t{}\t{proofs}",
            fact_width(o.width),
            o.start,
            o.state,
            o.tier,
            o.location,
            o.class_vftable,
            o.exactness
        );
    }
    for &(width, address, value) in &census.words {
        let _ = writeln!(out, "vword\t{}\t{address:x}\t{value:x}", fact_width(width));
    }
    for r in &census.refusals {
        let _ = writeln!(out, "crefusal\t{}\t{}", r.code, r.subject);
    }
}

/// One thread's stack in one world, read.
struct StackWords {
    thread_id: u32,
    width: u8,
    /// `[low, high)` as read: from the stack pointer when bounded.
    range: (u64, u64),
    /// The whole stack, `[StackLimit, StackBase)`.
    whole: (u64, u64),
    bounded: bool,
    /// `(slot, value)`, ascending by slot.
    words: Vec<(u64, u64)>,
    registers: Vec<u64>,
}

fn read_stacks(threads: &[ThreadRoots], mem: &Mem<'_>) -> Vec<StackWords> {
    let mut out = Vec::new();
    for t in threads {
        if t.width != 4 && t.width != 8 {
            continue;
        }
        let live = t.live();
        let range = live.unwrap_or(t.stack);
        let step = u64::from(t.width);
        let mut words = Vec::new();
        let mut at = range.0.checked_next_multiple_of(step).unwrap_or(u64::MAX);
        let mut left = MAX_STACK_WORDS;
        while at.checked_add(step).is_some_and(|next| next <= range.1) && left > 0 {
            if let Some(v) = mem.word(at, t.width) {
                words.push((at, v));
            }
            at += step;
            left -= 1;
        }
        out.push(StackWords {
            thread_id: t.thread_id,
            width: t.width,
            range,
            whole: t.stack,
            bounded: live.is_some(),
            words,
            registers: if live.is_some() {
                t.registers.clone()
            } else {
                Vec::new()
            },
        });
    }
    out
}

enum Judged {
    None,
    Unknown,
    Construction,
    Destruction,
}

/// What one return address says about an object.
enum Frame {
    /// Its function stores none of the object's vptrs, or it is not a
    /// return address: the walk goes on outward.
    Passes,
    /// Its function stores one of them: a destructor (`true`) or not.
    Decides(bool),
    /// A store of one of them reaches its call by flow, but no entry the
    /// census knows does: it is in a function that stores the vptr, and
    /// which function that is cannot be said.
    Unidentified,
}

/// The most entries tried for one return address, nearest first.
const MAX_ENTRY_TRIES: usize = 32;

/// One [`prepare::flow_from`] answer, shared by every frame that asks.
type Flow = Rc<[u64]>;

struct Lifecycle<'a> {
    prepared: &'a Prepared,
    stacks: &'a [StackWords],
    /// Function start → the heads it stores, for the functions whose
    /// extent the map measured.
    stored_by: &'a HashMap<u64, BTreeSet<u64>>,
    code: &'a dyn MemoryTrait,
    /// [`prepare::flow_from`] by `(from, width)`, each decoded once.
    flows: RefCell<HashMap<(u64, u8), Flow>>,
    /// Per stack (by index): the entries its return addresses' direct calls
    /// name, ascending.
    targets: RefCell<HashMap<usize, Rc<[u64]>>>,
}

impl Lifecycle<'_> {
    /// Construction or destruction, by the innermost frame of a thread that
    /// holds the object: see the module doc.
    fn judge(&self, d: &Draft) -> Judged {
        let mut held: BTreeSet<u64> = d.vptr_at.iter().copied().collect();
        held.insert(d.start);
        let heads: BTreeSet<u64> = d.head_vas.iter().copied().collect();
        // The sections that hold a store of one of the object's vptrs: a
        // return address anywhere else passes without a decode.
        let store_spans: Vec<(u64, u64)> =
            self.prepared
                .spans
                .iter()
                .filter(|span| span.executable)
                .filter(|span| {
                    self.prepared.stores.iter().any(|st| {
                        heads.contains(&st.head) && span.start <= st.at && st.at < span.end
                    })
                })
                .map(|span| (span.start, span.end))
                .collect();
        if store_spans.is_empty() {
            return Judged::None;
        }
        let mut roles = BTreeSet::new();
        let mut unknown = false;
        for (index, s) in self.stacks.iter().enumerate() {
            if s.width != d.width {
                continue;
            }
            let holds = s.registers.iter().any(|r| held.contains(r))
                || s.words.iter().any(|(_, v)| held.contains(v));
            if !holds {
                continue;
            }
            let mut innermost = None;
            for &(slot, v) in &s.words {
                if !store_spans.iter().any(|&(a, b)| a <= v && v < b) {
                    continue;
                }
                match self.frame(v, d.width, &heads, index) {
                    Frame::Passes => {}
                    frame => {
                        innermost = Some((slot, frame));
                        break;
                    }
                }
            }
            let Some((slot, frame)) = innermost else {
                continue;
            };
            if s.bounded && self.owns_frame(s, slot, d.start) {
                // The object lives in the deciding function's own frame:
                // that function built it in place, and does not say whether
                // it is under construction.
                continue;
            }
            match frame {
                _ if !s.bounded => unknown = true,
                Frame::Decides(destructor) => {
                    roles.insert(destructor);
                }
                Frame::Unidentified => unknown = true,
                Frame::Passes => {}
            }
        }
        match (roles.len(), unknown) {
            (0, false) => Judged::None,
            (1, false) if roles.contains(&true) => Judged::Destruction,
            (1, false) => Judged::Construction,
            _ => Judged::Unknown,
        }
    }

    /// What the return address `v` on stack `index` says about an object
    /// whose vptrs are `heads`.
    fn frame(&self, v: u64, width: u8, heads: &BTreeSet<u64>, index: usize) -> Frame {
        let sites: Vec<u64> = prepare::call_sites(v, width, self.code)
            .into_iter()
            .map(|(site, _)| site)
            .collect();
        if sites.is_empty() {
            return Frame::Passes;
        }
        // A measured extent (x64 `.pdata`) names the function.
        if self.prepared.span_of(v).is_some_and(|f| f.end.is_some()) {
            return match self.prepared.function_of(v) {
                Some(f)
                    if self
                        .stored_by
                        .get(&f)
                        .is_some_and(|stores| !stores.is_disjoint(heads)) =>
                {
                    Frame::Decides(self.prepared.is_destructor(f))
                }
                _ => Frame::Passes,
            };
        }
        // Otherwise a function is the entry whose own flow reaches the call.
        if let Some(entry) = self.identify(v, width, &sites, index) {
            let flow = self.flow(entry, width);
            let stores = self
                .prepared
                .stores
                .iter()
                .any(|st| heads.contains(&st.head) && flow.binary_search(&st.at).is_ok());
            return if stores {
                Frame::Decides(self.prepared.is_destructor(entry))
            } else {
                Frame::Passes
            };
        }
        let (Some(&low), Some(&high)) = (sites.iter().min(), sites.iter().max()) else {
            return Frame::Passes;
        };
        let low = low.saturating_sub(prepare::FLOW_WINDOW);
        let stores = &self.prepared.stores;
        let first = stores.partition_point(|st| st.at < low);
        for st in stores[first..].iter().take_while(|st| st.at <= high) {
            if heads.contains(&st.head) {
                let flow = self.flow(st.at, width);
                if sites.iter().any(|site| flow.binary_search(site).is_ok()) {
                    return Frame::Unidentified;
                }
            }
        }
        Frame::Passes
    }

    /// The nearest entry at or below `v` whose own flow reaches one of
    /// `sites`, among the map's entries, the destructors and the targets of
    /// the direct calls this stack's return addresses follow.
    fn identify(&self, v: u64, width: u8, sites: &[u64], index: usize) -> Option<u64> {
        let span = self.prepared.code_span(v)?;
        let low = v.saturating_sub(prepare::FLOW_WINDOW).max(span.start);
        let in_reach = |a: u64| low <= a && a <= v;
        let functions = &self.prepared.functions;
        let first = functions.partition_point(|f| f.start < low);
        let mut candidates: Vec<u64> = functions[first..]
            .iter()
            .take_while(|f| f.start <= v)
            .filter(|f| f.owner == f.start)
            .map(|f| f.start)
            .collect();
        candidates.extend(
            self.prepared
                .destructors
                .iter()
                .copied()
                .filter(|&a| in_reach(a)),
        );
        candidates.extend(self.targets(index).iter().copied().filter(|&a| in_reach(a)));
        candidates.sort_unstable_by(|a, b| b.cmp(a));
        candidates.dedup();
        candidates.into_iter().take(MAX_ENTRY_TRIES).find(|&entry| {
            let flow = self.flow(entry, width);
            sites.iter().any(|site| flow.binary_search(site).is_ok())
        })
    }

    fn flow(&self, from: u64, width: u8) -> Rc<[u64]> {
        if let Some(flow) = self.flows.borrow().get(&(from, width)) {
            return Rc::clone(flow);
        }
        let flow: Rc<[u64]> = prepare::flow_from(from, width, self.code, self.prepared).into();
        self.flows
            .borrow_mut()
            .insert((from, width), Rc::clone(&flow));
        flow
    }

    /// The entries the direct calls before stack `index`'s return addresses
    /// name, and the entries behind their thunks.
    fn targets(&self, index: usize) -> Rc<[u64]> {
        if let Some(targets) = self.targets.borrow().get(&index) {
            return Rc::clone(targets);
        }
        let s = &self.stacks[index];
        let mut out = Vec::new();
        for &(_, v) in &s.words {
            if self.prepared.code_span(v).is_none() {
                continue;
            }
            for (_, target) in prepare::call_sites(v, s.width, self.code) {
                if target != 0 {
                    out.push(target);
                    out.push(prepare::entry_behind(target, s.width, self.code));
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        let targets: Rc<[u64]> = out.into();
        self.targets.borrow_mut().insert(index, Rc::clone(&targets));
        targets
    }

    /// Whether `start` lies in the frame the return address at `slot`
    /// belongs to: above the slot, and below the next return address above
    /// it (or the stack's base).
    fn owns_frame(&self, s: &StackWords, slot: u64, start: u64) -> bool {
        if !(slot < start && start < s.range.1) {
            return false;
        }
        let first = s.words.partition_point(|&(at, _)| at <= slot);
        !s.words[first..]
            .iter()
            .take_while(|&&(at, _)| at < start)
            .any(|&(_, v)| {
                self.prepared.code_span(v).is_some() && prepare::follows_call(v, s.width, self.code)
            })
    }
}

struct Draft {
    width: u8,
    start: u64,
    class_key: u64,
    seen_head: u64,
    head_vas: Vec<u64>,
    /// Where each of the object's vptrs is.
    vptr_at: Vec<u64>,
    exactness: &'static str,
    state: &'static str,
    location: &'static str,
    place: Place,
    /// For a stack object: whether its thread's stack pointer is known.
    bounded: bool,
    proofs: Vec<&'static str>,
    user: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Busy,
    Free,
    Stack,
    Global,
    None,
}

pub(crate) struct Mem<'a> {
    regions: &'a [(u64, &'a [u8])],
}

impl<'a> Mem<'a> {
    fn bytes(&self, address: u64, len: usize) -> Option<&'a [u8]> {
        // `regions` is sorted by start. A dump's ranges do not overlap.
        let i = self.regions.partition_point(|&(start, _)| start <= address);
        let (start, bytes) = self.regions.get(i.checked_sub(1)?)?;
        let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
        bytes.get(offset..offset.checked_add(len)?)
    }

    fn word(&self, address: u64, width: u8) -> Option<u64> {
        self.bytes(address, width as usize)
            .map(|b| read_width(b, width))
    }

    fn i32(&self, address: u64) -> Option<i32> {
        self.bytes(address, 4)
            .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn draft_of(
    width: u8,
    start: u64,
    group: &[(u64, usize)],
    prepared: &Prepared,
    mem: &Mem<'_>,
    heaps: &DumpHeaps,
    stacks: &[StackWords],
) -> Option<Draft> {
    let _ = mem;
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for &(_, index) in group {
        *counts.entry(prepared.heads[index].class_key).or_default() += 1;
    }
    let (&class_key, _) = counts
        .iter()
        .max_by_key(|(k, n)| (*n, std::cmp::Reverse(**k)))?;
    let class_tables = prepared
        .heads
        .iter()
        .find(|h| h.class_key == class_key)?
        .class_tables;
    let mine: Vec<(u64, usize)> = group
        .iter()
        .copied()
        .filter(|&(_, index)| prepared.heads[index].class_key == class_key)
        .collect();
    let head_vas: Vec<u64> = mine.iter().map(|&(_, i)| prepared.heads[i].head).collect();
    let vptr_at: Vec<u64> = mine.iter().map(|&(a, _)| a).collect();
    let seen_head = *head_vas.first().unwrap_or(&class_key);
    let exact = head_vas.len() as u16 >= class_tables && class_tables > 0;
    let (place, user, bounded) = locate(start, width, heaps, prepared, stacks)?;
    let (state, location, proof) = match place {
        Place::Free => ("stale", "heap", "object.heap.free"),
        Place::Busy => ("live", "heap", "object.heap"),
        Place::Stack => ("live", "stack", "object.stack"),
        Place::Global => ("live", "global", "object.global"),
        Place::None => return None,
    };
    let mut proofs = vec![proof];
    if head_vas.len() >= 2 {
        proofs.push("object.mi");
    }
    Some(Draft {
        width,
        start,
        class_key,
        seen_head,
        head_vas,
        vptr_at,
        exactness: if exact { "exact" } else { "at_least" },
        state,
        location,
        place,
        bounded,
        proofs,
        user,
    })
}

/// Where `start` is: a heap block, a stack, a module's data. `None` for an
/// object on a stack below its thread's stack pointer: a frame that has
/// returned.
fn locate(
    start: u64,
    width: u8,
    heaps: &DumpHeaps,
    prepared: &Prepared,
    stacks: &[StackWords],
) -> Option<(Place, Option<u64>, bool)> {
    if let HeapPlace::Block(_, block) = heaps.place_at(start) {
        return match block.state {
            BlockState::Free => Some((Place::Free, block.user_address, false)),
            BlockState::Busy => Some((
                Place::Busy,
                block.user_address.or(Some(block.address)),
                false,
            )),
            BlockState::Internal(_) => Some((Place::None, None, false)),
        };
    }
    let on = stacks
        .iter()
        .filter(|s| s.width == width && s.whole.0 <= start && start < s.whole.1);
    let mut seen = false;
    for s in on {
        seen = true;
        if s.range.0 <= start && start < s.range.1 {
            return Some((Place::Stack, None, s.bounded));
        }
    }
    if seen {
        // Below the stack pointer: a frame that has returned.
        return None;
    }
    if span_has(start, &prepared.spans, false) {
        return Some((Place::Global, None, false));
    }
    Some((Place::None, None, false))
}

/// `executable` selects executable spans; otherwise writable non-executable.
fn span_has(address: u64, spans: &[ImageSpan], executable: bool) -> bool {
    spans.iter().any(|s| {
        let kind = if executable {
            s.executable
        } else {
            s.writable && !s.executable
        };
        kind && s.start <= address && address < s.end
    })
}

fn tag_containers(drafts: &mut [Draft], mem: &Mem<'_>) {
    let mut by_user: BTreeMap<(u8, u64), Vec<usize>> = BTreeMap::new();
    for (i, d) in drafts.iter().enumerate() {
        if d.place == Place::Busy
            && let Some(user) = d.user
        {
            by_user.entry((d.width, user)).or_default().push(i);
        }
    }
    for indexes in by_user.values() {
        if indexes.len() < 2 {
            continue;
        }
        let width = drafts[indexes[0]].width;
        let Some(user) = drafts[indexes[0]].user else {
            continue;
        };
        let mut starts: Vec<u64> = indexes.iter().map(|&i| drafts[i].start).collect();
        starts.sort_unstable();
        starts.dedup();
        if starts.len() < 2 {
            continue;
        }
        let stride = starts[1] - starts[0];
        let uniform = stride != 0 && starts.windows(2).all(|w| w[1] - w[0] == stride);
        if uniform {
            let first = starts[0];
            let header = first.saturating_sub(user);
            let count = mem.word(user, width).unwrap_or(0);
            if header == u64::from(width) && count == starts.len() as u64 {
                for &i in indexes {
                    drafts[i].location = "array";
                    drafts[i].state = "array_element";
                    drafts[i].proofs.push("object.array");
                }
                continue;
            }
            if header > u64::from(width) {
                let free = header_slots(mem, user, first, width);
                for &i in indexes {
                    drafts[i].location = "pool";
                    drafts[i].proofs.push("object.pool");
                    if free.contains(&drafts[i].start) {
                        drafts[i].state = "stale";
                        drafts[i].exactness = "at_least";
                        drafts[i].proofs.retain(|p| *p != "object.heap");
                        drafts[i].proofs.push("object.heap.free");
                    }
                }
                continue;
            }
        }
        // Several objects in one block, not an array and not a pool: the
        // one at the block's start contains the others.
        let owner_start = indexes
            .iter()
            .copied()
            .find(|&i| drafts[i].start == user)
            .map(|i| drafts[i].start)
            .or_else(|| indexes.iter().map(|&i| drafts[i].start).min());
        for &i in indexes {
            if Some(drafts[i].start) == owner_start {
                continue;
            }
            drafts[i].location = "embedded";
            drafts[i].state = "embedded";
            drafts[i].proofs.push("object.embedded");
        }
    }
}

fn header_slots(mem: &Mem<'_>, user: u64, first: u64, width: u8) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    let step = u64::from(width);
    let mut at = user;
    while at.saturating_add(step) <= first {
        if let Some(p) = mem.word(at, width)
            && p >= first
        {
            out.insert(p);
        }
        at += step;
    }
    out
}

/// On a stack whose pointer the dump does not hold, a temporary a returned
/// function left behind cannot be told from a live frame's object by the
/// pointer. The live frame's objects sit within a page of each other; an
/// isolated one is not reported.
fn isolated_unbounded_stack(d: &Draft, drafts: &[Draft]) -> bool {
    if d.place != Place::Stack || d.bounded {
        return false;
    }
    let mut any = false;
    for o in drafts
        .iter()
        .filter(|o| o.place == Place::Stack && o.start != d.start)
    {
        any = true;
        if o.start.abs_diff(d.start) <= 0x1000 {
            return false;
        }
    }
    any
}

fn suppress_decoy(d: &Draft, strong_tail: &HashMap<(u8, u64), bool>, mem: &Mem<'_>) -> bool {
    if d.place != Place::Busy || d.head_vas.len() != 1 || d.location != "heap" || d.state != "live"
    {
        return false;
    }
    if !strong_tail
        .get(&(d.width, d.class_key))
        .copied()
        .unwrap_or(false)
    {
        return false;
    }
    !tail_nonzero(mem, d.start, d.width)
}

fn tier_of(proofs: &[&str], hits: usize, state: &str) -> &'static str {
    let lifecycle = proofs.iter().any(|p| p.starts_with("object.lifecycle"));
    let unbounded = proofs.contains(&"object.stack.unbounded");
    let mi = proofs.contains(&"object.mi");
    let context = proofs.iter().any(|p| {
        matches!(
            *p,
            "object.heap"
                | "object.stack"
                | "object.global"
                | "object.array"
                | "object.pool"
                | "object.embedded"
        )
    });
    if mi
        && hits >= 2
        && context
        && !lifecycle
        && !unbounded
        && matches!(state, "live" | "embedded" | "array_element")
    {
        return "proven";
    }
    if unbounded {
        return "candidate";
    }
    if proofs.len() >= 2 {
        "observed"
    } else {
        "candidate"
    }
}

fn object_start(addr: u64, head: &VftableHead, mem: &Mem<'_>) -> u64 {
    let mut start = addr.wrapping_sub(head.offset as u64);
    if head.cd_offset != 0
        && let Some(disp) = mem.i32(addr.wrapping_sub(head.cd_offset as u64))
    {
        start = (start as i64).wrapping_sub(i64::from(disp)) as u64;
    }
    start
}

fn tail_nonzero(mem: &Mem<'_>, start: u64, width: u8) -> bool {
    mem.bytes(start.wrapping_add(u64::from(width)), TAIL)
        .is_some_and(|b| b.iter().any(|&x| x != 0))
}

fn pointers_in(mem: &Mem<'_>, ranges: &[(u64, u64)]) -> Vec<u64> {
    let mut out = Vec::new();
    for &(start, end) in ranges {
        let mut at = start;
        let mut left = MAX_STACK_WORDS;
        while at.checked_add(8).is_some_and(|next| next <= end) && left > 0 {
            if let Some(v) = mem.word(at, 8) {
                out.push(v);
            }
            if let Some(v) = mem.word(at, 4) {
                out.push(v);
            }
            at += 4;
            left -= 1;
        }
    }
    out
}

fn read_width(bytes: &[u8], width: u8) -> u64 {
    if width == 8 {
        u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]))
    } else {
        u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap_or([0; 4])))
    }
}

/// A [`Severity::Refused`](crate::diagnostics::Severity::Refused) finding.
pub(crate) fn refused(
    code: &'static str,
    subject: impl Into<String>,
    message: impl Into<String>,
) -> Refusal {
    Refusal::new(
        crate::diagnostics::Severity::Refused,
        subject,
        message,
        code,
    )
}
