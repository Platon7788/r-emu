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
//! words below the pointer are frames that have returned. The 32-bit world
//! of a WOW64 thread written by a 64-bit writer has its stack pointer and
//! registers from the WOW64 CPU area its proven TEB64 names (or from a
//! compatibility-mode frame), when the dump proves them
//! ([`MinidumpLoader::thread_context_of_width`](crate::MinidumpLoader::thread_context_of_width),
//! task WOW64-CTX). A world whose stack pointer is still not held (that
//! refused, `PE0200`..`PE0212`, or a pointer outside the stack) is read
//! whole, and is said to be: `PE0191`, whose message leads with the reason
//! (the WOW64 refusal's code and sentence, when that is the reason),
//! `object.stack.unbounded` on what was found there, and no construction or
//! destruction judged from it (`object.lifecycle.unknown`).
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
//! # Bounds
//!
//! A dump is hostile input, and every pass is held to a ceiling that
//! refuses by name (`PE0193`, `PE0194`) rather than grows: the candidate
//! words ([`MAX_CANDIDATE_WORDS`]), the store scan ([`MAX_STORE_SCAN_BYTES`],
//! [`MAX_VPTR_STORES`]), the code analysis of each phase
//! ([`MAX_FLOW_STEPS`]), the return-address candidates
//! ([`MAX_CODE_ADDRESSES`]), the stack words and the pool headers read.
//! Each stack is analysed once for every object: its return addresses are
//! decided once, each code address once per census, and an object is
//! judged by a lookup of the heads it holds in its threads' innermost
//! deciding frames. A verdict a ceiling left unsaid is
//! `object.lifecycle.unknown`, never a guess.
//!
//! [`census_of_dump`] is the door for a dump; [`census`] is the same rule
//! over inputs a caller gathered.

mod dump;
mod prepare;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use remu64::memory::MemoryTrait;

use crate::diagnostics::{CENSUS_ANALYSIS_CAPPED, CENSUS_CAPPED, CENSUS_STACK_UNBOUNDED, Refusal};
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
    /// What preparation could not finish: each a `PE0194` naming the
    /// ceiling it reached. While one is here the stores or the destructors
    /// are not all known, and an object a thread holds is
    /// `object.lifecycle.unknown`. The census reports them among its own.
    pub refusals: Vec<Refusal>,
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
    /// Why the world has no stack pointer, when the reader that was asked
    /// said (a [`Wow64ContextRefusal`](crate::wow64_context::Wow64ContextRefusal)'s
    /// sentence, which leads with its code). It leads the `PE0191` message.
    pub no_context: Option<String>,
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
            no_context: None,
        }
    }

    /// The same, with the world's stack pointer and registers.
    #[must_use]
    pub fn with_context(mut self, sp: u64, registers: Vec<u64>) -> Self {
        self.sp = Some(sp);
        self.registers = registers;
        self.no_context = None;
        self
    }

    /// The same, saying why the world has no stack pointer.
    #[must_use]
    pub fn without_context(mut self, reason: String) -> Self {
        self.sp = None;
        self.registers = Vec::new();
        self.no_context = Some(reason);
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
    /// `PE0194`.
    pub refusals: Vec<Refusal>,
}

pub use crate::limits::{
    MAX_CANDIDATE_WORDS, MAX_CODE_ADDRESSES, MAX_FLOW_STEPS, MAX_STORE_SCAN_BYTES, MAX_VPTR_STORES,
};
use crate::limits::{
    MAX_ENTRY_TRIES, MAX_GLOBAL_WORDS, MAX_HEADER_WORDS, MAX_STACK_WORDS, MAX_TOTAL_STACK_WORDS,
};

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
    let code_set = SpanSet::new(&prepared.spans, true);
    let data_set = SpanSet::new(&prepared.spans, false);
    let mut class_tables: HashMap<u64, u16> = HashMap::new();
    for head in &prepared.heads {
        class_tables
            .entry(head.class_key)
            .or_insert(head.class_tables);
    }
    let mut refusals = prepared.refusals.clone();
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

    let (stacks, stacks_short) = read_stacks(input.threads, &mem);
    if stacks_short {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "stack words",
            format!("a stack is read in part: past {MAX_STACK_WORDS} words of one or {MAX_TOTAL_STACK_WORDS} of all, a thread may hold an object the census does not see, so no construction or destruction is judged"),
        ));
    }
    for s in &stacks {
        let Some(why) = &s.unbounded_because else {
            continue;
        };
        refusals.push(refused(
            CENSUS_STACK_UNBOUNDED,
            format!("thread {} {}-bit stack", s.thread_id, u32::from(s.width) * 8),
            format!("{why}; so the whole stack is read: objects found on it are marked object.stack.unbounded, it reaches nothing, and no construction or destruction is judged from it"),
        ));
    }

    let mut groups: BTreeMap<(u8, u64), Vec<(u64, usize)>> = BTreeMap::new();
    for (addr, index) in hits {
        let head = &prepared.heads[index];
        let start = object_start(addr, head, &mem);
        if code_set.contains(start) {
            continue;
        }
        groups
            .entry((head.width, start))
            .or_default()
            .push((addr, index));
    }

    let places = StackPlaces::new(&stacks);
    let mut drafts = Vec::new();
    let mut stride = checkpoint.stride(256);
    for ((width, start), group) in &groups {
        if stride.tick() {
            return Err(crate::cancel::Cancelled);
        }
        let at = Where {
            heaps: input.heaps,
            stacks: &places,
            data: &data_set,
        };
        if let Some(draft) = draft_of(*width, *start, group, prepared, &class_tables, &at) {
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
    if tag_containers(&mut drafts, &mem) {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "pool headers",
            format!("the pool test read {MAX_HEADER_WORDS} header words: the objects in the blocks past it are not reported"),
        ));
    }
    let stack_starts: Vec<u64> = {
        let mut v: Vec<u64> = drafts
            .iter()
            .filter(|d| d.place == Place::Stack)
            .map(|d| d.start)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    };

    let data_spans: Vec<(u64, u64)> = prepared
        .spans
        .iter()
        .filter(|s| s.writable && !s.executable)
        .map(|s| (s.start, s.end))
        .collect();
    let starts: HashSet<u64> = drafts.iter().map(|d| d.start).collect();
    let (global_set, globals_short) = pointers_in(&mem, &data_spans, &starts);
    if globals_short {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "global words",
            format!("the reach test read {MAX_GLOBAL_WORDS} words of the modules' data: an object a global past them points to is not said to be reached from one"),
        ));
    }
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
    let life = Lifecycle::new(prepared, &stacks, stacks_short, input.code, checkpoint)?;
    refusals.extend(life.refusals.iter().cloned());

    let mut objects = Vec::new();
    let mut used = 0u64;
    let mut stride = checkpoint.stride(256);
    for d in &drafts {
        if stride.tick() {
            return Err(crate::cancel::Cancelled);
        }
        if d.withheld
            || suppress_decoy(d, &strong_tail, &mem)
            || isolated_unbounded_stack(d, &stack_starts)
        {
            continue;
        }
        let mut state = d.state;
        let mut exactness = d.exactness;
        let mut proofs = d.proofs.clone();
        if matches!(state, "live" | "array_element" | "embedded") {
            match life.judge(d, &stacks) {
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
    /// Why the stack is not bounded, leading the `PE0191` message; `None`
    /// when it is.
    unbounded_because: Option<String>,
    /// `(slot, value)`, ascending by slot.
    words: Vec<(u64, u64)>,
    registers: Vec<u64>,
}

/// Why `t`'s stack has no live range: its stack pointer is outside the
/// stack, or the reader asked for it said why there is none.
fn unbounded_because(t: &ThreadRoots) -> String {
    match (t.sp, &t.no_context) {
        (Some(sp), _) => format!(
            "the stack pointer {sp:#x} is outside the stack [{:#x}, {:#x})",
            t.stack.0, t.stack.1
        ),
        (None, Some(reason)) => reason.clone(),
        (None, None) => "the dump holds no stack pointer for this world".to_string(),
    }
}

/// Every thread's stack in every world, and whether one was read in part
/// ([`MAX_STACK_WORDS`], [`MAX_TOTAL_STACK_WORDS`]).
fn read_stacks(threads: &[ThreadRoots], mem: &Mem<'_>) -> (Vec<StackWords>, bool) {
    let mut out = Vec::new();
    let mut total = MAX_TOTAL_STACK_WORDS;
    let mut short = false;
    for t in threads {
        if t.width != 4 && t.width != 8 {
            continue;
        }
        let live = t.live();
        let range = live.unwrap_or(t.stack);
        let step = u64::from(t.width);
        let mut words = Vec::new();
        let mut at = range.0.checked_next_multiple_of(step).unwrap_or(u64::MAX);
        let allowed = MAX_STACK_WORDS.min(total);
        let mut left = allowed;
        while at.checked_add(step).is_some_and(|next| next <= range.1) {
            if left == 0 {
                short = true;
                break;
            }
            if let Some(v) = mem.word(at, t.width) {
                words.push((at, v));
            }
            at += step;
            left -= 1;
        }
        total -= allowed - left;
        out.push(StackWords {
            thread_id: t.thread_id,
            width: t.width,
            range,
            whole: t.stack,
            bounded: live.is_some(),
            unbounded_because: live.is_none().then(|| unbounded_because(t)),
            words,
            registers: if live.is_some() {
                t.registers.clone()
            } else {
                Vec::new()
            },
        });
    }
    (out, short)
}

enum Judged {
    None,
    Unknown,
    Construction,
    Destruction,
}

/// What one return address says, for every object at once.
enum Frame {
    /// It is not a return address, or its function stores no vptr: the
    /// walk goes on outward.
    Passes,
    /// Its function stores these heads: a destructor (`true`) or not.
    Decides(Rc<[u64]>, bool),
    /// A store of each of these heads reaches its call by flow, but no
    /// entry the census knows does: it is in a function that stores the
    /// vptr, and which function that is cannot be said.
    Unidentified(Rc<[u64]>),
    /// A ceiling stopped the analysis before it said.
    Capped,
}

/// What the innermost frame that stores one of an object's heads says.
#[derive(Clone, Copy)]
enum Verdict {
    /// A destructor (`true`) or not.
    Decides(bool),
    Unidentified,
}

/// One stack's frames, analysed once for every object it holds.
#[derive(Default)]
struct StackFrames {
    /// The slots of its return addresses (a code word a call precedes),
    /// ascending: the frame boundaries.
    returns: Vec<u64>,
    /// Head → the innermost frame `(slot, verdict)` whose function stores
    /// it, in a section that holds a store of it.
    first: HashMap<u64, (u64, Verdict)>,
    /// The first slot a ceiling left unanalysed: nothing at or past it is
    /// known.
    capped_from: Option<u64>,
}

/// What a code word's calls are, decoded once.
struct Sites {
    /// The starts of the calls that end at it.
    sites: Box<[u64]>,
    /// Their direct targets, and the entries behind those targets' thunks.
    targets: Box<[u64]>,
}

enum Entry {
    Found(u64),
    None,
    Capped,
}

/// The census's code analysis: every answer about a code address is
/// worked out once and kept, within [`MAX_FLOW_STEPS`] and
/// [`MAX_CODE_ADDRESSES`].
struct Analysis<'a> {
    prepared: &'a Prepared,
    code: &'a dyn MemoryTrait,
    sections: &'a prepare::CodeSpans<'a>,
    /// Function start → the heads it stores, for the functions whose
    /// extent the map measured.
    stored_by: HashMap<u64, Rc<[u64]>>,
    budget: prepare::Budget,
    sites: HashMap<(u64, u8), Rc<Sites>>,
    addresses_capped: bool,
    flows: HashMap<(u64, u8), Option<Rc<prepare::Flow>>>,
    /// Entry → the heads its flow stores.
    entry_heads: HashMap<(u64, u8), Option<Rc<[u64]>>>,
    /// Return address → the heads whose stores reach its call by flow.
    unnamed: HashMap<(u64, u8), Option<Rc<[u64]>>>,
}

impl Analysis<'_> {
    fn sites(&mut self, v: u64, width: u8) -> Option<Rc<Sites>> {
        if let Some(found) = self.sites.get(&(v, width)) {
            return Some(Rc::clone(found));
        }
        if self.sites.len() >= MAX_CODE_ADDRESSES {
            self.addresses_capped = true;
            return None;
        }
        let calls = prepare::call_sites(v, width, self.code);
        let mut targets = Vec::new();
        for &(_, target) in &calls {
            if target != 0 {
                targets.push(target);
                targets.push(prepare::entry_behind(target, width, self.code));
            }
        }
        let found = Rc::new(Sites {
            sites: calls.iter().map(|&(site, _)| site).collect(),
            targets: targets.into(),
        });
        self.sites.insert((v, width), Rc::clone(&found));
        Some(found)
    }

    fn flow(&mut self, from: u64, width: u8) -> Option<Rc<prepare::Flow>> {
        if let Some(flow) = self.flows.get(&(from, width)) {
            return flow.clone();
        }
        let flow = prepare::flow_from(from, width, self.code, self.prepared, &mut self.budget)
            .map(Rc::new);
        self.flows.insert((from, width), flow.clone());
        flow
    }

    /// The heads of the stores `entry`'s flow reaches.
    fn entry_heads(&mut self, entry: u64, width: u8) -> Option<Rc<[u64]>> {
        if let Some(heads) = self.entry_heads.get(&(entry, width)) {
            return heads.clone();
        }
        let heads = self.flow(entry, width).map(|flow| {
            let stores = &self.prepared.stores;
            let mut heads = Vec::new();
            for at in flow.instructions() {
                let first = stores.partition_point(|st| st.at < at);
                heads.extend(
                    stores[first..]
                        .iter()
                        .take_while(|st| st.at == at)
                        .map(|st| st.head),
                );
            }
            heads.sort_unstable();
            heads.dedup();
            Rc::from(heads)
        });
        self.entry_heads.insert((entry, width), heads.clone());
        heads
    }

    /// The heads of the stores within [`prepare::FLOW_WINDOW`] below
    /// `sites` whose own flow reaches one of them.
    fn unnamed(&mut self, v: u64, width: u8, sites: &[u64]) -> Option<Rc<[u64]>> {
        if let Some(heads) = self.unnamed.get(&(v, width)) {
            return heads.clone();
        }
        let heads = self.unnamed_uncached(width, sites);
        self.unnamed.insert((v, width), heads.clone());
        heads
    }

    fn unnamed_uncached(&mut self, width: u8, sites: &[u64]) -> Option<Rc<[u64]>> {
        let (Some(&low), Some(&high)) = (sites.iter().min(), sites.iter().max()) else {
            return Some(Rc::from(Vec::new()));
        };
        let low = low.saturating_sub(prepare::FLOW_WINDOW);
        let stores = &self.prepared.stores;
        let first = stores.partition_point(|st| st.at < low);
        let mut heads: Vec<u64> = Vec::new();
        for st in stores[first..].iter().take_while(|st| st.at <= high) {
            if !self.budget.take(1) {
                return None;
            }
            if heads.contains(&st.head) {
                continue;
            }
            let flow = self.flow(st.at, width)?;
            if sites.iter().any(|&site| flow.holds(site)) {
                heads.push(st.head);
            }
        }
        heads.sort_unstable();
        Some(Rc::from(heads))
    }

    /// The nearest entry at or below `v` whose own flow reaches one of
    /// `sites`, among the map's entries, the destructors and `targets` (the
    /// entries the direct calls before this stack's return addresses name).
    fn identify(&mut self, v: u64, width: u8, sites: &[u64], targets: &[u64]) -> Entry {
        let Some(span) = self.sections.of(v) else {
            return Entry::None;
        };
        let low = v.saturating_sub(prepare::FLOW_WINDOW).max(span.start);
        let prepared = self.prepared;
        // The nearest MAX_ENTRY_TRIES of each list hold the nearest
        // MAX_ENTRY_TRIES of all three.
        let mut candidates = Vec::new();
        let upto = prepared.functions.partition_point(|f| f.start <= v);
        let mut taken = 0;
        for f in prepared.functions[..upto]
            .iter()
            .rev()
            .take_while(|f| f.start >= low)
        {
            if !self.budget.take(1) {
                return Entry::Capped;
            }
            if f.owner == f.start {
                candidates.push(f.start);
                taken += 1;
                if taken == MAX_ENTRY_TRIES {
                    break;
                }
            }
        }
        let nearest = |list: &[u64]| -> Vec<u64> {
            let upto = list.partition_point(|&a| a <= v);
            list[..upto]
                .iter()
                .rev()
                .take_while(|&&a| a >= low)
                .take(MAX_ENTRY_TRIES)
                .copied()
                .collect()
        };
        candidates.extend(nearest(&prepared.destructors));
        candidates.extend(nearest(targets));
        candidates.sort_unstable_by(|a, b| b.cmp(a));
        candidates.dedup();
        candidates.truncate(MAX_ENTRY_TRIES);
        for entry in candidates {
            match self.flow(entry, width) {
                None => return Entry::Capped,
                Some(flow) if sites.iter().any(|&site| flow.holds(site)) => {
                    return Entry::Found(entry);
                }
                Some(_) => {}
            }
        }
        Entry::None
    }

    /// What the return address `v` says. `targets` is `None` when a
    /// ceiling left this stack's call targets incomplete.
    fn frame(&mut self, v: u64, width: u8, targets: Option<&[u64]>) -> Frame {
        let Some(found) = self.sites(v, width) else {
            return Frame::Capped;
        };
        if found.sites.is_empty() {
            return Frame::Passes;
        }
        let prepared = self.prepared;
        // A measured extent (x64 `.pdata`) names the function.
        if let Some(span) = self.sections.of(v)
            && prepared.span_in(span, v).is_some_and(|f| f.end.is_some())
        {
            return match prepared.function_in(span, v) {
                Some(f) => match self.stored_by.get(&f) {
                    Some(heads) => Frame::Decides(Rc::clone(heads), prepared.is_destructor(f)),
                    None => Frame::Passes,
                },
                None => Frame::Passes,
            };
        }
        // Otherwise a function is the entry whose own flow reaches the call.
        let Some(targets) = targets else {
            return Frame::Capped;
        };
        match self.identify(v, width, &found.sites, targets) {
            Entry::Found(entry) => match self.entry_heads(entry, width) {
                None => Frame::Capped,
                Some(heads) if heads.is_empty() => Frame::Passes,
                Some(heads) => Frame::Decides(heads, prepared.is_destructor(entry)),
            },
            Entry::Capped => Frame::Capped,
            Entry::None => match self.unnamed(v, width, &found.sites) {
                None => Frame::Capped,
                Some(heads) if heads.is_empty() => Frame::Passes,
                Some(heads) => Frame::Unidentified(heads),
            },
        }
    }

    /// One stack's frames. `span_heads` names, per executable section (by
    /// index), the heads stored in it: a return address in a section that
    /// stores none of an object's heads passes for it, as before a decode.
    fn stack(
        &mut self,
        s: &StackWords,
        span_heads: &HashMap<usize, HashSet<u64>>,
        stride: &mut crate::cancel::Stride<'_, '_>,
    ) -> Result<StackFrames, crate::cancel::Cancelled> {
        let mut out = StackFrames::default();
        let mut targets = Vec::new();
        let mut whole = true;
        for &(slot, v) in &s.words {
            if stride.tick() {
                return Err(crate::cancel::Cancelled);
            }
            if self.sections.index_of(v).is_none() {
                continue;
            }
            match self.sites(v, s.width) {
                None => {
                    whole = false;
                    out.capped_from.get_or_insert(slot);
                }
                Some(found) => {
                    if !found.sites.is_empty() {
                        out.returns.push(slot);
                    }
                    targets.extend_from_slice(&found.targets);
                }
            }
        }
        targets.sort_unstable();
        targets.dedup();
        for &(slot, v) in &s.words {
            if stride.tick() {
                return Err(crate::cancel::Cancelled);
            }
            if out.capped_from.is_some_and(|c| slot >= c) {
                break;
            }
            let Some(in_span) = self.sections.index_of(v).and_then(|i| span_heads.get(&i)) else {
                continue;
            };
            let (heads, verdict) = match self.frame(v, s.width, whole.then_some(&targets[..])) {
                Frame::Passes => continue,
                Frame::Decides(heads, destructor) => (heads, Verdict::Decides(destructor)),
                Frame::Unidentified(heads) => (heads, Verdict::Unidentified),
                Frame::Capped => {
                    out.capped_from = Some(slot);
                    break;
                }
            };
            for &head in heads.iter().filter(|h| in_span.contains(h)) {
                out.first.entry(head).or_insert((slot, verdict));
            }
        }
        Ok(out)
    }
}

/// Construction and destruction, decided once per stack.
struct Lifecycle {
    /// Preparation stopped short: the stores or the destructors are not
    /// all known.
    stores_short: bool,
    /// A stack was read in part: a thread may hold an object unseen.
    stacks_short: bool,
    /// The heads with a store in an executable section.
    stored: HashSet<u64>,
    /// `(value, stack)` for every word and register of every stack, sorted.
    holders: Vec<(u64, u32)>,
    /// Per stack, by index.
    frames: Vec<StackFrames>,
    /// What a ceiling of this phase stopped.
    refusals: Vec<Refusal>,
    /// The distinct code words analysed, and the steps spent: the work,
    /// which a test holds to what the stacks hold rather than to what
    /// they hold times the objects.
    addresses: usize,
    steps: u64,
}

impl Lifecycle {
    fn new(
        prepared: &Prepared,
        stacks: &[StackWords],
        stacks_short: bool,
        code: &dyn MemoryTrait,
        checkpoint: &crate::cancel::Checkpoint<'_>,
    ) -> Result<Self, crate::cancel::Cancelled> {
        let stores_short = prepared
            .refusals
            .iter()
            .any(|r| r.code == CENSUS_ANALYSIS_CAPPED);
        let sections = prepare::CodeSpans::new(&prepared.spans);
        let mut span_heads: HashMap<usize, HashSet<u64>> = HashMap::new();
        let mut stored_by: HashMap<u64, Vec<u64>> = HashMap::new();
        for st in &prepared.stores {
            let Some(i) = sections.index_of(st.at) else {
                continue;
            };
            span_heads.entry(i).or_default().insert(st.head);
            if let Some(f) = prepared.function_in(&prepared.spans[i], st.at) {
                stored_by.entry(f).or_default().push(st.head);
            }
        }
        let stored: HashSet<u64> = span_heads.values().flatten().copied().collect();
        let mut holders: Vec<(u64, u32)> = Vec::new();
        for (i, s) in stacks.iter().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            holders.extend(s.words.iter().map(|&(_, v)| (v, i)));
            holders.extend(s.registers.iter().map(|&r| (r, i)));
        }
        holders.sort_unstable();
        holders.dedup();
        let mut life = Self {
            stores_short,
            stacks_short,
            stored,
            holders,
            frames: Vec::new(),
            refusals: Vec::new(),
            addresses: 0,
            steps: 0,
        };
        if stores_short || stacks_short || span_heads.is_empty() {
            return Ok(life);
        }
        let mut analysis = Analysis {
            prepared,
            code,
            sections: &sections,
            stored_by: stored_by
                .into_iter()
                .map(|(f, mut heads)| {
                    heads.sort_unstable();
                    heads.dedup();
                    (f, Rc::from(heads))
                })
                .collect(),
            budget: prepare::Budget::new(MAX_FLOW_STEPS),
            sites: HashMap::new(),
            addresses_capped: false,
            flows: HashMap::new(),
            entry_heads: HashMap::new(),
            unnamed: HashMap::new(),
        };
        let mut stride = checkpoint.stride(256);
        for s in stacks {
            life.frames
                .push(analysis.stack(s, &span_heads, &mut stride)?);
        }
        life.addresses = analysis.sites.len();
        life.steps = MAX_FLOW_STEPS - analysis.budget.left();
        if analysis.budget.capped() {
            life.refusals.push(refused(
                CENSUS_ANALYSIS_CAPPED,
                "census flow steps",
                format!("{}: the frames past it are not analysed, and an object their threads hold is object.lifecycle.unknown", prepare::flow_steps_message("census")),
            ));
        }
        if analysis.addresses_capped {
            life.refusals.push(refused(
                CENSUS_ANALYSIS_CAPPED,
                "return addresses",
                format!("the census decoded {MAX_CODE_ADDRESSES} distinct code words: the frames past them are not analysed, and an object their threads hold is object.lifecycle.unknown"),
            ));
        }
        Ok(life)
    }

    /// Construction or destruction, by the innermost frame of a thread that
    /// holds the object: see the module doc.
    fn judge(&self, d: &Draft, stacks: &[StackWords]) -> Judged {
        if !self.stores_short && !d.head_vas.iter().any(|h| self.stored.contains(h)) {
            return Judged::None;
        }
        if self.stacks_short {
            return Judged::Unknown;
        }
        let mut holding: Vec<u32> = Vec::new();
        for &value in d.vptr_at.iter().chain(std::iter::once(&d.start)) {
            let from = self.holders.partition_point(|&(v, _)| v < value);
            holding.extend(
                self.holders[from..]
                    .iter()
                    .take_while(|&&(v, _)| v == value)
                    .map(|&(_, i)| i),
            );
        }
        holding.sort_unstable();
        holding.dedup();
        let mut roles = BTreeSet::new();
        let mut unknown = false;
        for i in holding {
            let Some(s) = stacks.get(i as usize) else {
                continue;
            };
            if s.width != d.width {
                continue;
            }
            let Some(f) = self.frames.get(i as usize).filter(|_| !self.stores_short) else {
                unknown = true;
                continue;
            };
            let innermost = d
                .head_vas
                .iter()
                .filter_map(|h| f.first.get(h))
                .min_by_key(|&&(slot, _)| slot)
                .copied();
            let Some((slot, verdict)) = innermost else {
                if f.capped_from.is_some() {
                    unknown = true;
                }
                continue;
            };
            if s.bounded && slot < d.start && d.start < s.range.1 {
                if f.capped_from.is_some_and(|c| c < d.start) {
                    // A ceiling hides whether a frame boundary lies between.
                    unknown = true;
                    continue;
                }
                // The object lies above the deciding return address and
                // below the next one: the deciding function's own frame.
                // That function built it in place, and does not say whether
                // it is under construction.
                let next = f.returns.partition_point(|&r| r <= slot);
                if f.returns.get(next).is_none_or(|&r| r >= d.start) {
                    continue;
                }
            }
            match verdict {
                _ if !s.bounded => unknown = true,
                Verdict::Decides(destructor) => {
                    roles.insert(destructor);
                }
                Verdict::Unidentified => unknown = true,
            }
        }
        match (roles.len(), unknown) {
            (0, false) => Judged::None,
            (1, false) if roles.contains(&true) => Judged::Destruction,
            (1, false) => Judged::Construction,
            _ => Judged::Unknown,
        }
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
    /// Not reported: a ceiling stopped the test that would have said what
    /// it is.
    withheld: bool,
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

    /// The captured range holding `address`, else the first one above it.
    fn range_from(&self, address: u64) -> Option<(u64, u64)> {
        let i = self.regions.partition_point(|&(start, _)| start <= address);
        if let Some(&(start, bytes)) = i.checked_sub(1).and_then(|j| self.regions.get(j)) {
            let end = start.saturating_add(bytes.len() as u64);
            if address < end {
                return Some((start, end));
            }
        }
        let &(start, bytes) = self.regions.get(i)?;
        Some((start, start.saturating_add(bytes.len() as u64)))
    }
}

/// Address ranges, merged: whether any of them holds an address, in
/// `O(log n)`.
struct SpanSet(Vec<(u64, u64)>);

impl SpanSet {
    /// `executable` selects executable spans; otherwise writable
    /// non-executable ones.
    fn new(spans: &[ImageSpan], executable: bool) -> Self {
        let mut ranges: Vec<(u64, u64)> = spans
            .iter()
            .filter(|s| {
                if executable {
                    s.executable
                } else {
                    s.writable && !s.executable
                }
            })
            .filter(|s| s.start < s.end)
            .map(|s| (s.start, s.end))
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self(merged)
    }

    fn contains(&self, address: u64) -> bool {
        let i = self.0.partition_point(|&(start, _)| start <= address);
        i.checked_sub(1).is_some_and(|j| address < self.0[j].1)
    }
}

/// Where an address lies among the stacks.
#[derive(Clone, Copy)]
enum OnStack {
    Off,
    /// In a stack, below its stack pointer: a frame that has returned.
    Returned,
    /// In a stack's live part; whether its stack pointer is known.
    Live(bool),
}

/// The stacks of each width as elementary segments, each with what
/// [`locate`] says of an address in it: the first stack (in thread order)
/// whose live part holds it, else any stack that holds it. `O(log n)` a
/// question rather than a walk of every thread.
struct StackPlaces {
    /// `(width, segment start, answer)`, ascending.
    segments: Vec<(u8, u64, OnStack)>,
}

impl StackPlaces {
    fn new(stacks: &[StackWords]) -> Self {
        let mut segments = Vec::new();
        for width in [4u8, 8] {
            // (point, change): +1/-1 to the stacks holding it, or a live
            // part opening (+) or closing (-) for the stack at that index.
            let mut events: Vec<(u64, i8, u32)> = Vec::new();
            for (i, s) in stacks.iter().enumerate().filter(|(_, s)| s.width == width) {
                let i = u32::try_from(i).unwrap_or(u32::MAX);
                if s.whole.0 < s.whole.1 {
                    events.push((s.whole.0, 1, i));
                    events.push((s.whole.1, -1, i));
                }
                if s.range.0 < s.range.1 {
                    events.push((s.range.0, 2, i));
                    events.push((s.range.1, -2, i));
                }
            }
            events.sort_unstable();
            let mut holding = 0i64;
            let mut live: BTreeMap<u32, u32> = BTreeMap::new();
            let mut k = 0;
            while k < events.len() {
                let point = events[k].0;
                while k < events.len() && events[k].0 == point {
                    let (_, change, i) = events[k];
                    match change {
                        1 => holding += 1,
                        -1 => holding -= 1,
                        2 => *live.entry(i).or_default() += 1,
                        _ => {
                            if let Some(n) = live.get_mut(&i) {
                                *n -= 1;
                                if *n == 0 {
                                    live.remove(&i);
                                }
                            }
                        }
                    }
                    k += 1;
                }
                let answer = match live.keys().next() {
                    Some(&i) => OnStack::Live(stacks[i as usize].bounded),
                    None if holding > 0 => OnStack::Returned,
                    None => OnStack::Off,
                };
                segments.push((width, point, answer));
            }
        }
        Self { segments }
    }

    fn at(&self, width: u8, address: u64) -> OnStack {
        let i = self
            .segments
            .partition_point(|&(w, start, _)| (w, start) <= (width, address));
        match i.checked_sub(1).map(|j| self.segments[j]) {
            Some((w, _, answer)) if w == width => answer,
            _ => OnStack::Off,
        }
    }
}

/// What [`draft_of`] asks where an object is.
struct Where<'a> {
    heaps: &'a DumpHeaps,
    stacks: &'a StackPlaces,
    data: &'a SpanSet,
}

fn draft_of(
    width: u8,
    start: u64,
    group: &[(u64, usize)],
    prepared: &Prepared,
    class_tables: &HashMap<u64, u16>,
    at: &Where<'_>,
) -> Option<Draft> {
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for &(_, index) in group {
        *counts.entry(prepared.heads[index].class_key).or_default() += 1;
    }
    let (&class_key, _) = counts
        .iter()
        .max_by_key(|(k, n)| (*n, std::cmp::Reverse(**k)))?;
    let class_tables = *class_tables.get(&class_key)?;
    let mine: Vec<(u64, usize)> = group
        .iter()
        .copied()
        .filter(|&(_, index)| prepared.heads[index].class_key == class_key)
        .collect();
    let head_vas: Vec<u64> = mine.iter().map(|&(_, i)| prepared.heads[i].head).collect();
    let vptr_at: Vec<u64> = mine.iter().map(|&(a, _)| a).collect();
    let seen_head = *head_vas.first().unwrap_or(&class_key);
    let exact = head_vas.len() as u16 >= class_tables && class_tables > 0;
    let (place, user, bounded) = locate(start, width, at)?;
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
        withheld: false,
    })
}

/// Where `start` is: a heap block, a stack, a module's data. `None` for an
/// object on a stack below its thread's stack pointer: a frame that has
/// returned.
fn locate(start: u64, width: u8, at: &Where<'_>) -> Option<(Place, Option<u64>, bool)> {
    if let HeapPlace::Block(_, block) = at.heaps.place_at(start) {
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
    match at.stacks.at(width, start) {
        OnStack::Live(bounded) => return Some((Place::Stack, None, bounded)),
        // Below the stack pointer: a frame that has returned.
        OnStack::Returned => return None,
        OnStack::Off => {}
    }
    if at.data.contains(start) {
        return Some((Place::Global, None, false));
    }
    Some((Place::None, None, false))
}

/// Tags arrays, pools and embedded objects. `true` when
/// [`MAX_HEADER_WORDS`] stopped the pool test: the drafts of the blocks
/// past it are withheld.
fn tag_containers(drafts: &mut [Draft], mem: &Mem<'_>) -> bool {
    let mut header_words = MAX_HEADER_WORDS;
    let mut capped = false;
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
                let Some(free) = header_slots(mem, user, first, width, &mut header_words) else {
                    capped = true;
                    for &i in indexes {
                        drafts[i].withheld = true;
                    }
                    continue;
                };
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
    capped
}

/// The words at or above `first` in `[user, first)`, read a word at a time
/// from `user`, over the captured ranges only; `None` when that would read
/// more than `left` words.
fn header_slots(
    mem: &Mem<'_>,
    user: u64,
    first: u64,
    width: u8,
    left: &mut u64,
) -> Option<BTreeSet<u64>> {
    let mut out = BTreeSet::new();
    let step = u64::from(width);
    let mut at = user;
    while at.saturating_add(step) <= first {
        // Past a range the dump does not hold, to the next word of the
        // stride in the next one it does.
        let Some((start, end)) = mem.range_from(at) else {
            break;
        };
        if start > at {
            let skip = (start - at).div_ceil(step);
            let Some(next) = skip.checked_mul(step).and_then(|n| at.checked_add(n)) else {
                break;
            };
            at = next;
            continue;
        }
        while at.saturating_add(step) <= first.min(end) {
            *left = left.checked_sub(1)?;
            if let Some(p) = mem.word(at, width)
                && p >= first
            {
                out.insert(p);
            }
            at += step;
        }
        if at < end && at.saturating_add(step) <= first {
            // The word straddles the range's end: no range holds it whole.
            at += step;
        }
    }
    Some(out)
}

/// On a stack whose pointer the dump does not hold, a temporary a returned
/// function left behind cannot be told from a live frame's object by the
/// pointer. The live frame's objects sit within a page of each other; an
/// isolated one is not reported.
///
/// `stack_starts` is every stack draft's start, ascending and distinct.
fn isolated_unbounded_stack(d: &Draft, stack_starts: &[u64]) -> bool {
    if d.place != Place::Stack || d.bounded {
        return false;
    }
    let at = stack_starts.partition_point(|&s| s < d.start);
    let own = usize::from(stack_starts.get(at) == Some(&d.start));
    if stack_starts.len() == own {
        // No other stack object: nothing to be isolated from.
        return false;
    }
    let below = at
        .checked_sub(1)
        .is_some_and(|j| d.start - stack_starts[j] <= 0x1000);
    let above = stack_starts
        .get(at + own)
        .is_some_and(|&s| s - d.start <= 0x1000);
    !(below || above)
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

/// The values in `starts` that a word of `ranges` holds, read at every
/// fourth byte as a 64-bit and a 32-bit word, up to [`MAX_STACK_WORDS`]
/// positions a range, over the captured bytes only; and whether
/// [`MAX_GLOBAL_WORDS`] stopped the reading short.
fn pointers_in(
    mem: &Mem<'_>,
    ranges: &[(u64, u64)],
    starts: &HashSet<u64>,
) -> (HashSet<u64>, bool) {
    let mut out = HashSet::new();
    let mut left = MAX_GLOBAL_WORDS;
    for &(start, end) in ranges {
        let mut at = start;
        let mut positions = MAX_STACK_WORDS;
        while at.checked_add(8).is_some_and(|next| next <= end) && positions > 0 {
            let Some((held, _)) = mem.range_from(at) else {
                break;
            };
            if held > at {
                // Past what the dump does not hold, on the stride.
                let skip = (held - at).div_ceil(4);
                let Some(next) = skip.checked_mul(4).and_then(|n| at.checked_add(n)) else {
                    break;
                };
                positions = positions.saturating_sub(skip);
                at = next;
                continue;
            }
            if left == 0 {
                return (out, true);
            }
            left -= 1;
            for width in [8, 4] {
                if let Some(v) = mem.word(at, width)
                    && starts.contains(&v)
                {
                    out.insert(v);
                }
            }
            at += 4;
            positions -= 1;
        }
    }
    (out, false)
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
