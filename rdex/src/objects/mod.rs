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
//! A world the census **drops** is said by the same code: a TEB of that
//! world that does not prove, a `StackBase` or `StackLimit` the dump does not
//! hold, a `StackLimit` at or above `StackBase`, and an architecture whose
//! stacks the census does not read. A world the dump holds no vftable of is
//! the one case passed over in silence, because there is nothing in it to
//! find.
//!
//! # Identity and lifecycle are two answers
//!
//! Task K2 fix round G5, ruling R2: an object's **identity** (where it is,
//! which class, live in its block or stale — [`ObjectState`], [`ObjectTier`])
//! and its **lifecycle** ([`Lifecycle`]: [`LifecycleState`] with a
//! [`LifecycleBasis`]) are reported apart. An incomplete lifecycle no longer
//! lowers an identity's tier. The one coupling left is the class: an object
//! whose lifecycle is not `live` and that holds a vftable some known class's
//! chain has as a base's (or whose class has no known chain) may be that
//! class part-built or part-destroyed, so
//! its class is said `at_least`; a leaf class's vptr names its class
//! whatever a thread is doing.
//!
//! # The completeness certificate
//!
//! Ruling R1, a whitelist: **`Live` is said only on a `Complete` basis**, and
//! the basis is complete only when every condition below was positively
//! established for the object's thread world; anything not established is
//! `Incomplete` with its [`LifecycleReason`]s, and the state is `Unknown`
//! (never `Live` on an incomplete basis). Per world:
//!
//! - the thread list present and not empty (`no_threads`), every thread a
//!   thread-info list names in it (`thread_missing`), no thread ID twice
//!   (`duplicate_thread`), the world's TEB of each thread proven and its
//!   bounds held (`world_not_read`);
//! - each thread's context read at the world's width (`no_context`), its
//!   stack pointer within `[StackLimit, StackBase)` (`stack_bounds`); its
//!   TEB `StackBase` equal to what a source independent of the TEB gives —
//!   the end of the stack's reservation in the memory-info list, or the end
//!   of the thread list's stack descriptor — and to every such source given
//!   (`stack_base_unproven`, `stack_base_disagrees_reservation`,
//!   `stack_base_disagrees_descriptor`; fix round G5b: a base lowered above
//!   the stack pointer hides the frames above it). The stack is read to the
//!   highest base any source gives: more words can only add frames. Every
//!   word from the stack pointer to that base read (`stack_gap`); its
//!   instruction pointer in an executable section whose code the census read
//!   (`ip_not_read`);
//! - and, per object, no uncertain boundary below a holder (the reasons the
//!   frame analysis gives), no running function that stores one of the
//!   class's heads (`running`: the innermost frame's `this` may be in a
//!   volatile register), and no parked frame that decides.
//!
//! A module with no vftable of its own whose import address table holds a
//! head the census knows (a `__declspec(dllimport)` class, its constructor
//! inlined there) counts as unread code, as does one whose IAT cannot be
//! read, so a frame in it is uncertain and an instruction pointer in it fails
//! the certificate (`MAX_IMPORT_SLOTS` in `limits.rs`).
//!
//! # Construction and destruction
//!
//! **A lifecycle state is a hypothesis, and never rises above `candidate`**
//! (task K2 fix round G3, ruling L1; since G5 the candidate grade is the
//! lifecycle's own, not the identity's). Three review rounds each found a
//! critical wrong verdict from an ordinary MSVC code shape — the analysis's
//! domain is every shape a compiler emits, and the method's thresholds
//! (`proven` 100%, `observed` 99.5%) cannot rest on it. So an object this
//! analysis says is `in_construction` or `in_destruction` is reported at the
//! `candidate` tier, with its proofs (`object.lifecycle.ctor`/`.dtor`, and the
//! context and MI proofs it had) still listed, so the hypothesis and its
//! chain are visible. `object.lifecycle.unknown` keeps its meaning. If a
//! consumer needs a lifecycle at `observed`, the route is the full analysis:
//! tracking the `this` slot through every frame's stack, a may-analysis of
//! every path, and seeds in any slot — with the re-review's C1–C3 witness
//! cases (`Whole9`, `Switch10`, `Later11`) as its acceptance.
//!
//! The hypothesis: one thread has a return address into a function `F` that
//! stores one of the vptrs the object holds, and:
//!
//! - **(a)** the thread holds a pointer to the object where `F`'s `this`
//!   can be: a stack word in the live stack below the next return address
//!   above `F`'s (its own frame or an inner one; on x64 also `F`'s home space
//!   just past that return address, where `/Od` spills `this`). A frame is
//!   the innermost such. **A register never decides** (fix round G4, M-1): a
//!   nonvolatile register's value at the dump is the innermost running
//!   function's, and only an unwind of the frames below could prove `F`
//!   saved it unchanged — the census does not unwind (rdex's x64
//!   `virtual_unwind` needs each frame's `.pdata` entry and the thread's
//!   whole context; x86 has no unwind data), so a callee-saved register that
//!   holds the object where the innermost frame storing one of its heads
//!   would decide leaves it unknown; a volatile register is no holder. An
//!   outer frame's pointer says nothing of what `F` works on (review
//!   finding 1).
//!   What this does not do is track a `this` saved on the stack through
//!   every frame, so a finished object whose pointer a callee saved in its
//!   prologue below `F` (the source of a copy constructor parked in a
//!   member's copy) can read as `F`'s: that is the C1 case left to the
//!   follow-up, and why the state is a candidate.
//! - **(b)** `F` writes that vptr through its incoming `this`, **at the
//!   head's own offset**, on every path from its entry to that call
//!   ([`dataflow`]): a `lea` of the head that no store writes is not a store
//!   (review finding 2), and a store at another offset is a member's or an
//!   inlined base's (fix round G3). A function that stores the head through
//!   `this` only after the call, and stores it through nothing on any path
//!   to the call, passes: the object holding it is another one. **Anything
//!   the flow cannot say is unknown, never "passes"** (fix round G3, C2): a
//!   call the decoded flow does not reach (a `switch` case behind
//!   `jmp [table]`, a cold fragment, past the flow's window), a call reached
//!   with a state the flow did not follow from the entry (only by a backward
//!   branch), a flow cut short or left through an indirect jump that is not
//!   a tail call, a store on some paths only, a store through another
//!   pointer (a construction inlined into a caller).
//!
//! An object in the deciding function's own frame was built there in place:
//! unknown. **The thread's instruction pointer is a frame** (fix round G4,
//! I-2): a function the thread is inside that stores one of the object's
//! heads is not judged mid-function, so an object it may hold is unknown.
//! And **a `live` lifecycle needs the certificate** above: a world the
//! census dropped or read in part leaves every object of it unknown, and a
//! thread ID listed twice keeps each listing's stack, read whole with no
//! context, rather than being dropped.
//!
//! `F` is a destructor for the object when the destructor walk of some class
//! whose chain (the class's heads and its bases') holds the object's vptr
//! reached `F` ([`Prepared::destructor_for`], ruling R2). The walk is seeded
//! from the vftable slots proven to be deleting destructors — **any slot**,
//! not only the first (fix round G3, C3: a virtual destructor declared after
//! other virtual functions, every COM interface) — and admits only functions
//! that store a head of that chain, so a constructor a destructor calls for a
//! local of another class is not a destructor for that local (review finding
//! 3). Otherwise `F` is a constructor — **only for a class some walk
//! covers** ([`Prepared::seeded_classes`]): with no deleting destructor found
//! anywhere in its vftables a destructor cannot be told from a constructor,
//! and the verdict is unknown. A return address is a code word the
//! instruction before which is a call.
//!
//! Every object left unknown is said: one `PE0197` per thread world that
//! left one unknown (`thread <id> <N>-bit lifecycle`), naming why and listing
//! the objects.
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
//! A frame boundary is a return address into any module the census
//! analysed, those with no vftable included (fix round G3, I4: an outer
//! frame in such a module used to read as part of the inner function's). A
//! code word in a module the census did not analyse, or in a section it
//! could not read, is an **uncertain** boundary: it leaves unknown only an
//! object whose deciding frame it could hide (fix round G3, M5 — one such
//! word used to make every object its thread held unknown).
//!
//! # Containers, stale objects and tiers
//!
//! In a busy block the object at the user start owns the block and every
//! other object in it is `embedded`; with none there, a `new[]` count
//! cookie of at least 2, with two element starts holding one class, makes
//! every object at an element's start an `array_element` (fix round G3, I1:
//! a count of 1 is a structure's first field as often) — above the candidate
//! tier only for a class with the vector deleting destructor, the one MSVC
//! emits for a class some `new[]` allocates (fix round G4, I-3: a COM-style
//! `{ ULONG cRef; CFoo a; CFoo b; }` reached `proven`) — a pool's slots are
//! stale only through a free list walked from its header and are candidates
//! without one, and otherwise the block is a non-polymorphic container whose
//! objects are `embedded` candidates (rulings R3, R4). `object.heap` is the
//! user start's alone: a member gets no proof from its owner's block (I2). A
//! stale object is always "at least" the class its stale vptr names (R5).
//! `proven` needs the class exact (its distinct heads, not its hits: M1), a
//! legal start and every vptr in the block (R6); a reach proof comes only
//! from a pointer to the object, never its own location, and is information
//! rather than a proof toward the tier (R7).
//!
//! # Bounds
//!
//! A dump is hostile input, and every pass is held to a ceiling that
//! refuses by name (`PE0193`, `PE0194`) rather than grows: the candidate
//! words ([`MAX_CANDIDATE_WORDS`]), the store scan ([`MAX_STORE_SCAN_BYTES`],
//! [`MAX_VPTR_STORES`]), the code analysis of each phase
//! ([`MAX_FLOW_STEPS`]), the return-address candidates
//! ([`MAX_CODE_ADDRESSES`]), the stack words and the pool headers read.
//! A head of a width that is neither 4 nor 8 is refused by name before any
//! word is read.
//! Each stack is analysed once for every object: its return addresses are
//! decided once per stack, and an object is judged by a binary search of
//! the frames of the heads it holds (each head's frames are in slot order).
//! What is kept per code address for the whole census is the call sites
//! before it, each entry's flow, its data-flow facts, the heads it stores
//! and the unnamed-store answer; naming a frame's function
//! ([`Prepared::function_of`], or the nearest entry whose flow reaches the
//! call) is asked again for each stack a code word appears on, within the
//! same [`MAX_FLOW_STEPS`] (fix round G3, M7: "each code address once" was
//! not what the code does). A verdict a ceiling left unsaid is
//! `object.lifecycle.unknown`, never a guess.
//!
//! # Code the dump does not hold, and objects withheld
//!
//! An executable section the dump and the module files do not supply whole is
//! read up to the page that is missing and named (`PE0195`,
//! [`Prepared::unread_code`]); so is a module the preparation ceiling cut
//! (`PE0194`, [`census_of_dump`]). The stores in those ranges are not known, so
//! a thread frame whose return address lies in one decides nothing, and every
//! object whose deciding frame it may be is `object.lifecycle.unknown`: a
//! constructor on an uncaptured page no longer reads as "this frame stores
//! nothing".
//!
//! Two rules cannot tell a copy of a vptr from an instance, and each withholds
//! the object rather than guessing: a captured, all-zero tail where a real
//! instance of the class has a non-zero one, and a lone object on a stack
//! whose pointer the dump does not hold. A tail the dump does **not** hold is
//! not a zero tail and withholds nothing. Every object either rule withholds
//! is counted and listed by address in a `PE0196`.
//!
//! [`census_of_dump`] is the door for a dump; [`census`] is the same rule
//! over inputs a caller gathered.

mod dataflow;
mod dump;
mod prepare;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use remu64::memory::MemoryTrait;

use crate::diagnostics::{
    CENSUS_ANALYSIS_CAPPED, CENSUS_CAPPED, CENSUS_LIFECYCLE_UNDECIDED, CENSUS_OBJECT_SUPPRESSED,
    CENSUS_STACK_UNBOUNDED, Refusal,
};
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
    ///
    /// `width` is a pointer's width in the world the class belongs to, 4 or 8.
    /// A head of any other width is refused by name
    /// ([`census`] reports a `PE0194`) and no word is matched against it; it
    /// used to reach the scan's word reader and panic there (task K2 stage
    /// GREEN part 2).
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
}

impl VptrStore {
    /// One store of `head` at `at`. For a caller gathering the census's
    /// inputs itself ([`CensusInput`]); [`prepare`] finds them in the code.
    /// Whether the function holding it is a destructor is the census's to
    /// decide per frame ([`Prepared::destructor_for`]): the field that said
    /// it was removed in task K2 fix round G4 (M-6), after fix round G3 left
    /// it always `false`.
    #[must_use]
    pub fn new(at: u64, head: u64) -> Self {
        Self { at, head }
    }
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

impl ImageSpan {
    /// One section, `[start, end)`, with the two characteristics the census
    /// reads. For a caller gathering the census's inputs itself
    /// ([`CensusInput`]); [`prepare`] reads them from each module's headers.
    #[must_use]
    pub fn new(start: u64, end: u64, executable: bool, writable: bool) -> Self {
        Self {
            start,
            end,
            executable,
            writable,
        }
    }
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
    /// Its functions ([`function_spans`]); empty when no map was built.
    /// A frame in the code of a module with no functions here is then named
    /// only by the flow of an entry reached another way — a destructor the
    /// walk found, or the target of a direct call below another return
    /// address on the stack ([`Prepared::destructors`]) — and a frame no
    /// entry names judges nothing.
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
///
/// The lists are searched by binary search, so each is in the order its
/// field names: `heads` by `(head, width)`, `stores` by `(at, head)`,
/// `functions` by start, the address lists ascending. [`prepare`] builds them
/// so; a caller that fills the fields itself need not — [`census`] checks the
/// order and sorts a copy when it does not hold (task K2 fix round G3, M6:
/// unsorted heads used to miss stores in silence).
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
    /// The destructors' starts, ascending: every function some class's
    /// destructor walk reached (the keys of
    /// [`destructor_classes`](Self::destructor_classes)).
    pub destructors: Vec<u64>,
    /// Each destructor → the classes (by key, ascending) whose walk reached
    /// it. A function is a destructor for an object only through a class
    /// whose chain holds the object's current head
    /// ([`Prepared::destructor_for`]).
    pub destructor_classes: BTreeMap<u64, Vec<u64>>,
    /// Each class (by key) → its chain: its own heads and those of every
    /// base the RTTI hierarchy lists, ascending.
    pub chain_heads: BTreeMap<u64, Vec<u64>>,
    /// The vftable slots (past `jmp` thunks) proven to have the deleting
    /// destructor's shape, ascending: the walk's only seeds. Every slot is
    /// tried, not only the first (task K2 fix round G3, C3).
    pub deleting: Vec<u64>,
    /// The classes (by key) whose destructor walk had a seed, ascending. A
    /// frame that stores, through its `this`, a head no such class's chain
    /// holds cannot be told a constructor from a destructor, and its
    /// verdict is `object.lifecycle.unknown` (fix round G3, C3).
    pub seeded_classes: Vec<u64>,
    /// The classes (by key) whose deleting destructor also tests its flags'
    /// bit 1 — the vector deleting destructor MSVC emits for a class some
    /// `new[]` allocates — ascending. An array element of any other class is
    /// held to the candidate tier: a count word then two polymorphic members
    /// is a structure as often as a `new[]` block (fix round G4, I-3).
    pub vector_deleting_classes: Vec<u64>,
    /// The code-analysis steps the search for deleting destructors spent of
    /// its own ceiling (fix round G4, M-4): the work every-slot seeding
    /// costs, which the census's cost line reports.
    pub seed_steps: u64,
    /// Code the census never read, `(first, one past the last)`, ascending:
    /// an executable section whose bytes neither the dump nor the module's
    /// file supplies whole (each a `PE0195` in [`refusals`](Self::refusals)),
    /// and — from [`census_of_dump`] — the whole address range of a module
    /// the census's preparation ceiling cut (a `PE0194` naming it). The
    /// stores in these ranges are not known, so a thread frame whose return
    /// address lies in one decides nothing and every object it would have
    /// judged is `object.lifecycle.unknown` (task K2 stage GREEN part 2).
    pub unread_code: Vec<(u64, u64)>,
    /// Code the census read the module of but cannot place: from
    /// [`census_of_dump`], the part of an analysed module's claimed range
    /// past what the module set proves of its extent (`PE0227`). A frame
    /// whose return address lies in one, and an instruction pointer in one,
    /// are treated as in [`unread_code`](Self::unread_code); unlike it, a
    /// range here does not open the types ([`TypesReason::CodeUnread`]):
    /// the module's own types were read (the S7 ruling, narrowed
    /// 2026-10-09). Sorted.
    pub uncertain_code: Vec<(u64, u64)>,
    /// What preparation could not finish: each a `PE0194` naming the
    /// ceiling it reached. While one is here the stores or the destructors
    /// are not all known, and an object a thread holds is
    /// `object.lifecycle.unknown`. The census reports them among its own.
    pub refusals: Vec<Refusal>,
}

impl Prepared {
    /// A catalog of heads, with no stores, sections or functions.
    ///
    /// Every field above is public, so a caller gathering the census's inputs
    /// itself fills in the rest by assignment; this type is
    /// `#[non_exhaustive]`, so it cannot be written as a struct literal
    /// outside rdex. [`ImageSpan::new`] and [`VptrStore::new`] build the two
    /// parts that have no other constructor.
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
    /// The world's general registers, in the context's order (`rax rcx rdx
    /// rbx rsp rbp rsi rdi`, then `r8`..`r15` on x64; see
    /// [`ThreadContext::gprs`](crate::ThreadContext::gprs)); empty when the
    /// dump holds none. Only the callee-saved ones are read, as a pointer a
    /// frame may hold (task K2 fix round G3, C1).
    pub registers: Vec<u64>,
    /// Why the world has no stack pointer, when the reader that was asked
    /// said: the refusal itself, whose `code()` is one of `PE0200`..`PE0212`
    /// and whose sentence leads the `PE0191` message.
    pub no_context: Option<crate::wow64_context::Wow64ContextRefusal>,
    /// The world's instruction pointer, when the dump holds it: the frame of
    /// the function the thread is in. A function that stores one of an
    /// object's heads is not judged mid-function, so an object it may be
    /// working on is `object.lifecycle.unknown` (task K2 fix round G4, I-2).
    pub ip: Option<u64>,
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
            ip: None,
        }
    }

    /// The same, with the world's instruction pointer.
    #[must_use]
    pub fn with_ip(mut self, ip: u64) -> Self {
        self.ip = Some(ip);
        self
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
    pub fn without_context(mut self, refusal: crate::wow64_context::Wow64ContextRefusal) -> Self {
        self.sp = None;
        self.registers = Vec::new();
        self.no_context = Some(refusal);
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
    /// What the caller found missing about the threads, by world (`None`:
    /// every world): no thread list, a thread the `ThreadInfoList` names and
    /// the `ThreadList` lacks, a world it could not read, a thread ID listed
    /// twice. Each fails that world's completeness certificate (task K2 fix
    /// round G5, ruling R1), so no object of it is reported `Live`.
    pub world_reasons: &'a [(Option<u8>, LifecycleReason)],
    /// Why the type recovery is not proven complete (task K2 fix round
    /// G5b, `TypesClosed`): the modules cut, refused, read in part or
    /// importing a head. Empty is a closed world as far as the caller knows;
    /// the census adds [`TypesReason::CodeUnread`] for any unread code.
    pub types_open: &'a [TypesReason],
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
            world_reasons: &[],
            types_open: &[],
        }
    }

    /// The same, with what the caller found missing about the threads, by
    /// world: `(Some(width), reason)` for one, `(None, reason)` for every
    /// world ([`CensusInput::world_reasons`]).
    #[must_use]
    pub fn with_world_reasons(mut self, reasons: &'a [(Option<u8>, LifecycleReason)]) -> Self {
        self.world_reasons = reasons;
        self
    }

    /// [`CensusInput::types_open`].
    #[must_use]
    pub fn with_types_open(mut self, reasons: &'a [TypesReason]) -> Self {
        self.types_open = reasons;
        self
    }
}

/// What an object is (task K2; the states the method keeps distinct) — its
/// identity and placement. What a thread may be doing to it is its
/// [`Lifecycle`], apart (task K2 fix round G5, ruling R2: the construction and
/// destruction states used to live here, so a lifecycle the census could not
/// assess lowered the object's identity tier, and a `live` with no assessment
/// read like one).
///
/// `rdex::evidence` has no vocabulary for this: it names a fact's tier, not
/// what a C++ object in a dump is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ObjectState {
    /// In use: a busy block, a global, or a stack frame; the start legal and
    /// the vfptrs consistent.
    Live,
    /// A freed object's remains. The class is "at least" what its vptr names.
    Stale,
    /// A member subobject, or an object inside a container the census cannot
    /// tell from a structure with that member.
    Embedded,
    /// An element of an array from `new[]`.
    ArrayElement,
}

impl ObjectState {
    /// The word the facts carry (`live`, `stale`, `embedded`,
    /// `array_element`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Stale => "stale",
            Self::Embedded => "embedded",
            Self::ArrayElement => "array_element",
        }
    }
}

/// How well an object is proven (task K2, rulings R6 and R7; see
/// [`tier_of`]).
///
/// This is **not** [`crate::evidence::Tier`]: that one carries an
/// [`ObservedEvidence`](crate::evidence::ObservedEvidence) inside `Observed`
/// (the dump or the emulation run a fact was seen in) and has an `Inferred`
/// tier the census never uses. A census object's `observed` is "two
/// independent proofs of the object", which names no witness, so the method's
/// three tiers are their own type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ObjectTier {
    /// The class named exactly, two or more of its vptrs, a legal start,
    /// every vptr inside the block, and no lifecycle said or left unknown.
    Proven,
    /// Two independent proofs.
    Observed,
    /// One proof, or an object inside a non-polymorphic container, or one on
    /// a stack whose pointer the dump does not hold; and always an object
    /// the lifecycle analysis says is under construction or destruction:
    /// that state is a hypothesis (task K2 fix round G3, ruling L1).
    Candidate,
}

impl ObjectTier {
    /// The word the facts carry (`proven`, `observed`, `candidate`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Observed => "observed",
            Self::Candidate => "candidate",
        }
    }
}

/// Where an object was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ObjectLocation {
    /// A heap block, busy or free.
    Heap,
    /// A thread's stack.
    Stack,
    /// A module's writable data.
    Global,
    /// A slot of a pool: one busy block holding many objects at a stride.
    Pool,
    /// An element of an array from `new[]`.
    Array,
    /// Inside another object, or inside a container the census cannot tell
    /// from a structure with that member.
    Embedded,
}

impl ObjectLocation {
    /// The word the facts carry (`heap`, `stack`, `global`, `pool`, `array`,
    /// `embedded`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Heap => "heap",
            Self::Stack => "stack",
            Self::Global => "global",
            Self::Pool => "pool",
            Self::Array => "array",
            Self::Embedded => "embedded",
        }
    }
}

/// Whether the class named is the complete class or a base of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ClassExactness {
    /// Every vftable the class has was found at its offset.
    Exact,
    /// A base class of the object's: a stale vptr, or a lifecycle the census
    /// could not decide, leaves the complete class unknowable.
    AtLeast,
}

impl ClassExactness {
    /// The word the facts carry (`exact`, `at_least`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::AtLeast => "at_least",
        }
    }
}

/// One thing the census knows about an object. **The variants are declared in
/// the order their [`name`](Self::name)s sort**, so the derived `Ord` is the
/// order the facts' `proofs` field has always been written in; the test
/// `the_proofs_sort_as_their_names_do` holds them there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ObjectProof {
    /// `object.array`: at an element's start inside a `new[]` array.
    Array,
    /// `object.embedded`: inside another object, or inside a container.
    Embedded,
    /// `object.global`: in a module's writable data.
    Global,
    /// `object.heap`: at a busy block's user start.
    Heap,
    /// `object.heap.free`: in a free block.
    HeapFree,
    /// `object.mi`: every vfptr the class's hierarchy places holds a vtable
    /// of the same complete class.
    Mi,
    /// `object.pool`: a slot of a pool.
    Pool,
    /// `object.reach.global`: a word of a module's data points at it.
    /// Information, not a proof toward the tier (ruling R7, the measured
    /// ablation).
    ReachGlobal,
    /// `object.reach.register`: a thread's register holds a pointer to it.
    /// Information only.
    ReachRegister,
    /// `object.reach.stack`: a word of some stack points at it. Information
    /// only.
    ReachStack,
    /// `object.stack`: on a thread's stack.
    Stack,
    /// `object.stack.unbounded`: on a stack whose pointer the dump does not
    /// hold, so a returned frame's temporary cannot be told from a live
    /// frame's object. Never a proof toward the tier.
    StackUnbounded,
}

impl ObjectProof {
    /// The rule id the facts carry.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Array => "object.array",
            Self::Embedded => "object.embedded",
            Self::Global => "object.global",
            Self::Heap => "object.heap",
            Self::HeapFree => "object.heap.free",
            Self::Mi => "object.mi",
            Self::Pool => "object.pool",
            Self::ReachGlobal => "object.reach.global",
            Self::ReachRegister => "object.reach.register",
            Self::ReachStack => "object.reach.stack",
            Self::Stack => "object.stack",
            Self::StackUnbounded => "object.stack.unbounded",
        }
    }

    /// Every proof, in the declared order (which is the order their names
    /// sort, and the order the facts write them in).
    pub const ALL: [Self; 12] = [
        Self::Array,
        Self::Embedded,
        Self::Global,
        Self::Heap,
        Self::HeapFree,
        Self::Mi,
        Self::Pool,
        Self::ReachGlobal,
        Self::ReachRegister,
        Self::ReachStack,
        Self::Stack,
        Self::StackUnbounded,
    ];
}

/// Whether a census is whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum CensusStatus {
    /// Every captured word was scanned.
    Ok,
    /// [`MAX_CANDIDATE_WORDS`] stopped the scan: the objects past them are
    /// not reported, and a `PE0193` says so.
    RefusedCap,
}

impl CensusStatus {
    /// The word the facts carry (`ok`, `refused:cap`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::RefusedCap => "refused:cap",
        }
    }
}

macro_rules! display_by_name {
    ($($t:ty),* $(,)?) => {
        $(impl std::fmt::Display for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        })*
    };
}

display_by_name!(
    ObjectState,
    ObjectTier,
    ObjectLocation,
    ClassExactness,
    ObjectProof,
    CensusStatus,
    ObjectExtent,
);

/// What an object's [`ReportedObject::end`] rests on (task FACTS20). The
/// census does not recover a class's size, so an extent is either the heap
/// block the object owns or the part of it its own vptrs prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ObjectExtent {
    /// The object starts at a heap block's user start and is the block's
    /// object (location `heap`, live or stale): it ends where the block's
    /// user bytes the heap walk measured end. An upper bound — the block may
    /// hold padding past the class's last member — and no other object owns
    /// those bytes.
    Block,
    /// Every other object (a member, an array element, a pool slot, a global,
    /// a stack object, or a heap object whose block's size was not measured):
    /// it ends one past its last vptr word. A lower bound — the members after
    /// that word are not known to the census.
    Vptrs,
}

impl ObjectExtent {
    /// `block` or `vptrs`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Vptrs => "vptrs",
        }
    }
}

/// One reported object.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReportedObject {
    /// 4 or 8.
    pub width: u8,
    /// The complete object's start.
    pub start: u64,
    /// What it is.
    pub state: ObjectState,
    /// How well it is proven.
    pub tier: ObjectTier,
    /// Where it was found.
    pub location: ObjectLocation,
    /// The vftable of the class named, at that class's first vfptr.
    pub class_vftable: u64,
    /// Whether the class named is the complete class.
    pub exactness: ClassExactness,
    /// What the census knows about it, ascending: its identity's proofs.
    pub proofs: Vec<ObjectProof>,
    /// What a thread may be doing to it, with what that rests on (task K2
    /// fix round G5, ruling R2); `None` for a freed object's remains, which
    /// no thread is constructing or destroying.
    pub lifecycle: Option<Lifecycle>,
    /// One past the last byte the census attributes to the object, above
    /// `start` (saturating at the top of the address space); what it rests
    /// on is [`extent`](Self::extent) (task FACTS20). [`Census::object_at`]
    /// answers inside `[start, end)`.
    pub end: u64,
    /// Whether `end` is the object's heap block's or its last vptr's.
    pub extent: ObjectExtent,
}

/// What a thread may be doing to an object (task K2 fix round G5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum LifecycleState {
    /// No thread is constructing or destroying it. Reported **only** with
    /// [`LifecycleBasis::Complete`]: every thread of its world was read
    /// whole and none is inside a constructor or a destructor of it — a
    /// claim held to the 100% bar.
    Live,
    /// A thread is inside a constructor of it: a hypothesis of the code
    /// analysis, candidate-grade whatever the basis (ruling L1).
    InConstruction,
    /// The same, inside a destructor.
    InDestruction,
    /// Not assessed: the reasons are in [`LifecycleBasis::Incomplete`].
    Unknown,
}

impl LifecycleState {
    /// The word the facts carry (`live`, `in_construction`,
    /// `in_destruction`, `unknown`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::InConstruction => "in_construction",
            Self::InDestruction => "in_destruction",
            Self::Unknown => "unknown",
        }
    }
}

/// What a lifecycle verdict rests on (task K2 fix round G5, ruling R1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LifecycleBasis {
    /// Every condition of the completeness certificate was positively
    /// established for the object's world, and the analysis decided.
    Complete,
    /// What was not established or not decided, each once, ascending.
    Incomplete(Vec<LifecycleReason>),
}

/// An object's lifecycle: its state and its basis (task K2 fix round G5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Lifecycle {
    /// The verdict.
    pub state: LifecycleState,
    /// What it rests on.
    pub basis: LifecycleBasis,
}

/// The census of one dump.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Census {
    /// Whether the scan read every captured word.
    pub status: CensusStatus,
    /// Vptr-like words.
    pub candidates: u64,
    /// Of those, words no proof made an object.
    pub unverified: u64,
    /// The objects, ascending by `(start, width)`: an address holds at most
    /// one object of each width, so the order is total.
    pub objects: Vec<ReportedObject>,
    /// `(width, address, value)` of every candidate word.
    pub words: Vec<(u8, u64, u64)>,
    /// What the census could not judge, each by its code: `PE0190` to
    /// `PE0197`, then the module set's own diagnostics (`PE0220` to `PE0235`
    /// and the memory-info codes it raises, at their own severities) — what
    /// the set the census analysed could not name, prove or consult.
    pub refusals: Vec<Refusal>,
    /// Every object whose lifecycle was left `object.lifecycle.unknown`, by
    /// the thread world that left it so (`None`: every thread at once, a
    /// ceiling or a missing world), whole: the `PE0197` messages list at most
    /// 64 (task K2 fix round G4, I-5). `((thread, width), start)`, ascending.
    pub undecided: Vec<(Option<(u32, u8)>, u64)>,
    /// The `TypeDescriptor` every analysed module's complete object locators
    /// name, `(width, address)`, ascending: the RTTI type descriptors, each an
    /// instance of the toolchain's `type_info` (fix round G4, I-4).
    pub type_descriptors: Vec<(u8, u64)>,
    /// The code-analysis steps the search for deleting destructors spent
    /// ([`Prepared::seed_steps`]; fix round G4, M-4).
    pub seed_steps: u64,
    /// Why the type recovery is not proven complete for the dump (task K2
    /// fix round G5b): empty when it is ([`TypesReason`]). Only a closed
    /// world lets a leaf class's vptr name its class while a lifecycle is
    /// left open.
    pub types_open: Vec<TypesReason>,
    /// How each thread world's `StackBase` was established, counted by
    /// source (`reservation`, `descriptor`) or by what failed
    /// (`unproven`, `disagrees`), and each disagreement by its delta
    /// (fix round G5b). Filled by [`census_of_dump`]; empty from
    /// [`census`].
    pub stack_bases: BTreeMap<String, u64>,
    /// `objects` as disjoint address segments, built when the census is:
    /// what [`Census::object_at`] searches.
    index: ObjectIndex,
}

impl Census {
    /// The object whose extent `[start, end)` holds `addr`, in `O(log n)`
    /// (task FACTS20): a binary search over the disjoint segments the
    /// objects' extents cut the address space into, built once when the
    /// census is.
    ///
    /// **Overlapping objects.** Extents overlap: a member inside its owner's
    /// block, an element inside its array's block, a slot inside its pool's.
    /// Of the objects holding `addr`, the answer is the **innermost** — the
    /// one with the greatest `start` — and among objects at that same start,
    /// the first in [`objects`](Self::objects) order (the narrower width).
    /// So an address inside a member's vptr words names the member, and an
    /// address in the owner's block past every member's extent names the
    /// owner. Where an extent ends is [`ObjectExtent`]'s to say: a
    /// [`ObjectExtent::Vptrs`] object answers only for the bytes its vptrs
    /// prove, so an address past its last vptr is a miss (or its container).
    ///
    /// The segments are built from `objects` as the census made them. A
    /// caller that edits `objects` afterwards gets, at worst, a miss or an
    /// object that is not the innermost: the object answered always holds
    /// `addr`.
    #[must_use]
    pub fn object_at(&self, addr: u64) -> Option<&ReportedObject> {
        let object = self.objects.get(self.index.at(addr)?)?;
        (object.start <= addr && addr < object.end).then_some(object)
    }

    /// `self` with its search index built from its `objects`.
    fn indexed(mut self) -> Self {
        self.index = ObjectIndex::of(&self.objects);
        self
    }

    /// A census of `objects` alone, indexed, for the crate's tests (task
    /// K3g: the data map's census join reads one laid by hand).
    #[cfg(test)]
    pub(crate) fn of_objects(objects: Vec<ReportedObject>) -> Census {
        Census {
            status: CensusStatus::Ok,
            candidates: 0,
            unverified: 0,
            objects,
            words: Vec::new(),
            refusals: Vec::new(),
            undecided: Vec::new(),
            type_descriptors: Vec::new(),
            seed_steps: 0,
            types_open: Vec::new(),
            stack_bases: BTreeMap::new(),
            index: ObjectIndex::default(),
        }
        .indexed()
    }
}

/// The census's objects as disjoint address segments `[from, to)`, each
/// naming the object [`Census::object_at`] answers inside it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ObjectIndex {
    /// `(from, to, object)`, ascending and disjoint; `object` indexes
    /// `Census::objects`. Adjacent segments name different objects.
    segments: Vec<(u64, u64, usize)>,
}

impl ObjectIndex {
    /// A sweep over every start and end: at each boundary the objects open
    /// there join the active set and the ones ending there leave it, and the
    /// segment up to the next boundary names the active object with the
    /// greatest start (ties: the lowest index). `O(n log n)`.
    fn of(objects: &[ReportedObject]) -> Self {
        let mut opens: Vec<(u64, usize)> = Vec::new();
        let mut closes: Vec<(u64, usize)> = Vec::new();
        for (index, object) in objects.iter().enumerate() {
            if object.start < object.end {
                opens.push((object.start, index));
                closes.push((object.end, index));
            }
        }
        opens.sort_unstable();
        closes.sort_unstable();
        let mut points: Vec<u64> = opens.iter().chain(&closes).map(|&(at, _)| at).collect();
        points.sort_unstable();
        points.dedup();
        // `(start, Reverse(index))`: the greatest is the innermost object,
        // the lowest index among those at one start.
        let mut active: BTreeSet<(u64, std::cmp::Reverse<usize>)> = BTreeSet::new();
        let (mut next_open, mut next_close) = (0, 0);
        let mut segments: Vec<(u64, u64, usize)> = Vec::new();
        for (k, &at) in points.iter().enumerate() {
            while let Some(&(end, index)) = closes.get(next_close)
                && end == at
            {
                active.remove(&(objects[index].start, std::cmp::Reverse(index)));
                next_close += 1;
            }
            while let Some(&(start, index)) = opens.get(next_open)
                && start == at
            {
                active.insert((start, std::cmp::Reverse(index)));
                next_open += 1;
            }
            let (Some(&(_, std::cmp::Reverse(index))), Some(&to)) =
                (active.last(), points.get(k + 1))
            else {
                continue;
            };
            match segments.last_mut() {
                Some(last) if last.1 == at && last.2 == index => last.1 = to,
                _ => segments.push((at, to, index)),
            }
        }
        ObjectIndex { segments }
    }

    /// The index of the object named at `addr`, if a segment holds it.
    fn at(&self, addr: u64) -> Option<usize> {
        let after = self.segments.partition_point(|&(from, _, _)| from <= addr);
        let &(_, to, index) = self.segments.get(after.checked_sub(1)?)?;
        (addr < to).then_some(index)
    }
}

/// Where an object ends and what that rests on (task FACTS20): the block's
/// user end for the object at a heap block's user start whose size the heap
/// walk measured (when every vptr lies inside it), else one past its last
/// vptr word.
fn extent_of(d: &Draft) -> (u64, ObjectExtent) {
    let width = u64::from(d.width);
    let vptrs_end = d
        .vptr_at
        .iter()
        .chain(std::iter::once(&d.start))
        .map(|&at| at.saturating_add(width))
        .max()
        .unwrap_or(d.start.saturating_add(width))
        .max(d.start.saturating_add(1));
    if d.location == ObjectLocation::Heap
        && d.user == Some(d.start)
        && let Some(size) = d.user_size
    {
        let block_end = d.start.saturating_add(size);
        if block_end >= vptrs_end {
            return (block_end, ObjectExtent::Block);
        }
    }
    (vptrs_end, ObjectExtent::Vptrs)
}

/// Why the census's type recovery is not proven complete for a dump — the
/// `TypesClosed` condition of task K2 fix round G5b, positively established
/// or not: with any of these a class some unread module derives from may
/// look like a leaf, so an open lifecycle leaves every class `at_least`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TypesReason {
    /// A ceiling cut a module from the analysis (`PE0194`).
    ModulesCut,
    /// A module's types were refused (`PE0190`).
    TypesRefused,
    /// A module's type scan read part of its sections (`PE0190`).
    TypesPartial,
    /// A module with no vftable of its own imports a known head, or its
    /// import table could not be read.
    ImportsHead,
    /// Code the census did not read: an executable section the dump does
    /// not hold (`PE0195`), a cut module, an importing module.
    CodeUnread,
}

impl TypesReason {
    /// The word the facts carry.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModulesCut => "modules_cut",
            Self::TypesRefused => "types_refused",
            Self::TypesPartial => "types_partial",
            Self::ImportsHead => "imports_head",
            Self::CodeUnread => "code_unread",
        }
    }
}

pub use crate::limits::{
    MAX_CANDIDATE_WORDS, MAX_CODE_ADDRESSES, MAX_FLOW_STEPS, MAX_STORE_SCAN_BYTES, MAX_VPTR_STORES,
};
use crate::limits::{
    MAX_ENTRY_TRIES, MAX_FRAME_ENTRIES, MAX_GLOBAL_WORDS, MAX_HEADER_WORDS, MAX_STACK_WORDS,
    MAX_TOTAL_STACK_WORDS,
};

const TAIL: usize = 12;

/// The most suppressed objects one `PE0196` lists by address; the rest are
/// counted (`and N more`).
const SUPPRESSED_LISTED: usize = 64;

/// How much of a captured range the vptr scan reads between two asks of the
/// cancel probe: 256 KiB. At the measured 44 to 152 MiB/s of the census that is
/// 2 to 6 ms a chunk (1 MiB measured 26 ms on the latency fixture, where the
/// scan reads every captured range at both widths), well inside the 100 ms
/// bound even on a host running the rest of the suite, and the ask itself is
/// one atomic load per 256 KiB read.
const SCAN_POLL_BYTES: u64 = 1 << 18;

/// The bytes above a return address slot that still belong to the frame
/// below it on x64: the four-register home space the caller leaves, where a
/// `/Od` build spills its incoming `this` at its entry, plus the slot
/// itself. A pointer there is the deciding function's own, not an outer
/// frame's (task K2, ruling R1 (a)). x86 has no home space.
const HOME_SPACE: u64 = 8 + 4 * 8;

/// The census of `input`.
#[must_use]
pub fn census(input: &CensusInput<'_>) -> Census {
    census_under(input, &crate::cancel::Checkpoint::never()).unwrap_or_else(|_| Census {
        status: CensusStatus::Ok,
        candidates: 0,
        unverified: 0,
        objects: Vec::new(),
        words: Vec::new(),
        refusals: Vec::new(),
        undecided: Vec::new(),
        type_descriptors: Vec::new(),
        seed_steps: 0,
        types_open: Vec::new(),
        stack_bases: BTreeMap::new(),
        index: ObjectIndex::default(),
    })
}

/// Whether every list of `p` is in the order [`Prepared`] documents.
fn in_order(p: &Prepared) -> bool {
    p.heads
        .is_sorted_by(|a, b| (a.head, a.width) < (b.head, b.width))
        && p.stores
            .is_sorted_by(|a, b| (a.at, a.head) < (b.at, b.head))
        && p.spans.is_sorted_by_key(|s| s.start)
        && p.functions.is_sorted_by(|a, b| a.start < b.start)
        && p.destructors.is_sorted_by(|a, b| a < b)
        && p.deleting.is_sorted()
        && p.seeded_classes.is_sorted()
        && p.vector_deleting_classes.is_sorted()
        && p.unread_code.is_sorted()
        && p.uncertain_code.is_sorted()
        && p.chain_heads.values().all(|c| c.is_sorted())
        && p.destructor_classes.values().all(|c| c.is_sorted())
}

/// The code a frame or an instruction pointer cannot be placed in:
/// [`Prepared::unread_code`] and [`Prepared::uncertain_code`], sorted.
fn unseen_code(p: &Prepared) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = p
        .unread_code
        .iter()
        .chain(&p.uncertain_code)
        .copied()
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// `p` with every list in the order [`Prepared`] documents, duplicates
/// dropped as [`prepare`] drops them.
fn in_order_copy(p: &Prepared) -> Prepared {
    let mut q = p.clone();
    q.heads.sort_by_key(|h| (h.head, h.width));
    q.heads.dedup_by_key(|h| (h.head, h.width));
    q.stores.sort_by_key(|st| (st.at, st.head));
    q.stores.dedup_by_key(|st| (st.at, st.head));
    q.spans
        .sort_by_key(|s| (s.start, s.end, s.executable, s.writable));
    q.spans.dedup();
    q.functions.sort_by_key(|f| (f.start, f.owner));
    q.functions.dedup_by_key(|f| f.start);
    for list in [
        &mut q.destructors,
        &mut q.deleting,
        &mut q.seeded_classes,
        &mut q.vector_deleting_classes,
    ] {
        list.sort_unstable();
        list.dedup();
    }
    q.unread_code.sort_unstable();
    q.unread_code.dedup();
    q.uncertain_code.sort_unstable();
    q.uncertain_code.dedup();
    for c in q
        .chain_heads
        .values_mut()
        .chain(q.destructor_classes.values_mut())
    {
        c.sort_unstable();
        c.dedup();
    }
    q
}

pub(crate) fn census_under(
    input: &CensusInput<'_>,
    checkpoint: &crate::cancel::Checkpoint<'_>,
) -> Result<Census, crate::cancel::Cancelled> {
    // The searches below assume `Prepared`'s order; a caller's lists that do
    // not hold it are sorted in a copy rather than searched wrong.
    let copy;
    let prepared = if in_order(input.prepared) {
        input.prepared
    } else {
        copy = in_order_copy(input.prepared);
        &copy
    };
    let mut sorted = input.regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let mem = Mem { regions: &sorted };
    let mut by_head: HashMap<(u8, u64), usize> = HashMap::new();
    // A head of any other width is refused by name rather than read: the
    // scan's word reader answers 4 or 8 bytes and nothing else, and before
    // task K2 stage GREEN part 2 a width of 1, 2 or 3 panicked in it.
    let mut odd_widths: BTreeSet<u8> = BTreeSet::new();
    for (i, head) in prepared.heads.iter().enumerate() {
        if head.width != 4 && head.width != 8 {
            odd_widths.insert(head.width);
            continue;
        }
        if head.head >= 0x1_0000 {
            by_head.insert((head.width, head.head), i);
        }
    }
    let widths: BTreeSet<u8> = prepared
        .heads
        .iter()
        .map(|h| h.width)
        .filter(|&w| w == 4 || w == 8)
        .collect();
    let code_set = SpanSet::new(&prepared.spans, true);
    let data_set = SpanSet::new(&prepared.spans, false);
    let mut class_tables: HashMap<u64, u16> = HashMap::new();
    for head in &prepared.heads {
        class_tables
            .entry(head.class_key)
            .or_insert(head.class_tables);
    }
    let mut refusals = prepared.refusals.clone();
    if !odd_widths.is_empty() {
        let named: Vec<String> = odd_widths.iter().map(u8::to_string).collect();
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "vftable head width",
            format!("a pointer in these worlds is 4 or 8 bytes wide, and {} head(s) of width {} were handed in: no word is matched against them and no object of their classes is reported", prepared.heads.iter().filter(|h| h.width != 4 && h.width != 8).count(), named.join(", ")),
        ));
    }
    let mut words: Vec<(u8, u64, u64)> = Vec::new();
    let mut hits: Vec<(u64, usize)> = Vec::new();
    let mut stopped = false;
    'scan: for &(start, bytes) in &sorted {
        for &width in &widths {
            let step = u64::from(width);
            // A range that reaches past the top of the address space, or whose
            // first aligned word would, is read up to where it still fits.
            let end = start.saturating_add(bytes.len() as u64);
            let Some(mut at) = start.checked_next_multiple_of(step) else {
                continue;
            };
            while at.checked_add(step).is_some_and(|next| next <= end) {
                // One ask per chunk of the range, not one per range: the
                // method says the scan cancels at every chunk, and until task
                // K2 stage GREEN part 2 the code asked once per captured
                // region, so one large region was scanned without an ask (the
                // measured 691 ms and 117 ms gaps).
                checkpoint.check()?;
                let stop = at.saturating_add(SCAN_POLL_BYTES).min(end);
                while at.checked_add(step).is_some_and(|next| next <= stop) {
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

    let (stacks, stacks_short, odd_threads) = read_stacks(input.threads, &mem);
    for (thread_id, width) in &odd_threads {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            format!("thread {thread_id} world of width {width}"),
            "a world's pointer is 4 or 8 bytes wide: this thread's stack is not read in it, and no object on it is reported".to_string(),
        ));
    }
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
        // A world the dump holds no vftable of has nothing to find, so an
        // unbounded stack in it costs nothing and is not said (the owner's
        // ruling, task K2 stage GREEN part 2: the empty PE0191 on the
        // 32-bit writer's cells was noise).
        if !widths.contains(&s.width) {
            continue;
        }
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
    checkpoint.check()?;
    let mut strong_tail: HashMap<(u8, u64), bool> = HashMap::new();
    for d in &drafts {
        if d.head_vas.len() >= 2 || d.place == Place::Stack || d.place == Place::Global {
            // Only a tail the dump holds is evidence that the class's
            // instances have a non-zero one.
            let nonzero = tail_nonzero(&mem, d.start, d.width).unwrap_or(false);
            let e = strong_tail.entry((d.width, d.class_key)).or_default();
            *e = *e || nonzero;
        }
    }
    checkpoint.check()?;
    let in_containers = tag_containers(&mut drafts, &mem, checkpoint)?;
    // Fix round G4, I-3: an array element is above the candidate tier only
    // for a class whose deleting destructor is the vector one (MSVC emits it
    // for a class some `new[]` allocates); a count word then polymorphic
    // members is a COM-style structure as often (`{ ULONG cRef; CFoo a;
    // CFoo b; }`), and an array's evidence plus MI alone reached `proven`.
    for d in &mut drafts {
        if d.state == ObjectState::ArrayElement
            && prepared
                .vector_deleting_classes
                .binary_search(&d.class_key)
                .is_err()
        {
            d.capped = true;
        }
    }
    if in_containers {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "pool headers",
            format!("the pool test read {MAX_HEADER_WORDS} header words: the objects in the blocks past it are not reported"),
        ));
    }
    checkpoint.check()?;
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
    // A pointer to an object is a word equal to its start or to one of its
    // vptrs' addresses (task K2, ruling R7).
    let starts: HashSet<u64> = drafts
        .iter()
        .flat_map(|d| std::iter::once(d.start).chain(d.vptr_at.iter().copied()))
        .collect();
    checkpoint.check()?;
    let (global_set, globals_short) = pointers_in(&mem, &data_spans, &starts, checkpoint)?;
    if globals_short {
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "global words",
            format!("the reach test read {MAX_GLOBAL_WORDS} words of the modules' data, over every writable section together: an object a global past them points to is not said to be reached from one"),
        ));
    }
    checkpoint.check()?;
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
    // Only the heads some draft holds can decide anything: a frame whose
    // function stores none of them is never consulted, and its code is not
    // analysed (the work follows the objects, not the stacks' every word).
    let held: HashSet<u64> = drafts
        .iter()
        .flat_map(|d| d.head_vas.iter().copied())
        .collect();
    checkpoint.check()?;
    let life = LifeAnalysis::new(
        prepared,
        &stacks,
        stacks_short,
        input.code,
        &held,
        checkpoint,
    )?;
    refusals.extend(life.refusals.iter().cloned());

    let mut objects = Vec::new();
    let mut used = 0u64;
    let mut decoys: Vec<(u8, u64)> = Vec::new();
    let mut isolated: Vec<(u8, u64)> = Vec::new();
    // Per thread world (`None`: every one), the reasons a lifecycle was left
    // unknown and the objects it was left unknown for: each is a `PE0197`
    // naming the thread (task K2 fix round G3).
    let mut undecided: BTreeMap<Option<(u32, u8)>, Undecided> = BTreeMap::new();
    // Per world, the objects only its incomplete certificate left unknown.
    let mut uncertified: BTreeMap<u8, Vec<u64>> = BTreeMap::new();
    let certs = certificates(
        &widths,
        &stacks,
        stacks_short,
        input.world_reasons,
        &code_set,
        &SpanSet::of_ranges(&unseen_code(prepared)),
    );
    // The heads some other class's chain holds: a base's vftable, which an
    // object of that other class holds while it is part-built or
    // part-destroyed. Only an object holding one has a class a lifecycle
    // left open can make "at least" (fix round G5, R2: a leaf class's
    // vptr names its class whatever the thread is doing).
    // `TypesClosed` (fix round G5b): what the caller says of the modules
    // (cut, refused, read in part, importing a head) and, from here, any
    // code the census did not read.
    let mut types_open: Vec<TypesReason> = input.types_open.to_vec();
    if !prepared.unread_code.is_empty() {
        types_open.push(TypesReason::CodeUnread);
    }
    types_open.sort_unstable();
    types_open.dedup();
    let class_of_head: HashMap<u64, u64> = prepared
        .heads
        .iter()
        .map(|h| (h.head, h.class_key))
        .collect();
    let base_heads: HashSet<u64> = prepared
        .chain_heads
        .iter()
        .flat_map(|(class, chain)| {
            chain
                .iter()
                .filter(|h| class_of_head.get(h).is_none_or(|c| c != class))
                .copied()
                .collect::<Vec<u64>>()
        })
        .collect();
    let mut stride = checkpoint.stride(256);
    for d in &drafts {
        if stride.tick() {
            return Err(crate::cancel::Cancelled);
        }
        if d.withheld {
            continue;
        }
        // The two rules that cannot tell a copy from an instance withhold
        // an object; each one it withholds is counted and named (`PE0196`),
        // so a reader of the facts sees it (task K2 stage GREEN part 2).
        if suppress_decoy(d, &strong_tail, &mem) {
            decoys.push((d.width, d.start));
            continue;
        }
        if isolated_unbounded_stack(d, &stack_starts) {
            isolated.push((d.width, d.start));
            continue;
        }
        let state = d.state;
        let mut exactness = d.exactness;
        let mut proofs = d.proofs.clone();
        // Fix round G5, rulings R1 and R2: the lifecycle is its own verdict,
        // with its basis. `Live` only on a complete certificate for the
        // object's world and nothing found; everything else says why.
        let lifecycle = if state == ObjectState::Stale {
            None
        } else {
            let cert = certs.get(&d.width);
            let cert_reasons: Vec<LifecycleReason> = cert
                .map(|c| c.reasons.keys().copied().collect())
                .unwrap_or_else(|| vec![LifecycleReason::NoThreads]);
            let incomplete = |mut extra: Vec<LifecycleReason>| {
                extra.extend(cert_reasons.iter().copied());
                extra.sort_unstable();
                extra.dedup();
                LifecycleBasis::Incomplete(extra)
            };
            let basis_of_decided = || {
                if cert_reasons.is_empty() {
                    LifecycleBasis::Complete
                } else {
                    incomplete(Vec::new())
                }
            };
            let running = d.heads.iter().any(|h| life.running.contains(h));
            let lifecycle = match life.judge(d, &stacks) {
                Judged::Construction => Lifecycle {
                    state: LifecycleState::InConstruction,
                    basis: basis_of_decided(),
                },
                Judged::Destruction => Lifecycle {
                    state: LifecycleState::InDestruction,
                    basis: basis_of_decided(),
                },
                Judged::Unknown(why) => {
                    let mut reasons = Vec::new();
                    for (stack, reason) in why {
                        reasons.push(reason);
                        let key = stack
                            .and_then(|i| stacks.get(i))
                            .map(|s| (s.thread_id, s.width));
                        let e = undecided.entry(key).or_default();
                        e.0.insert(reason);
                        if e.1.last() != Some(&d.start) {
                            e.1.push(d.start);
                        }
                    }
                    if running {
                        reasons.push(LifecycleReason::Running);
                    }
                    Lifecycle {
                        state: LifecycleState::Unknown,
                        basis: incomplete(reasons),
                    }
                }
                Judged::None if running => {
                    let e = undecided.entry(None).or_default();
                    e.0.insert(LifecycleReason::Running);
                    e.1.push(d.start);
                    Lifecycle {
                        state: LifecycleState::Unknown,
                        basis: incomplete(vec![LifecycleReason::Running]),
                    }
                }
                Judged::None if cert_reasons.is_empty() => Lifecycle {
                    state: LifecycleState::Live,
                    basis: LifecycleBasis::Complete,
                },
                Judged::None => {
                    uncertified.entry(d.width).or_default().push(d.start);
                    Lifecycle {
                        state: LifecycleState::Unknown,
                        basis: incomplete(Vec::new()),
                    }
                }
            };
            // A head whose class has no chain is a class whose hierarchy is
            // not known: it may be a base too (fail closed). And unless the
            // type recovery is proven complete (`TypesClosed`, fix round
            // G5b), a class some unread module derives from looks like a
            // leaf: every head may be a base.
            let may_be_base = |h: &u64| {
                !types_open.is_empty()
                    || base_heads.contains(h)
                    || class_of_head
                        .get(h)
                        .is_none_or(|c| !prepared.chain_heads.contains_key(c))
            };
            if lifecycle.state != LifecycleState::Live && d.heads.iter().any(may_be_base) {
                // Mid-lifecycle, or not assessed, holding a vptr that is (or
                // may be) a known class's base's: the object may be one of
                // that class part-built, so the class named is "at least".
                exactness = ClassExactness::AtLeast;
            }
            Some(lifecycle)
        };
        // Reached: a word elsewhere points to it. Its own location is no
        // pointer to it (ruling R7).
        let pointed = |set: &dyn Fn(u64) -> bool| set(d.start) || d.vptr_at.iter().any(|&a| set(a));
        if pointed(&|a| stack_set.contains(&a)) {
            proofs.push(ObjectProof::ReachStack);
        }
        if pointed(&|a| global_set.contains(&a)) {
            proofs.push(ObjectProof::ReachGlobal);
        }
        if pointed(&|a| register_set.contains(&a)) {
            proofs.push(ObjectProof::ReachRegister);
        }
        if d.place == Place::Stack && !d.bounded {
            proofs.push(ObjectProof::StackUnbounded);
        }
        proofs.sort_unstable();
        proofs.dedup();
        // The tier speaks for identity alone (fix round G5, ruling R2); a
        // lifecycle state is candidate-grade in its own type (ruling L1).
        let tier = tier_of(d, &proofs, state, exactness);
        let (end, extent) = extent_of(d);
        objects.push(ReportedObject {
            width: d.width,
            start: d.start,
            state,
            tier,
            location: d.location,
            class_vftable: if exactness == ClassExactness::Exact {
                d.class_key
            } else {
                d.seen_head
            },
            exactness,
            proofs,
            lifecycle,
            end,
            extent,
        });
        used += d.head_vas.len() as u64;
    }
    objects.sort_by_key(|o| (o.start, o.width));
    refusals.extend(suppression(
        "decoy objects",
        "their tail is captured and zero where a real instance of the same class has a non-zero one, so the word is a copy of a vptr and not an object",
        &decoys,
    ));
    for (thread, (why, starts)) in &undecided {
        let subject = match thread {
            Some((thread_id, width)) => {
                format!("thread {thread_id} {}-bit lifecycle", u32::from(*width) * 8)
            }
            None => "every thread lifecycle".to_string(),
        };
        let listed: Vec<String> = starts
            .iter()
            .take(SUPPRESSED_LISTED)
            .map(|start| format!("{start:#x}"))
            .collect();
        let rest = starts.len().saturating_sub(listed.len());
        let more = if rest == 0 {
            String::new()
        } else {
            format!(" and {rest} more")
        };
        let reasons: Vec<&str> = why.iter().map(|w| w.says()).collect();
        refusals.push(refused(
            CENSUS_LIFECYCLE_UNDECIDED,
            subject,
            format!(
                "{} object(s) this thread holds have no construction or destruction verdict and are object.lifecycle.unknown: {}; at {}{more}",
                starts.len(),
                reasons.join("; "),
                listed.join(", ")
            ),
        ));
    }
    for (width, starts) in &uncertified {
        let Some(cert) = certs.get(width) else {
            continue;
        };
        let reasons: Vec<String> = cert
            .reasons
            .iter()
            .map(|(r, n)| format!("{} (x{n})", r.says()))
            .collect();
        refusals.push(refused(
            CENSUS_LIFECYCLE_UNDECIDED,
            format!("{}-bit lifecycle certificate", u32::from(*width) * 8),
            format!(
                "the completeness certificate of this world is not established, so none of its {} object(s) is reported live and each lifecycle is unknown: {}",
                starts.len(),
                reasons.join("; ")
            ),
        ));
        for &start in starts {
            undecided.entry(None).or_default().1.push(start);
        }
    }
    refusals.extend(suppression(
        "isolated stack objects",
        "each is alone on a stack whose pointer the dump does not hold, where a temporary a returned function left behind cannot be told from a live frame's object",
        &isolated,
    ));
    Ok(Census {
        status: if stopped {
            CensusStatus::RefusedCap
        } else {
            CensusStatus::Ok
        },
        candidates: words.len() as u64,
        unverified: words.len() as u64 - used.min(words.len() as u64),
        objects,
        words,
        refusals,
        undecided: undecided
            .iter()
            .flat_map(|(thread, (_, starts))| starts.iter().map(move |&s| (*thread, s)))
            .collect(),
        type_descriptors: Vec::new(),
        seed_steps: prepared.seed_steps,
        types_open,
        stack_bases: BTreeMap::new(),
        index: ObjectIndex::default(),
    }
    .indexed())
}

/// `corpus_facts` names a word's width the way the heap lines do: 64 or 32,
/// not 8 or 4. The census itself counts bytes.
fn fact_width(width: u8) -> u8 {
    if width == 8 || width == 64 { 64 } else { 32 }
}

/// An object's lifecycle as the facts carry it (task K2 fix round G5): `-`
/// for none (a freed object), else `<state>:complete` or
/// `<state>:incomplete=<reason>+<reason>…`.
fn lifecycle_fact(lifecycle: Option<&Lifecycle>) -> String {
    match lifecycle {
        None => "-".to_string(),
        Some(l) => match &l.basis {
            LifecycleBasis::Complete => format!("{}:complete", l.state.name()),
            LifecycleBasis::Incomplete(reasons) => format!(
                "{}:incomplete={}",
                l.state.name(),
                reasons
                    .iter()
                    .map(|r| r.name())
                    .collect::<Vec<_>>()
                    .join("+")
            ),
        },
    }
}

/// The `census`, `cobject`, `vword`, `crefusal`, `cundecided` (fix round
/// G4: every object a lifecycle was left unknown for, with its thread world)
/// and `ctd` (the COL-named type descriptors) lines.
pub fn write_facts(out: &mut String, census: &Census) {
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "census\t{}\t{:x}\t{:x}",
        census.status.name(),
        census.candidates,
        census.unverified
    );
    for o in &census.objects {
        let proofs = if o.proofs.is_empty() {
            "-".to_string()
        } else {
            o.proofs
                .iter()
                .map(|p| p.name())
                .collect::<Vec<_>>()
                .join(",")
        };
        let _ = writeln!(
            out,
            "cobject\t{}\t{:x}\t{}\t{}\t{}\t{:x}\t{}\t{proofs}\t{}",
            fact_width(o.width),
            o.start,
            o.state.name(),
            o.tier.name(),
            o.location.name(),
            o.class_vftable,
            o.exactness.name(),
            lifecycle_fact(o.lifecycle.as_ref())
        );
    }
    for &(width, address, value) in &census.words {
        let _ = writeln!(out, "vword\t{}\t{address:x}\t{value:x}", fact_width(width));
    }
    for r in &census.refusals {
        let _ = writeln!(out, "crefusal\t{}\t{}", r.code, r.subject);
    }
    for &(thread, start) in &census.undecided {
        match thread {
            Some((id, width)) => {
                let _ = writeln!(out, "cundecided\t{id}\t{}\t{start:x}", fact_width(width));
            }
            None => {
                let _ = writeln!(out, "cundecided\t*\t-\t{start:x}");
            }
        }
    }
    for &(width, va) in &census.type_descriptors {
        let _ = writeln!(out, "ctd\t{}\t{va:x}", fact_width(width));
    }
    // Fix round G5b: `TypesClosed`, and how each StackBase was established.
    if census.types_open.is_empty() {
        let _ = writeln!(out, "ctypes\tclosed\t-");
    } else {
        let open: Vec<&str> = census.types_open.iter().map(|r| r.name()).collect();
        let _ = writeln!(out, "ctypes\topen\t{}", open.join("+"));
    }
    for (how, count) in &census.stack_bases {
        let _ = writeln!(out, "cstackbase\t{how}\t{count}");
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
    /// The instruction pointer, when the stack is bounded and the dump
    /// holds it.
    ip: Option<u64>,
    /// Every word of `range` was read: no page the dump lacks, no ceiling
    /// (task K2 fix round G5: a gap used to be stepped over in silence).
    read_whole: bool,
    /// The dump holds the world's stack pointer (inside the stack or not).
    sp_known: bool,
}

/// Why `t`'s stack has no live range: its stack pointer is outside the
/// stack, or the reader asked for it said why there is none.
fn unbounded_because(t: &ThreadRoots) -> String {
    match (t.sp, &t.no_context) {
        (Some(sp), _) => format!(
            "the stack pointer {sp:#x} is outside the stack [{:#x}, {:#x})",
            t.stack.0, t.stack.1
        ),
        (None, Some(refusal)) => refusal.to_string(),
        (None, None) => "the dump holds no stack pointer for this world".to_string(),
    }
}

/// Every thread's stack in every world, whether one was read in part
/// ([`MAX_STACK_WORDS`], [`MAX_TOTAL_STACK_WORDS`]), and the `(thread, width)`
/// of every world whose pointer width is neither 4 nor 8 — dropped, and said
/// by the caller rather than passed over.
///
/// Only the words the dump holds are counted against the ceilings: the gaps
/// are skipped through the captured ranges (task K2 stage GREEN part 2 —
/// before it one sparse stack spent the whole budget on words that are not
/// there, and every lifecycle in the dump went unknown for it).
fn read_stacks(threads: &[ThreadRoots], mem: &Mem<'_>) -> (Vec<StackWords>, bool, Vec<(u32, u8)>) {
    read_stacks_under(threads, mem, MAX_TOTAL_STACK_WORDS, MAX_STACK_WORDS)
}

/// [`read_stacks`] with its two ceilings given, so a test can reach them.
fn read_stacks_under(
    threads: &[ThreadRoots],
    mem: &Mem<'_>,
    budget: u64,
    per_stack: u64,
) -> (Vec<StackWords>, bool, Vec<(u32, u8)>) {
    let mut out = Vec::new();
    let mut odd = Vec::new();
    let mut total = budget;
    let mut short = false;
    for t in threads {
        if t.width != 4 && t.width != 8 {
            odd.push((t.thread_id, t.width));
            continue;
        }
        let live = t.live();
        let range = live.unwrap_or(t.stack);
        let step = u64::from(t.width);
        let mut words = Vec::new();
        let mut at = range.0.checked_next_multiple_of(step).unwrap_or(u64::MAX);
        let allowed = per_stack.min(total);
        let mut left = allowed;
        let mut read_whole = true;
        'words: while at.checked_add(step).is_some_and(|next| next <= range.1) {
            let Some((held, held_end)) = mem.range_from(at) else {
                read_whole = false;
                break;
            };
            if held > at {
                read_whole = false;
                // Past what the dump does not hold, on the stride: the words
                // that are not there cost nothing, but **the hop does**, one
                // of the budget. A hop clears a whole gap, so a sparse stack
                // still gets read (task K2 stage GREEN part 2); charging it
                // is what keeps `threads × captured ranges` hops from being
                // free (the security review's cap-defeat class, A5).
                if left == 0 {
                    short = true;
                    break 'words;
                }
                left -= 1;
                let skip = (held - at).div_ceil(step);
                let Some(next) = skip.checked_mul(step).and_then(|n| at.checked_add(n)) else {
                    break;
                };
                at = next;
                continue;
            }
            let stop = range.1.min(held_end);
            while at.checked_add(step).is_some_and(|next| next <= stop) {
                if left == 0 {
                    short = true;
                    read_whole = false;
                    break 'words;
                }
                match mem.word(at, t.width) {
                    Some(v) => words.push((at, v)),
                    None => read_whole = false,
                }
                at += step;
                left -= 1;
            }
            if at < held_end && at.checked_add(step).is_some_and(|next| next <= range.1) {
                // The word straddles the range's end: no range holds it whole.
                read_whole = false;
                at += step;
            }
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
            ip: live.and(t.ip),
            read_whole,
            sp_known: t.sp.is_some(),
        });
    }
    (out, short, odd)
}

/// A `PE0196` naming the objects one suppression rule withheld: how many,
/// and their starts, the first [`SUPPRESSED_LISTED`] of them (a hostile dump
/// does not make one refusal grow without bound).
fn suppression(subject: &'static str, why: &str, found: &[(u8, u64)]) -> Option<Refusal> {
    if found.is_empty() {
        return None;
    }
    let listed: Vec<String> = found
        .iter()
        .take(SUPPRESSED_LISTED)
        .map(|&(width, start)| format!("{}-bit {start:#x}", u32::from(width) * 8))
        .collect();
    let rest = found.len().saturating_sub(listed.len());
    let more = if rest == 0 {
        String::new()
    } else {
        format!(" and {rest} more")
    };
    Some(refused(
        CENSUS_OBJECT_SUPPRESSED,
        subject,
        format!(
            "{} vptr word(s) are not reported as objects: {why}; at {}{more}",
            found.len(),
            listed.join(", ")
        ),
    ))
}

/// Why a lifecycle was not assessed (task K2 fix rounds G3 to G5): a
/// condition of the completeness certificate that was not positively
/// established for the object's world, or what a thread's frames could not
/// decide. Named in [`LifecycleBasis::Incomplete`] and in the `PE0197`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum LifecycleReason {
    /// The dump lists no thread of the world (no `ThreadList` stream, or an
    /// empty one).
    NoThreads,
    /// The `ThreadInfoList` stream names a thread the `ThreadList` lacks.
    ThreadMissing,
    /// A listed thread's world was not read: its TEB of that world does not
    /// prove, the dump lacks its stack bounds, or the architecture is one
    /// the census does not read.
    WorldNotRead,
    /// A thread ID is listed more than once.
    DuplicateThread,
    /// A thread's context was not read at the world's width.
    NoContext,
    /// A thread's stack bounds are not plausible: the limit not below the
    /// base, or the stack pointer outside them.
    StackBounds,
    /// A page between a thread's stack pointer and its base is not captured.
    StackGap,
    /// No source independent of the TEB gives a thread's `StackBase`: the
    /// dump has no memory-info list that names the stack's reservation, and
    /// no thread-list stack descriptor for the world (task K2 fix round G5b).
    StackBaseUnproven,
    /// The thread-list stack descriptor equals the TEB `StackBase`, and the
    /// dump has no memory-info list. On the witness corpus the descriptor
    /// always equals the TEB (784 of 784 threads, 2026-10-06), so it is the
    /// same source. The certificate stays incomplete.
    StackBaseSingleSource,
    /// A thread's TEB `StackBase` is not the end of the stack's reservation
    /// in the memory-info list: tamper evidence, the values in a `PE0197`.
    StackBaseDisagreesReservation,
    /// A thread's TEB `StackBase` is not the end of its thread-list stack
    /// descriptor: tamper evidence, the values in a `PE0197`.
    StackBaseDisagreesDescriptor,
    /// A thread's instruction pointer is not in an analysed module's
    /// executable code the census read.
    IpNotRead,
    /// Preparation stopped short: the stores or the destructors are not all
    /// known (`PE0194`).
    StoresShort,
    /// A stack was read in part (`PE0194`).
    StacksShort,
    /// The thread's stack pointer is not known (`PE0191`).
    Unbounded,
    /// A ceiling stopped the frame analysis (`PE0194`).
    Capped,
    /// A frame that may be the deciding one lies in code the census never
    /// read (`PE0195`, or a module the preparation ceiling cut), or its
    /// function cannot be named for want of the call that reached it.
    UnreadFrame,
    /// The object lies in the deciding function's own frame.
    OwnFrame,
    /// Only a callee-saved register holds it, and the deciding function's
    /// flow does not prove that register holds its `this` at the call.
    RegisterUnproven,
    /// The call the frame is parked at is not in the function's decoded
    /// flow (a `switch` case behind `jmp [table]`, a cold fragment, past the
    /// flow's window).
    NotInFlow,
    /// The call is reached with a state the flow did not follow from the
    /// entry (only by a backward branch, or past an undecodable byte).
    StateUnknown,
    /// The function's flow was cut short or leaves through an indirect jump
    /// that is not a tail call: code it does not see may join the call.
    OpenFlow,
    /// The function may store the vptr through `this` before the call, but
    /// not on every path, or not provably at its own offset.
    NotProven,
    /// A store of the vptr reaches the call, but no entry the census knows
    /// does: the function cannot be named.
    Unnamed,
    /// The function stores the vptr through `this` before the call, but no
    /// destructor walk covers the class's chain (no deleting destructor was
    /// found in any slot of its vftables), so a destructor cannot be told
    /// from a constructor.
    NoSeed,
    /// Frames or threads disagree.
    Disagree,
    /// The thread is inside a function that stores one of the object's
    /// heads: it is not judged mid-function (fix round G4, I-2).
    Running,
    /// The module set is not complete: a source was not consulted, a header
    /// is undecided (`PE0226`, `PE0230`), or the census fell back to the
    /// module list alone. Every world's certificate stays incomplete.
    ModuleSetIncomplete,
}

/// The name the code below uses for the reasons a thread's frames give.
type Why = LifecycleReason;

impl LifecycleReason {
    /// The word the facts carry.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoThreads => "no_threads",
            Self::ThreadMissing => "thread_missing",
            Self::WorldNotRead => "world_not_read",
            Self::DuplicateThread => "duplicate_thread",
            Self::NoContext => "no_context",
            Self::StackBounds => "stack_bounds",
            Self::StackGap => "stack_gap",
            Self::StackBaseUnproven => "stack_base_unproven",
            Self::StackBaseSingleSource => "stack_base_single_source",
            Self::StackBaseDisagreesReservation => "stack_base_disagrees_reservation",
            Self::StackBaseDisagreesDescriptor => "stack_base_disagrees_descriptor",
            Self::IpNotRead => "ip_not_read",
            Self::StoresShort => "stores_short",
            Self::StacksShort => "stacks_short",
            Self::Unbounded => "unbounded",
            Self::Capped => "capped",
            Self::UnreadFrame => "unread_frame",
            Self::OwnFrame => "own_frame",
            Self::RegisterUnproven => "register_unproven",
            Self::NotInFlow => "not_in_flow",
            Self::StateUnknown => "state_unknown",
            Self::OpenFlow => "open_flow",
            Self::NotProven => "not_proven",
            Self::Unnamed => "unnamed",
            Self::NoSeed => "no_seed",
            Self::Disagree => "disagree",
            Self::Running => "running",
            Self::ModuleSetIncomplete => "module_set_incomplete",
        }
    }

    /// The words the `PE0197` message carries.
    const fn says(self) -> &'static str {
        match self {
            Self::NoThreads => "the dump lists no thread of this world",
            Self::ThreadMissing => "the ThreadInfoList names a thread the ThreadList lacks",
            Self::WorldNotRead => "a listed thread's world was not read (PE0191)",
            Self::DuplicateThread => "a thread ID is listed more than once",
            Self::NoContext => "a thread's context was not read at this width",
            Self::StackBounds => {
                "a thread's stack bounds are not plausible or its stack pointer is outside them"
            }
            Self::StackGap => {
                "a page between a thread's stack pointer and its base is not captured"
            }
            Self::StackBaseUnproven => {
                "no source independent of the TEB gives a thread's StackBase"
            }
            Self::StackBaseSingleSource => {
                "the thread-list stack descriptor repeats the TEB StackBase and the dump has no memory-info list, so StackBase has one source"
            }
            Self::StackBaseDisagreesReservation => {
                "a thread's TEB StackBase is not the end of its stack's reservation"
            }
            Self::StackBaseDisagreesDescriptor => {
                "a thread's TEB StackBase is not the end of its thread-list stack descriptor"
            }
            Self::IpNotRead => {
                "a thread's instruction pointer is not in analysed code the census read"
            }
            Self::StoresShort => "the preparation stopped short (PE0194)",
            Self::StacksShort => "a stack was read in part (PE0194)",
            Self::Unbounded => "the stack pointer is not known (PE0191)",
            Self::Capped => "a ceiling stopped the frame analysis (PE0194)",
            Self::UnreadFrame => {
                "a frame that may be the deciding one is in code the census did not read or cannot name"
            }
            Self::OwnFrame => "the object lies in the deciding function's own frame",
            Self::RegisterUnproven => {
                "only a callee-saved register holds it, and the census does not unwind the frames below to prove the deciding frame's value"
            }
            Self::NotInFlow => "the parked call is not in the deciding function's decoded flow",
            Self::StateUnknown => {
                "the parked call is reached with a state the flow did not follow from the entry"
            }
            Self::OpenFlow => {
                "the deciding function's flow was cut short or leaves through an indirect jump"
            }
            Self::NotProven => {
                "the vptr may be stored through this before the call, but not on every path"
            }
            Self::Unnamed => "the frame's function cannot be named",
            Self::NoSeed => {
                "no destructor walk covers the class (no deleting destructor in any slot), so a destructor cannot be told from a constructor"
            }
            Self::Disagree => "frames or threads disagree",
            Self::Running => {
                "the thread is inside a function that stores one of its vptrs, which is not judged mid-function"
            }
            Self::ModuleSetIncomplete => {
                "the module set is not complete, so a class the census did not read may still be live"
            }
        }
    }
}

/// Per thread world, the reasons its frames left lifecycles unknown and the
/// starts of the objects they were left unknown for: one `PE0197`.
type Undecided = (BTreeSet<Why>, Vec<u64>);

/// One world's completeness certificate (task K2 fix round G5, ruling R1):
/// `complete` only when every condition was positively established; each
/// one that was not is a reason, with how many threads failed it. A
/// condition nobody established is a reason by construction — the
/// certificate starts from what was seen, not from what went wrong.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Certificate {
    /// Reason → how many threads (or how many times) it held.
    reasons: BTreeMap<LifecycleReason, u64>,
}

impl Certificate {
    fn fail(&mut self, reason: LifecycleReason) {
        *self.reasons.entry(reason).or_default() += 1;
    }
}

enum Judged {
    None,
    /// The stacks (by index; `None` for every stack at once) whose frames
    /// left it unknown, and why.
    Unknown(Vec<(Option<usize>, Why)>),
    Construction,
    Destruction,
}

/// What one return address says, for every object at once.
enum Frame {
    /// It is not a return address, or its function stores no vptr: the
    /// walk goes on outward.
    Passes,
    /// Its function, from this entry, stores these heads.
    Decides(u64, Rc<[u64]>),
    /// A store of each of these heads reaches its call by flow, but no
    /// entry the census knows does: it is in a function that stores the
    /// vptr, and which function that is cannot be said.
    Unidentified(Rc<[u64]>),
    /// Naming its function needs the direct-call targets of the frames
    /// outside it, and they are not all known.
    NeedsTargets,
    /// A return address in a section that stores held heads, whose function
    /// no entry's flow and no store's flow reaches (a `switch` case behind
    /// a jump table on a map of starts alone): it may store anything, so it
    /// is an uncertain boundary, never a frame that passes (task K2 fix round
    /// G3, C2 on x86).
    Unnameable,
    /// A ceiling stopped the analysis before it said.
    Capped,
}

/// What a frame that stores one of an object's heads says of an object
/// holding that head.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Its function stores the head through its incoming `this` before the
    /// call it is parked at: a destructor for that head (`true`,
    /// [`Prepared::destructor_for`]) or a constructor.
    Decides(bool),
    /// Its function may store the head, and whether it did before the call
    /// cannot be said.
    Unknown(Why),
}

impl Verdict {
    /// One frame's verdicts on several heads an object holds.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            _ if self == other => self,
            (Self::Unknown(why), _) | (_, Self::Unknown(why)) => Self::Unknown(why),
            _ => Self::Unknown(Why::Disagree),
        }
    }
}

/// What one stack says of one object.
enum StackSays {
    Nothing,
    Role(bool),
    Unknown(Why),
}

/// One stack's frames, analysed once for every object it holds.
#[derive(Default)]
struct StackFrames {
    /// The slots of its return addresses (a code word a call precedes),
    /// ascending: the frame boundaries.
    returns: Vec<u64>,
    /// Head → every frame `(slot, verdict)` whose function stores it, in a
    /// section that holds a store of it, innermost first.
    by_head: HashMap<u64, Vec<(u64, Verdict)>>,
    /// The first slot a ceiling left unanalysed: nothing at or past it is
    /// known.
    capped_from: Option<u64>,
    /// The slots of words in code the census never read, or of frames whose
    /// function cannot be named for want of an outer frame's call, ascending:
    /// each may be a frame boundary, and its function is unknown (task K2 fix
    /// round G3, M5 — one such word used to cap the whole stack).
    uncertain: Vec<u64>,
}

/// What one return address's frame says, for every stack word holding it.
enum FrameAnswer {
    /// Nothing about any held head: the walk goes on outward.
    Passes,
    /// Its function cannot be named: an uncertain boundary.
    Uncertain,
    /// A ceiling stopped the analysis: nothing at or past it is known.
    Capped,
    /// Each held head it stores, with what it says of an object holding it.
    Heads(Vec<(u64, Verdict)>),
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
    /// [`MAX_CODE_ADDRESSES`] and [`MAX_FRAME_ENTRIES`], or a test's lower ones.
    ceilings: Ceilings,
    code: &'a dyn MemoryTrait,
    sections: &'a prepare::CodeSpans<'a>,
    /// The code the census never read ([`Prepared::unread_code`]): an
    /// executable range the dump and the module files do not supply whole, or
    /// a module the preparation ceiling cut. A return address in one is a
    /// frame in code the census never read: an uncertain boundary
    /// ([`StackFrames::uncertain`]).
    unread: &'a SpanSet,
    /// The heads some destructor walk covers ([`Prepared::seeded_classes`]
    /// and their chains): a frame that stores another head through `this`
    /// cannot be told a constructor (task K2 fix round G3, C3).
    covered: &'a HashSet<u64>,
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
    /// Entry → what its code says of its incoming `this` at every call a
    /// return address on any stack follows (task K2 fix round G5: one flow
    /// per entry, all its queries at once).
    facts: HashMap<(u64, u8), Option<Rc<dataflow::FnFacts>>>,
    /// Entry → the call sites the return addresses into it follow, gathered
    /// by a first pass over every stack before any flow is read.
    queries: HashMap<(u64, u8), BTreeSet<u64>>,
    /// The first pass: gather queries, decide nothing.
    collecting: bool,
    /// The data flows read, one per entry: what a test holds to the entries
    /// rather than to the return addresses.
    fact_flows: usize,
    /// `(return address, width, targets known, the stack's direct-call
    /// targets within the flow window below it)` → what its frame says of
    /// each held head it stores, worked out once and reused for every stack
    /// word holding it (fix round G4, M-7b; the targets joined the key in G5:
    /// an unmeasured frame is named by them).
    frame_answers: HashMap<(u64, u8, bool, Vec<u64>), Rc<FrameAnswer>>,
    /// `(stack slot, head)` entries kept across every stack, against
    /// [`MAX_FRAME_ENTRIES`].
    entries: u64,
    /// [`MAX_FRAME_ENTRIES`] stopped a stack's frames.
    entries_capped: bool,
    /// The held heads stored by a function some thread's instruction pointer
    /// is in ([`LifeAnalysis::running`]).
    running: HashSet<u64>,
}

impl Analysis<'_> {
    /// What the function at `entry` stores through its incoming `this`
    /// ([`dataflow::facts_of`]).
    ///
    /// Only the calls the first pass gathered for `entry` (the calls the
    /// return addresses into it follow) have their sets recorded (fix round
    /// G4, I-1), and the flow is read **once per entry** with all of them
    /// (fix round G5): the work is `entries × (window + instructions + set
    /// elements)`, every part charged to the census's [`MAX_FLOW_STEPS`].
    fn facts(&mut self, entry: u64, width: u8) -> Option<Rc<dataflow::FnFacts>> {
        if let Some(facts) = self.facts.get(&(entry, width)) {
            return facts.clone();
        }
        let queries: Vec<u64> = self
            .queries
            .get(&(entry, width))
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default();
        self.fact_flows += 1;
        let facts = dataflow::facts_of(
            entry,
            width,
            self.code,
            self.prepared,
            &mut self.budget,
            &queries,
        )
        .map(Rc::new);
        self.facts.insert((entry, width), facts.clone());
        facts
    }

    fn sites(&mut self, v: u64, width: u8) -> Option<Rc<Sites>> {
        if let Some(found) = self.sites.get(&(v, width)) {
            return Some(Rc::clone(found));
        }
        if self.sites.len() >= self.ceilings.code_addresses {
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

    /// What the return address `v` says. `targets` is `None` when this
    /// frame's caller's call targets are not all known: a ceiling, or the
    /// frame outside it in code the census did not read.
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
                    Some(heads) => Frame::Decides(f, Rc::clone(heads)),
                    None => Frame::Passes,
                },
                None => Frame::Passes,
            };
        }
        // Otherwise a function is the entry whose own flow reaches the call.
        let Some(targets) = targets else {
            return Frame::NeedsTargets;
        };
        match self.identify(v, width, &found.sites, targets) {
            Entry::Found(entry) => match self.entry_heads(entry, width) {
                None => Frame::Capped,
                Some(heads) if heads.is_empty() => Frame::Passes,
                Some(heads) => Frame::Decides(entry, heads),
            },
            Entry::Capped => Frame::Capped,
            Entry::None => match self.unnamed(v, width, &found.sites) {
                None => Frame::Capped,
                Some(heads) if heads.is_empty() => Frame::Unnameable,
                Some(heads) => Frame::Unidentified(heads),
            },
        }
    }

    /// The heads the function the instruction pointer `ip` is in stores: by
    /// its measured extent, else by the nearest entry whose flow reaches
    /// `ip`, else by the stores whose own flow does. `None` when a ceiling
    /// (or targets a ceiling left short) stopped it.
    fn running_heads(&mut self, ip: u64, width: u8, targets: Option<&[u64]>) -> Option<Rc<[u64]>> {
        let span = self.sections.of(ip)?;
        let prepared = self.prepared;
        if prepared.span_in(span, ip).is_some_and(|f| f.end.is_some()) {
            return Some(match prepared.function_in(span, ip) {
                Some(f) => self
                    .stored_by
                    .get(&f)
                    .map_or_else(|| Rc::from(Vec::new()), Rc::clone),
                None => Rc::from(Vec::new()),
            });
        }
        let targets = targets?;
        match self.identify(ip, width, &[ip], targets) {
            Entry::Found(entry) => self.entry_heads(entry, width),
            Entry::Capped => None,
            Entry::None => self.unnamed_uncached(width, &[ip]),
        }
    }

    /// What the return address `v` says of each held head its section
    /// stores ([`FrameAnswer`]); `whole` says whether the targets are short
    /// for want of a ceiling (a hard cap) rather than of an unread frame (an
    /// uncertain boundary).
    fn answer(
        &mut self,
        v: u64,
        width: u8,
        targets: Option<&[u64]>,
        whole: bool,
        in_span: &HashSet<u64>,
    ) -> FrameAnswer {
        let (heads, entry) = match self.frame(v, width, targets) {
            Frame::Passes => return FrameAnswer::Passes,
            Frame::Decides(entry, heads) => (heads, Some(entry)),
            Frame::Unidentified(heads) => (heads, None),
            Frame::NeedsTargets if whole => return FrameAnswer::Uncertain,
            Frame::Unnameable => return FrameAnswer::Uncertain,
            Frame::NeedsTargets | Frame::Capped => return FrameAnswer::Capped,
        };
        // Only the heads this section stores and some object holds: nothing
        // else is ever asked of this frame, so a frame that stores none of
        // them costs no data flow.
        let mine: Vec<u64> = heads
            .iter()
            .copied()
            .filter(|h| in_span.contains(h))
            .collect();
        if mine.is_empty() {
            return FrameAnswer::Passes;
        }
        let sites: Vec<u64> = self
            .sites
            .get(&(v, width))
            .map(|found| found.sites.to_vec())
            .unwrap_or_default();
        if self.collecting {
            if let Some(entry) = entry {
                self.queries
                    .entry((entry, width))
                    .or_default()
                    .extend(sites.iter().copied());
            }
            return FrameAnswer::Passes;
        }
        let facts = match entry {
            Some(entry) => match self.facts(entry, width) {
                Some(facts) => Some(facts),
                None => return FrameAnswer::Capped,
            },
            None => None,
        };
        // The calls this frame may be parked at that the function's flow
        // reaches: a decode of the bytes before the return address that the
        // flow never reaches is not the call.
        let calls: Vec<&dataflow::CallFacts> = match &facts {
            Some(facts) => sites.iter().filter_map(|&site| facts.call(site)).collect(),
            None => Vec::new(),
        };
        let mut out = Vec::new();
        for head in mine {
            // Ruling R1 (b), and fix round G3 (C2, C3): the function writes
            // the head through its incoming `this`, at the head's own
            // offset, on every path to the call this frame is parked at; a
            // head it writes through `this` only after that call, and
            // through nothing on any path to it, is not yet in its object
            // (an object holding it is another one) and the frame passes; a
            // head it stores through another pointer (an inlined
            // construction), or that no store it recognises writes (a `lea`
            // compared), is not known; anything the flow cannot say — a call
            // it does not reach, a state it did not follow (a loop head, fix
            // round G4), a flow cut short or left through a table, a store on
            // some paths only — leaves the object's lifecycle unknown, never
            // "passes". A constructor is told from a destructor only for a
            // class some destructor walk covers.
            let verdict = match (entry, &facts) {
                (Some(entry), Some(facts)) => {
                    if facts.open {
                        Verdict::Unknown(Why::OpenFlow)
                    } else if calls.is_empty() {
                        Verdict::Unknown(Why::NotInFlow)
                    } else if calls.iter().any(|c| !c.known) {
                        Verdict::Unknown(Why::StateUnknown)
                    } else if calls.iter().all(|c| c.must.binary_search(&head).is_ok()) {
                        let destructor = self.prepared.destructor_for(entry, head);
                        if destructor || self.covered.contains(&head) {
                            Verdict::Decides(destructor)
                        } else {
                            Verdict::Unknown(Why::NoSeed)
                        }
                    } else if calls.iter().all(|c| c.may.binary_search(&head).is_err())
                        && facts.this_heads.binary_search(&head).is_ok()
                    {
                        // The function's own store of the head through
                        // `this` comes after the call: an object holding it
                        // already is another one.
                        continue;
                    } else {
                        Verdict::Unknown(Why::NotProven)
                    }
                }
                _ => Verdict::Unknown(Why::Unnamed),
            };
            out.push((head, verdict));
        }
        if out.is_empty() {
            FrameAnswer::Passes
        } else {
            FrameAnswer::Heads(out)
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
        // Whether every frame's direct-call targets were decoded: a ceiling
        // on the code words makes the list short for every frame.
        let mut whole = true;
        for &(slot, v) in &s.words {
            if stride.tick() {
                return Err(crate::cancel::Cancelled);
            }
            if self.unread.contains(v) {
                // A word in code the census could not read: it may be a
                // return address, and its function's stores are not known
                // (`PE0195`, or a module the preparation ceiling cut). It is
                // an uncertain boundary, judged against each object's own
                // holders, not a cap on the whole stack (task K2 fix round
                // G3, M5). Asked before the section test, because a module
                // the preparation ceiling cut has no section here at all.
                out.uncertain.push(slot);
                continue;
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
        let unread_words = out.uncertain.clone();
        // The thread's instruction pointer (task K2 fix round G5, ruling R1):
        // the heads the function it is in stores are running, class-wide —
        // an object of such a class is not judged mid-function whatever holds
        // it (a `this` only in a volatile register held nothing). A function
        // the census cannot name in a section storing held heads counts as
        // storing every one of them.
        if s.bounded
            && let Some(ip) = s.ip
            && let Some(in_span) = self.sections.index_of(ip).and_then(|i| span_heads.get(&i))
        {
            match self.running_heads(ip, s.width, whole.then_some(&targets[..])) {
                Some(heads) => self
                    .running
                    .extend(heads.iter().copied().filter(|h| in_span.contains(h))),
                None => self.running.extend(in_span.iter().copied()),
            }
        }
        for &(slot, v) in &s.words {
            if stride.tick() {
                return Err(crate::cancel::Cancelled);
            }
            if out.capped_from.is_some_and(|c| slot >= c) {
                break;
            }
            if self.unread.contains(v) {
                // An uncertain boundary already: its code is not read.
                continue;
            }
            let Some(in_span) = self.sections.index_of(v).and_then(|i| span_heads.get(&i)) else {
                continue;
            };
            // The frame just outside this one is in code the census did not
            // read: the call that reached this function is not among the
            // targets, and a function named by its caller's call cannot be.
            let outer_unread = {
                let r = out.returns.partition_point(|&r| r <= slot);
                let u = unread_words.partition_point(|&u| u <= slot);
                unread_words
                    .get(u)
                    .is_some_and(|&u| out.returns.get(r).is_none_or(|&r| u < r))
            };
            let targets_ok = whole && !outer_unread;
            let near: Vec<u64> = if targets_ok {
                let low = targets.partition_point(|&t| t < v.saturating_sub(prepare::FLOW_WINDOW));
                let high = targets.partition_point(|&t| t <= v);
                targets[low..high].to_vec()
            } else {
                Vec::new()
            };
            let key = (v, s.width, targets_ok, near);
            let answer = match self.frame_answers.get(&key) {
                Some(answer) => Rc::clone(answer),
                None => {
                    let answer = Rc::new(self.answer(
                        v,
                        s.width,
                        targets_ok.then_some(&targets[..]),
                        whole,
                        in_span,
                    ));
                    if !self.collecting {
                        self.frame_answers.insert(key, Rc::clone(&answer));
                    }
                    answer
                }
            };
            match &*answer {
                FrameAnswer::Passes => {}
                FrameAnswer::Uncertain => out.uncertain.push(slot),
                FrameAnswer::Capped => {
                    out.capped_from = Some(slot);
                    break;
                }
                FrameAnswer::Heads(heads) => {
                    // Fix round G4, M-7b: the entries this phase keeps are
                    // `Σ return-address words × heads each stores`, so they
                    // are held to [`MAX_FRAME_ENTRIES`] over the census.
                    if self.entries.saturating_add(heads.len() as u64) > self.ceilings.frame_entries
                    {
                        self.entries_capped = true;
                        out.capped_from = Some(slot);
                        break;
                    }
                    self.entries += heads.len() as u64;
                    for &(head, verdict) in heads {
                        out.by_head.entry(head).or_default().push((slot, verdict));
                    }
                }
            }
        }
        out.uncertain.sort_unstable();
        out.uncertain.dedup();
        Ok(out)
    }
}

/// Construction and destruction, decided once per stack.
struct LifeAnalysis {
    /// Preparation stopped short: the stores or the destructors are not
    /// all known.
    stores_short: bool,
    /// A stack was read in part: a thread may hold an object unseen.
    stacks_short: bool,
    /// Some code was not read: an executable section the dump and the module
    /// files do not supply whole (`PE0195`), or a module the preparation
    /// ceiling cut (`PE0194`). A head may then be stored in code the census
    /// never saw, so "no store of this head" is no answer and the frames
    /// decide.
    code_unread: bool,
    /// The heads with a store in an executable section.
    stored: HashSet<u64>,
    /// `(value, stack, slot)` for every word of every stack, sorted.
    holders: Vec<(u64, u32, u64)>,
    /// `(value, stack, register index)` for every callee-saved register of
    /// every bounded stack, sorted. A volatile register belongs to the
    /// function the thread is in, never to a frame's (task K2 fix round G3,
    /// C1).
    registers: Vec<(u64, u32, u8)>,
    /// Per stack, by index.
    frames: Vec<StackFrames>,
    /// What a ceiling of this phase stopped.
    refusals: Vec<Refusal>,
    /// The heads stored by a function some thread's instruction pointer is
    /// in: an object of a class with one is not judged mid-function, whatever
    /// holds it (task K2 fix round G5, ruling R1 — a `this` only in a volatile
    /// register held nothing before).
    running: HashSet<u64>,
    /// The distinct code words analysed, and the steps spent: the work,
    /// which a test holds to what the stacks hold rather than to what
    /// they hold times the objects.
    addresses: usize,
    steps: u64,
    /// The data flows read for the frames, one per entry (fix round G5).
    fact_flows: usize,
    /// The elements of the stacks' uncertain-boundary lists the judge
    /// looked at, over every object: what a test holds to
    /// `objects × log(uncertain)` (task K2 fix round G4, C-1).
    probes: std::cell::Cell<u64>,
}

/// The context indexes of the registers a call keeps (`rbx rbp rsi rdi`,
/// and `r12`..`r15` on x64), in [`ThreadRoots::registers`]' order.
fn callee_saved_index(width: u8, index: usize) -> bool {
    matches!(index, 3 | 5 | 6 | 7) || (width == 8 && (12..=15).contains(&index))
}

/// The frame analysis's ceilings: [`MAX_CODE_ADDRESSES`] and
/// [`MAX_FRAME_ENTRIES`] in the census, lower in a test that must reach
/// them (as [`read_stacks_under`] takes the stack ceilings).
#[derive(Debug, Clone, Copy)]
struct Ceilings {
    code_addresses: usize,
    frame_entries: u64,
}

impl Default for Ceilings {
    fn default() -> Self {
        Self {
            code_addresses: MAX_CODE_ADDRESSES,
            frame_entries: MAX_FRAME_ENTRIES,
        }
    }
}

impl LifeAnalysis {
    fn new(
        prepared: &Prepared,
        stacks: &[StackWords],
        stacks_short: bool,
        code: &dyn MemoryTrait,
        held: &HashSet<u64>,
        checkpoint: &crate::cancel::Checkpoint<'_>,
    ) -> Result<Self, crate::cancel::Cancelled> {
        Self::new_under(
            prepared,
            stacks,
            stacks_short,
            code,
            held,
            checkpoint,
            Ceilings::default(),
        )
    }

    /// [`LifeAnalysis::new`] with its ceilings given.
    fn new_under(
        prepared: &Prepared,
        stacks: &[StackWords],
        stacks_short: bool,
        code: &dyn MemoryTrait,
        held: &HashSet<u64>,
        checkpoint: &crate::cancel::Checkpoint<'_>,
        ceilings: Ceilings,
    ) -> Result<Self, crate::cancel::Cancelled> {
        // The deleting-destructor search's own ceiling leaves the classes it
        // did not reach without a seed, and each of their objects unknown
        // by itself (`Why::NoSeed`): it does not cut every lifecycle (fix
        // round G4, M-4).
        let stores_short = prepared
            .refusals
            .iter()
            .any(|r| r.code == CENSUS_ANALYSIS_CAPPED && r.subject != prepare::SEED_SEARCH);
        let unread = SpanSet::of_ranges(&unseen_code(prepared));
        let code_unread = !unread.is_empty();
        let sections = prepare::CodeSpans::new(&prepared.spans);
        let mut span_heads: HashMap<usize, HashSet<u64>> = HashMap::new();
        let mut stored_by: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut stride = checkpoint.stride(4096);
        for st in &prepared.stores {
            if stride.tick() {
                return Err(crate::cancel::Cancelled);
            }
            if !held.contains(&st.head) {
                continue;
            }
            let Some(i) = sections.index_of(st.at) else {
                continue;
            };
            span_heads.entry(i).or_default().insert(st.head);
            if let Some(f) = prepared.function_in(&prepared.spans[i], st.at) {
                stored_by.entry(f).or_default().push(st.head);
            }
        }
        let stored: HashSet<u64> = span_heads.values().flatten().copied().collect();
        // The heads some destructor walk covers: a class with a seed, and
        // every head of its chain (task K2 fix round G3, C3).
        let mut covered: HashSet<u64> = HashSet::new();
        for class in &prepared.seeded_classes {
            if let Some(chain) = prepared.chain_heads.get(class) {
                covered.extend(chain.iter().copied());
            }
        }
        checkpoint.check()?;
        let mut holders: Vec<(u64, u32, u64)> = Vec::new();
        let mut registers: Vec<(u64, u32, u8)> = Vec::new();
        for (i, s) in stacks.iter().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            holders.extend(s.words.iter().map(|&(slot, v)| (v, i, slot)));
            registers.extend(
                s.registers
                    .iter()
                    .enumerate()
                    .filter(|&(k, _)| callee_saved_index(s.width, k))
                    .map(|(k, &r)| (r, i, u8::try_from(k).unwrap_or(u8::MAX))),
            );
        }
        holders.sort_unstable();
        holders.dedup();
        registers.sort_unstable();
        registers.dedup();
        let mut life = Self {
            stores_short,
            stacks_short,
            code_unread,
            stored,
            holders,
            registers,
            frames: Vec::new(),
            refusals: Vec::new(),
            running: HashSet::new(),
            fact_flows: 0,
            addresses: 0,
            steps: 0,
            probes: std::cell::Cell::new(0),
        };
        if stores_short || stacks_short || (span_heads.is_empty() && !code_unread) {
            return Ok(life);
        }
        let mut analysis = Analysis {
            prepared,
            code,
            sections: &sections,
            unread: &unread,
            covered: &covered,
            stored_by: stored_by
                .into_iter()
                .map(|(f, mut heads)| {
                    heads.sort_unstable();
                    heads.dedup();
                    (f, Rc::from(heads))
                })
                .collect(),
            budget: prepare::Budget::new(MAX_FLOW_STEPS),
            ceilings,
            sites: HashMap::new(),
            addresses_capped: false,
            flows: HashMap::new(),
            entry_heads: HashMap::new(),
            unnamed: HashMap::new(),
            facts: HashMap::new(),
            queries: HashMap::new(),
            collecting: true,
            fact_flows: 0,
            frame_answers: HashMap::new(),
            entries: 0,
            entries_capped: false,
            running: HashSet::new(),
        };
        let mut stride = checkpoint.stride(256);
        // The first pass gathers, per entry, the calls the return addresses
        // into it follow; the second reads each entry's flow once with all
        // of them (fix round G5).
        for s in stacks {
            if stride.tick() {
                return Err(crate::cancel::Cancelled);
            }
            analysis.stack(s, &span_heads, &mut stride)?;
        }
        analysis.collecting = false;
        for s in stacks {
            // One ask before each stack, so a dump of many short stacks is
            // asked about as often as one of a few long ones.
            if stride.tick() {
                return Err(crate::cancel::Cancelled);
            }
            life.frames
                .push(analysis.stack(s, &span_heads, &mut stride)?);
        }
        life.fact_flows = analysis.fact_flows;
        life.running = std::mem::take(&mut analysis.running);
        life.addresses = analysis.sites.len();
        life.steps = MAX_FLOW_STEPS - analysis.budget.left();
        if analysis.budget.capped() {
            life.refusals.push(refused(
                CENSUS_ANALYSIS_CAPPED,
                "census flow steps",
                format!("{}: the frames past it are not analysed, and an object their threads hold is object.lifecycle.unknown", prepare::flow_steps_message("census")),
            ));
        }
        if analysis.entries_capped {
            life.refusals.push(refused(
                CENSUS_ANALYSIS_CAPPED,
                "frame entries",
                format!("the census kept {MAX_FRAME_ENTRIES} (stack slot, head) frame entries: the frames past them are not analysed, and an object their threads hold is object.lifecycle.unknown"),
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

    /// Construction or destruction (task K2, ruling R1, fix round G3; see
    /// the module doc). For each thread whose stack or callee-saved registers
    /// hold a pointer to the object, the frames whose functions store one of
    /// its heads are searched (a binary search: each head's frames are in
    /// slot order) for the innermost one the pointer can be the `this` of: a
    /// stack word in its own frame or an inner one, or a callee-saved
    /// register its flow proves holds its `this` at the call. Whatever the
    /// census cannot see between that frame and the holder — a ceiling, a
    /// frame in code it did not read — leaves it unknown, and so does an
    /// object in the deciding function's own frame.
    fn judge(&self, d: &Draft, stacks: &[StackWords]) -> Judged {
        if !self.stores_short
            && !self.code_unread
            && !d.heads.iter().any(|h| self.stored.contains(h))
        {
            return Judged::None;
        }
        if self.stacks_short {
            return Judged::Unknown(vec![(None, Why::StacksShort)]);
        }
        // Per stack, the lowest slot holding a pointer to the object, and
        // the callee-saved registers holding one.
        let mut lowest: BTreeMap<u32, u64> = BTreeMap::new();
        let mut in_registers: BTreeMap<u32, Vec<(u64, u8)>> = BTreeMap::new();
        for &value in d.vptr_at.iter().chain(std::iter::once(&d.start)) {
            let from = self.holders.partition_point(|&(v, _, _)| v < value);
            for &(_, i, slot) in self.holders[from..]
                .iter()
                .take_while(|&&(v, _, _)| v == value)
            {
                let at = lowest.entry(i).or_insert(slot);
                *at = (*at).min(slot);
            }
            let from = self.registers.partition_point(|&(v, _, _)| v < value);
            for &(_, i, index) in self.registers[from..]
                .iter()
                .take_while(|&&(v, _, _)| v == value)
            {
                in_registers.entry(i).or_default().push((value, index));
            }
        }
        let holding: BTreeSet<u32> = lowest.keys().chain(in_registers.keys()).copied().collect();
        let mut roles: BTreeMap<bool, Vec<usize>> = BTreeMap::new();
        let mut unknown: Vec<(Option<usize>, Why)> = Vec::new();
        for i in holding {
            let index = i as usize;
            let Some(s) = stacks.get(index) else {
                continue;
            };
            if s.width != d.width {
                continue;
            }
            if self.stores_short {
                unknown.push((Some(index), Why::StoresShort));
                continue;
            }
            let Some(f) = self.frames.get(index) else {
                unknown.push((Some(index), Why::Capped));
                continue;
            };
            match judge_stack(
                &self.probes,
                d,
                s,
                f,
                lowest.get(&i).copied(),
                in_registers.get(&i).map(Vec::as_slice),
            ) {
                StackSays::Nothing => {}
                StackSays::Role(destructor) => roles.entry(destructor).or_default().push(index),
                StackSays::Unknown(why) => unknown.push((Some(index), why)),
            }
        }
        if roles.len() > 1 {
            unknown.extend(
                roles
                    .values()
                    .flatten()
                    .map(|&index| (Some(index), Why::Disagree)),
            );
        }
        if !unknown.is_empty() {
            // A thread whose frames decided is overruled by one that could
            // not: its verdict on this object is undecided too, and its
            // `PE0197` says so (a finished construction inlined into one
            // thread's parked frame leaves the destruction another thread
            // is in unknown — the witness's `Later11` on x86 `/Od`).
            unknown.extend(
                roles
                    .values()
                    .flatten()
                    .map(|&index| (Some(index), Why::Disagree)),
            );
            return Judged::Unknown(unknown);
        }
        match roles.keys().next() {
            None => Judged::None,
            Some(true) => Judged::Destruction,
            Some(false) => Judged::Construction,
        }
    }
}

/// Each world's completeness certificate (task K2 fix round G5, ruling R1):
/// a world's objects are `Live` only when every condition below was
/// positively established for it. `widths` are the worlds the census has
/// heads of; `world_reasons` what the caller found missing
/// ([`CensusInput::world_reasons`]); `code` the executable sections the
/// census analysed, `unread` the code it never read.
///
/// The conditions, per world: at least one thread, no reason the caller
/// gave, every thread ID once, no stack read in part; and per thread, a
/// context read at this width with its stack pointer inside plausible bounds,
/// every word from the stack pointer to the base captured, and the
/// instruction pointer in analysed code the census read. `O(threads ×
/// log(sections))`; the reasons are a map over the variants, so bounded.
fn certificates(
    widths: &BTreeSet<u8>,
    stacks: &[StackWords],
    stacks_short: bool,
    world_reasons: &[(Option<u8>, LifecycleReason)],
    code: &SpanSet,
    unread: &SpanSet,
) -> BTreeMap<u8, Certificate> {
    let mut out = BTreeMap::new();
    for &width in widths {
        let mut cert = Certificate::default();
        for &(w, reason) in world_reasons {
            if w.is_none_or(|w| w == width) {
                cert.fail(reason);
            }
        }
        if stacks_short {
            cert.fail(LifecycleReason::StacksShort);
        }
        let mine: Vec<&StackWords> = stacks.iter().filter(|s| s.width == width).collect();
        if mine.is_empty() {
            cert.fail(LifecycleReason::NoThreads);
        }
        let mut ids: Vec<u32> = mine.iter().map(|s| s.thread_id).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            cert.fail(LifecycleReason::DuplicateThread);
        }
        for s in mine {
            if s.whole.0 >= s.whole.1 {
                cert.fail(LifecycleReason::StackBounds);
                continue;
            }
            if !s.bounded {
                cert.fail(if s.sp_known {
                    LifecycleReason::StackBounds
                } else {
                    LifecycleReason::NoContext
                });
                continue;
            }
            if !s.read_whole {
                cert.fail(LifecycleReason::StackGap);
            }
            match s.ip {
                Some(ip) if code.contains(ip) && !unread.contains(ip) => {}
                _ => cert.fail(LifecycleReason::IpNotRead),
            }
        }
        out.insert(width, cert);
    }
    out
}

/// What one stack's frames say of `d` (see [`LifeAnalysis::judge`]). `lowest`
/// is the lowest slot of the stack holding a pointer to it, `registers` the
/// callee-saved registers holding one, `(value, context index)`.
fn judge_stack(
    probes: &std::cell::Cell<u64>,
    d: &Draft,
    s: &StackWords,
    f: &StackFrames,
    lowest: Option<u64>,
    registers: Option<&[(u64, u8)]>,
) -> StackSays {
    let lists: Vec<&[(u64, Verdict)]> = d
        .heads
        .iter()
        .filter_map(|h| f.by_head.get(h))
        .map(Vec::as_slice)
        .collect();
    // The first frame at or past `from`, over every head's frames: each
    // list is in slot order, so a binary search per head (the re-review's
    // I3: this collected and sorted every frame per object).
    let first_at = |from: u64| -> Option<u64> {
        lists
            .iter()
            .filter_map(|l| {
                let k = l.partition_point(|&(slot, _)| slot < from);
                l.get(k).map(|&(slot, _)| slot)
            })
            .min()
    };
    let on_stack = s.range.0 <= d.start && d.start < s.range.1;
    // The function's own words reach past the return address above it by
    // its x64 home space, where `/Od` spills its `this` (`mov [rsp+8], rcx`
    // at the entry).
    let home = if d.width == 8 { HOME_SPACE } else { 0 };
    // A frame the stack holder can be in: its next return address lies
    // above `lowest - home`, so every frame from the last return address at
    // or below that point outward.
    let threshold = lowest.map(|low| {
        let x = low.saturating_sub(home);
        let k = f.returns.partition_point(|&r| r <= x);
        k.checked_sub(1).map_or(0, |j| f.returns[j])
    });
    let registers = registers.filter(|r| !r.is_empty());
    let first = first_at(0);
    let by_stack = threshold.and_then(first_at);
    let (chosen, via_register) = match (by_stack, registers, first) {
        (Some(at), Some(_), Some(inner)) if inner < at => (Some(inner), true),
        (Some(at), _, _) => (Some(at), false),
        (None, Some(_), Some(inner)) => (Some(inner), true),
        _ => (None, false),
    };
    // A register may be any frame's: a frame the census cannot see inner to
    // the chosen one may be the register's. A stack holder rules out the
    // frames below its threshold.
    let floor = if registers.is_some() {
        0
    } else {
        threshold.unwrap_or(u64::MAX)
    };
    // Whether an uncertain boundary lies in `[low, high)`, clipped below an
    // object on this stack (a boundary above it is outside its frames): a
    // range query on the sorted list, `O(log n)` (task K2 fix round G4,
    // C-1 — this was a scan of the list per object per stack, `objects ×
    // uncertain` with nothing charged).
    let clip = |high: u64| {
        if on_stack {
            high.min(d.start.saturating_add(1))
        } else {
            high
        }
    };
    let any_in = |low: u64, high: u64| -> bool {
        let high = clip(high);
        if low >= high {
            return false;
        }
        let list = &f.uncertain;
        probes.set(probes.get() + 2 * (u64::from(usize::BITS - list.len().leading_zeros())) + 2);
        let k = list.partition_point(|&u| u < low);
        list.get(k).is_some_and(|&u| u < high)
    };
    let unseen_below = |limit: u64| -> bool { any_in(floor, limit) };
    if !s.bounded {
        return if chosen.is_some() || f.capped_from.is_some() || unseen_below(u64::MAX) {
            StackSays::Unknown(Why::Unbounded)
        } else {
            StackSays::Nothing
        };
    }
    let Some(slot) = chosen else {
        if f.capped_from.is_some() {
            return StackSays::Unknown(Why::Capped);
        }
        if unseen_below(u64::MAX) {
            return StackSays::Unknown(Why::UnreadFrame);
        }
        return StackSays::Nothing;
    };
    let next = f.returns.partition_point(|&r| r <= slot);
    let limit = f.returns.get(next).copied().unwrap_or(u64::MAX);
    if f.capped_from.is_some_and(|c| c < limit) {
        // A ceiling hides whether a frame boundary lies between.
        return StackSays::Unknown(Why::Capped);
    }
    // A frame the census cannot see may change the answer only where it
    // could be the deciding one: inner to the chosen frame and reachable by
    // the holder (a register may be any inner frame's; a stack word rules
    // out the frames below its threshold), or a boundary inside the chosen
    // frame that would put the stack holder outside it.
    let inner_from = if registers.is_some() {
        Some(0)
    } else {
        threshold
    };
    let hidden_inner = inner_from.is_some_and(|t| any_in(t, slot));
    // `slot < u < limit` with `u + home <= lowest`.
    let hidden_inside = lowest.is_some_and(|low| {
        low.checked_sub(home)
            .is_some_and(|top| any_in(slot.saturating_add(1), limit.min(top.saturating_add(1))))
    });
    if hidden_inner || hidden_inside {
        return StackSays::Unknown(Why::UnreadFrame);
    }
    if on_stack && d.start < slot {
        // In a frame inner to this function's: not its `this`; every frame
        // outside it is further from it still.
        return if f.capped_from.is_some() {
            StackSays::Unknown(Why::Capped)
        } else {
            StackSays::Nothing
        };
    }
    if on_stack && d.start < limit {
        // The function's own frame: it built the object in place, and does
        // not say whether it is under construction.
        return StackSays::Unknown(Why::OwnFrame);
    }
    let mut verdict: Option<Verdict> = None;
    for l in &lists {
        let k = l.partition_point(|&(at, _)| at < slot);
        for &(_, v) in l[k..].iter().take_while(|&&(at, _)| at == slot) {
            verdict = Some(verdict.map_or(v, |p| p.and(v)));
        }
    }
    let Some(verdict) = verdict else {
        return StackSays::Nothing;
    };
    if via_register {
        // Fix round G4, M-1: a nonvolatile register's value at the dump is
        // the innermost running function's; it is the deciding frame's only
        // where an unwind of the frames below proves the frame saved it
        // unchanged, and the census does not unwind (rdex's x64
        // `virtual_unwind` needs each frame's `.pdata` entry and the
        // thread's whole context; x86 has no unwind data). So a register
        // holder never decides: unknown.
        return StackSays::Unknown(Why::RegisterUnproven);
    }
    match verdict {
        Verdict::Decides(destructor) => StackSays::Role(destructor),
        Verdict::Unknown(why) => StackSays::Unknown(why),
    }
}

struct Draft {
    width: u8,
    start: u64,
    class_key: u64,
    seen_head: u64,
    head_vas: Vec<u64>,
    /// The distinct heads among `head_vas`, ascending: what the class's
    /// exactness, MI consistency and the lifecycle count (the re-review's
    /// M1: the hits were counted, so one head seen twice read as two).
    heads: Vec<u64>,
    /// Where each of the object's vptrs is.
    vptr_at: Vec<u64>,
    exactness: ClassExactness,
    state: ObjectState,
    location: ObjectLocation,
    place: Place,
    /// For a stack object: whether its thread's stack pointer is known.
    bounded: bool,
    proofs: Vec<ObjectProof>,
    user: Option<u64>,
    /// The block's user bytes, when the heap walk measured them.
    user_size: Option<u64>,
    /// Another class's vptr lies at the same start.
    conflict: bool,
    /// The start is legal for its place: a busy block's user start, an
    /// array element's start, a bounded stack or a module's data.
    legal: bool,
    /// Held to the candidate tier: inside a non-polymorphic container.
    capped: bool,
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

    /// The same set over ranges a caller already has, merged
    /// ([`Prepared::unread_code`]).
    fn of_ranges(ranges: &[(u64, u64)]) -> Self {
        let mut ranges: Vec<(u64, u64)> = ranges.iter().copied().filter(|r| r.0 < r.1).collect();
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

    fn is_empty(&self) -> bool {
        self.0.is_empty()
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
    // One hit per (address, head): a range listed twice is one word.
    let mut group: Vec<(u64, usize)> = group.to_vec();
    group.sort_unstable_by_key(|&(a, i)| (a, prepared.heads[i].head));
    group.dedup_by_key(|&mut (a, i)| (a, prepared.heads[i].head));
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for &(_, index) in &group {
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
    let mut heads = head_vas.clone();
    heads.sort_unstable();
    heads.dedup();
    let seen_head = *head_vas.first().unwrap_or(&class_key);
    let (place, user, user_size, bounded) = locate(start, width, at)?;
    // A stale object is "at least" the class its stale vptr names: a
    // destructor chain rewrites vptrs (ruling R5).
    let exact =
        heads.len() >= usize::from(class_tables) && class_tables > 0 && place != Place::Free;
    let (state, location, proof) = match place {
        Place::Free => (
            ObjectState::Stale,
            ObjectLocation::Heap,
            Some(ObjectProof::HeapFree),
        ),
        // `object.heap` is "at a busy block's user start": an object
        // elsewhere in the block is not proven by the block (the re-review's
        // I2 — a member got the owner's evidence).
        Place::Busy => (
            ObjectState::Live,
            ObjectLocation::Heap,
            (user == Some(start)).then_some(ObjectProof::Heap),
        ),
        Place::Stack => (
            ObjectState::Live,
            ObjectLocation::Stack,
            Some(ObjectProof::Stack),
        ),
        Place::Global => (
            ObjectState::Live,
            ObjectLocation::Global,
            Some(ObjectProof::Global),
        ),
        Place::None => return None,
    };
    let mut proofs: Vec<ObjectProof> = proof.into_iter().collect();
    if heads.len() >= 2 {
        proofs.push(ObjectProof::Mi);
    }
    Some(Draft {
        width,
        start,
        class_key,
        seen_head,
        head_vas,
        heads,
        vptr_at,
        exactness: if exact {
            ClassExactness::Exact
        } else {
            ClassExactness::AtLeast
        },
        state,
        location,
        place,
        bounded,
        proofs,
        user,
        user_size,
        conflict: counts.len() > 1,
        legal: match place {
            Place::Busy => user == Some(start),
            Place::Stack | Place::Global => true,
            Place::Free | Place::None => false,
        },
        capped: false,
        withheld: false,
    })
}

/// Where `start` is: a heap block (with its user start and size), a stack,
/// a module's data. `None` for an object on a stack below its thread's
/// stack pointer: a frame that has returned.
fn locate(
    start: u64,
    width: u8,
    at: &Where<'_>,
) -> Option<(Place, Option<u64>, Option<u64>, bool)> {
    if let HeapPlace::Block(_, block) = at.heaps.place_at(start) {
        return match block.state {
            BlockState::Free => Some((Place::Free, block.user_address, block.user_size, false)),
            BlockState::Busy => Some((
                Place::Busy,
                block.user_address.or(Some(block.address)),
                block.user_size,
                false,
            )),
            BlockState::Internal(_) => Some((Place::None, None, None, false)),
        };
    }
    match at.stacks.at(width, start) {
        OnStack::Live(bounded) => return Some((Place::Stack, None, None, bounded)),
        // Below the stack pointer: a frame that has returned.
        OnStack::Returned => return None,
        OnStack::Off => {}
    }
    if at.data.contains(start) {
        return Some((Place::Global, None, None, false));
    }
    Some((Place::None, None, None, false))
}

/// Who owns each busy block's objects (task K2, rulings R3 and R4). `true`
/// when [`MAX_HEADER_WORDS`] stopped the pool test: the drafts of the
/// blocks past it are withheld.
///
/// - **An object at the block's user start** owns the block; every other
///   object inside it is `embedded`.
/// - **An array from `new[]`**: no object at the user start, and the word
///   there is a count `N` of at least 2 with the rest of the block `N`
///   elements of one size (`(user_size − width) / N`, at least a word), and
///   at least two element starts hold objects, all of one class. Every
///   object at an element's start is an `array_element`, whether or not
///   every element was captured; every other object inside is `embedded`.
/// - **A pool**: objects at one stride past a header longer than a word.
///   A slot is stale only when a free list walked from a header word goes
///   through slot starts, each link the slot's first word, ending in null,
///   with no cycle and no more links than slots: a header word that points
///   at a slot alone proves nothing (review finding 7). The pool's busy
///   block does not say a slot is in use, and without a free list walked the
///   slots are held to the candidate tier: a structure with polymorphic
///   members a stride apart looks the same (fix round G3, I1).
/// - **Otherwise** the block is a non-polymorphic container (a structure, a
///   byte buffer): every object in it is `embedded` and held to the
///   candidate tier. A copied image is byte for byte a legal member, and
///   nothing in memory tells them apart.
fn tag_containers(
    drafts: &mut [Draft],
    mem: &Mem<'_>,
    checkpoint: &crate::cancel::Checkpoint<'_>,
) -> Result<bool, crate::cancel::Cancelled> {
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
    let embed = |d: &mut Draft| {
        d.location = ObjectLocation::Embedded;
        d.state = ObjectState::Embedded;
        d.legal = false;
        d.proofs.push(ObjectProof::Embedded);
    };
    let mut stride = checkpoint.stride(256);
    for (&(width, user), indexes) in &by_user {
        if stride.tick() {
            return Err(crate::cancel::Cancelled);
        }
        let size = drafts[indexes[0]].user_size;
        if indexes.iter().any(|&i| drafts[i].start == user) {
            for &i in indexes {
                if drafts[i].start != user {
                    embed(&mut drafts[i]);
                }
            }
            continue;
        }
        if let Some(element) = array_element_size(mem, user, size, width, indexes, drafts) {
            let first = user + u64::from(width);
            for &i in indexes {
                let d = &mut drafts[i];
                if d.start >= first && (d.start - first).is_multiple_of(element) {
                    d.location = ObjectLocation::Array;
                    d.state = ObjectState::ArrayElement;
                    d.legal = true;
                    d.proofs.push(ObjectProof::Array);
                } else {
                    embed(d);
                }
            }
            continue;
        }
        let mut starts: Vec<u64> = indexes.iter().map(|&i| drafts[i].start).collect();
        starts.sort_unstable();
        starts.dedup();
        let stride = starts.get(1).map_or(0, |s| s - starts[0]);
        let uniform =
            starts.len() >= 2 && stride != 0 && starts.windows(2).all(|w| w[1] - w[0] == stride);
        let first = starts[0];
        if uniform && first.saturating_sub(user) > u64::from(width) {
            let Some(heads) = header_slots(mem, user, first, width, &mut header_words) else {
                capped = true;
                for &i in indexes {
                    drafts[i].withheld = true;
                }
                continue;
            };
            let end = size.map(|s| user.saturating_add(s));
            // The walk spends the same budget as the header read: a hostile
            // header names many slots, and each would otherwise be walked
            // for the whole slot count.
            let Some(free) = free_slots(mem, &heads, first, stride, end, width, &mut header_words)
            else {
                capped = true;
                for &i in indexes {
                    drafts[i].withheld = true;
                }
                continue;
            };
            // A free list walked from the header is what tells a pool from a
            // structure with two polymorphic members a stride apart; without
            // one the slots are held to the candidate tier (the re-review's
            // I1).
            let walked = !free.is_empty();
            for &i in indexes {
                let d = &mut drafts[i];
                d.location = ObjectLocation::Pool;
                d.legal = false;
                d.capped = d.capped || !walked;
                d.proofs.push(ObjectProof::Pool);
                let in_free = free
                    .range(..=d.start)
                    .next_back()
                    .is_some_and(|&slot| d.start < slot + stride);
                if in_free {
                    d.state = ObjectState::Stale;
                    d.exactness = ClassExactness::AtLeast;
                    // No pool slot carries `object.heap`: that proof is a
                    // block's user start's, and a block with an object at
                    // its user start never reaches the pool test (K2
                    // mutation sweep: the `retain` that removed it here was
                    // a no-op, its mutant observable only as a lost proof).
                    d.proofs.push(ObjectProof::HeapFree);
                }
            }
            continue;
        }
        for &i in indexes {
            embed(&mut drafts[i]);
            drafts[i].capped = true;
        }
    }
    Ok(capped)
}

/// The element size of the `new[]` array whose count cookie is the word at
/// `user`, when the block's objects are one class at element starts.
fn array_element_size(
    mem: &Mem<'_>,
    user: u64,
    size: Option<u64>,
    width: u8,
    indexes: &[usize],
    drafts: &[Draft],
) -> Option<u64> {
    let w = u64::from(width);
    let count = mem.word(user, width)?;
    let body = size?.checked_sub(w)?;
    // A count of 1 is a structure's first field as often as a cookie: a
    // `size_t` of 1 then a polymorphic member reads as an array of one (the
    // re-review's I1). Two elements at least, each at an element start.
    if count < 2 || body % count != 0 {
        return None;
    }
    let element = body / count;
    if element < w {
        return None;
    }
    let first = user + w;
    let at_elements: Vec<&Draft> = indexes
        .iter()
        .map(|&i| &drafts[i])
        .filter(|d| d.start >= first && (d.start - first).is_multiple_of(element))
        .collect();
    let class = at_elements.first()?.class_key;
    (at_elements.len() >= 2 && at_elements.iter().all(|d| d.class_key == class)).then_some(element)
}

/// The pool slots a free list walked from `heads` (header words) proves
/// free: each link a slot's start `first + k·stride` below `end`, read as
/// the slot's first word, the list ending in null, with no cycle and no
/// more links than slots. A list that leaves the slots, cycles or cannot
/// be read proves nothing.
///
/// Every link read spends one of `left` ([`MAX_HEADER_WORDS`] over the
/// census, shared with [`header_slots`]): a hostile header names a slot in
/// every word, and each would otherwise be walked for the whole slot count.
/// `None` when it ran out, and then the block's objects are withheld.
fn free_slots(
    mem: &Mem<'_>,
    heads: &BTreeSet<u64>,
    first: u64,
    stride: u64,
    end: Option<u64>,
    width: u8,
    left: &mut u64,
) -> Option<BTreeSet<u64>> {
    let slots = match end {
        Some(end) => end.saturating_sub(first) / stride,
        None => return Some(BTreeSet::new()),
    };
    let is_slot =
        |p: u64| p >= first && (p - first).is_multiple_of(stride) && (p - first) / stride < slots;
    let mut free = BTreeSet::new();
    for &head in heads {
        let mut walked = BTreeSet::new();
        let mut at = head;
        let proven = loop {
            if !is_slot(at) || walked.contains(&at) || walked.len() as u64 >= slots {
                break false;
            }
            walked.insert(at);
            *left = left.checked_sub(1)?;
            match mem.word(at, width) {
                Some(0) => break true,
                Some(next) => at = next,
                None => break false,
            }
        };
        if proven {
            free.extend(walked);
        }
    }
    Some(free)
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
            // The hop costs one of the census-wide budget, as in
            // [`read_stacks`] and [`pointers_in`]: `blocks × captured ranges`
            // hops were free work before (the security review's cap-defeat
            // class, A5).
            *left = left.checked_sub(1)?;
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
    // A live heap object is in a busy block: `draft_of` gives `Heap` and
    // `Live` together to a busy block's object only (a free block's is
    // stale, a stack's or a global's has its own location), and the
    // containers only take them away. So no separate test of the place
    // (K2 mutation sweep: the one that was here could not change the answer).
    if d.head_vas.len() != 1 || d.location != ObjectLocation::Heap || d.state != ObjectState::Live {
        return false;
    }
    if !strong_tail
        .get(&(d.width, d.class_key))
        .copied()
        .unwrap_or(false)
    {
        return false;
    }
    // A tail the dump does not hold is not a zero tail: nothing is
    // suppressed on memory that was never captured.
    !tail_nonzero(mem, d.start, d.width).unwrap_or(true)
}

/// An object's tier (task K2, rulings R6 and R7).
///
/// - **Proven**: the class named exactly (all its tables found at their
///   offsets), two or more of its vptrs (after the hits are deduplicated by
///   address and head), no other class's vptr at the same start, a legal
///   start (a busy block's user start or an array element's start; any
///   start of a bounded stack or a module's data), every vptr inside the
///   block's user bytes, and no lifecycle said or left unknown.
/// - **Observed**: two independent proofs among the context (`object.heap`,
///   `.stack`, `.global`, `.heap.free`), MI consistency, the container
///   (`object.array`, `.pool`, `.embedded`) and a lifecycle verdict. A
///   reach proof is information, not a proof of the object (the measured
///   ablation: it added no precision), and neither is a lifecycle left
///   unknown or an unbounded stack. A pool slot's busy block says the pool
///   is in use, not the slot, so `object.heap` does not count there. An
///   object in construction or destruction never gets here: its caller
///   holds it to the candidate tier (ruling L1).
/// - **Candidate**: the rest, and always an object inside a non-polymorphic
///   container (ruling R4: a copied image is byte for byte a member) or on
///   a stack whose pointer the dump does not hold.
fn tier_of(
    d: &Draft,
    proofs: &[ObjectProof],
    state: ObjectState,
    exactness: ClassExactness,
) -> ObjectTier {
    if d.capped || (d.place == Place::Stack && !d.bounded) {
        return ObjectTier::Candidate;
    }
    let inside = match d.place {
        Place::Busy => match (d.user, d.user_size) {
            (Some(user), Some(size)) => d.vptr_at.iter().all(|&a| {
                a >= user && a.saturating_add(u64::from(d.width)) <= user.saturating_add(size)
            }),
            _ => false,
        },
        Place::Stack | Place::Global => true,
        Place::Free | Place::None => false,
    };
    if d.heads.len() >= 2
        && exactness == ClassExactness::Exact
        && !d.conflict
        && d.legal
        && inside
        && matches!(state, ObjectState::Live | ObjectState::ArrayElement)
    {
        return ObjectTier::Proven;
    }
    let counted = proofs
        .iter()
        .filter(|p| match **p {
            // A pool slot's busy block says the pool is in use, not the slot.
            ObjectProof::Heap => d.location != ObjectLocation::Pool,
            ObjectProof::Stack
            | ObjectProof::Global
            | ObjectProof::HeapFree
            | ObjectProof::Mi
            | ObjectProof::Array
            | ObjectProof::Pool
            | ObjectProof::Embedded => true,
            // A reach proof is information, not a proof of the object, and
            // neither is a lifecycle left unknown or an unbounded stack.
            ObjectProof::ReachGlobal
            | ObjectProof::ReachRegister
            | ObjectProof::ReachStack
            | ObjectProof::StackUnbounded => false,
        })
        .count();
    if counted >= 2 {
        ObjectTier::Observed
    } else {
        ObjectTier::Candidate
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

/// Whether the [`TAIL`] bytes just past the object's vptr hold anything but
/// zero; `None` when the dump does not hold them whole. An uncaptured tail
/// is not a zero tail (task K2 stage GREEN part 2): before that it read as
/// zero, and a live object whose tail the dump lacks could be suppressed as
/// a decoy.
fn tail_nonzero(mem: &Mem<'_>, start: u64, width: u8) -> Option<bool> {
    mem.bytes(start.wrapping_add(u64::from(width)), TAIL)
        .map(|b| b.iter().any(|&x| x != 0))
}

/// The values in `starts` that a word of `ranges` holds, read at every
/// fourth byte as a 64-bit and a 32-bit word, over the captured bytes only;
/// and whether [`MAX_GLOBAL_WORDS`] stopped the reading short, which the
/// caller says by name.
///
/// **One budget, over every section, and no per-section share.** There was a
/// share of [`MAX_STACK_WORDS`] positions a section, and it was the review's
/// A4 finding (it truncated a section in silence — only the census-wide
/// ceiling spoke) and A5's cap defeat in this file (it reset once per section,
/// and the sections come from the modules' own section headers, so
/// `sections × 2^18` iterations were reachable). Saying it instead turned out
/// worse than removing it: a real `.data` longer than 1 MiB reached it on
/// **every** corpus cell, and the `PE0194` that said so would have stood in
/// the comparator as "the census refused its analysis" — disabling two of its
/// violation checks on every dump, which is the shape of defect this project
/// keeps finding in its own instruments. The total is the bound; a section
/// that eats it is said, and nothing is cut without a word.
fn pointers_in(
    mem: &Mem<'_>,
    ranges: &[(u64, u64)],
    starts: &HashSet<u64>,
    checkpoint: &crate::cancel::Checkpoint<'_>,
) -> Result<(HashSet<u64>, bool), crate::cancel::Cancelled> {
    pointers_in_under(mem, ranges, starts, MAX_GLOBAL_WORDS, checkpoint)
}

/// [`pointers_in`] with its ceiling given, so a test can reach it.
fn pointers_in_under(
    mem: &Mem<'_>,
    ranges: &[(u64, u64)],
    starts: &HashSet<u64>,
    budget: u64,
    checkpoint: &crate::cancel::Checkpoint<'_>,
) -> Result<(HashSet<u64>, bool), crate::cancel::Cancelled> {
    let mut out = HashSet::new();
    let mut left = budget;
    // The modules' data is tens of megabytes on a real process, and this read
    // never asked the probe: 85 ms of one stretch on the latency fixture (task
    // K2 stage GREEN part 2).
    let mut stride = checkpoint.stride(4096);
    for &(start, end) in ranges {
        let mut at = start;
        while at.checked_add(8).is_some_and(|next| next <= end) {
            if stride.tick() {
                return Err(crate::cancel::Cancelled);
            }
            let Some((held, _)) = mem.range_from(at) else {
                break;
            };
            if held > at {
                // Past what the dump does not hold, on the stride. The words
                // that are not there cost nothing, but **the hop costs one**
                // of the budget: a hop clears a whole gap, and charging it is
                // what keeps `sections × captured ranges` hops from being free
                // work a dump can ask for without limit (the security review's
                // cap-defeat class, A5).
                if left == 0 {
                    return Ok((out, true));
                }
                left -= 1;
                let skip = (held - at).div_ceil(4);
                let Some(next) = skip.checked_mul(4).and_then(|n| at.checked_add(n)) else {
                    break;
                };
                at = next;
                continue;
            }
            if left == 0 {
                return Ok((out, true));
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
        }
    }
    Ok((out, false))
}

/// The word at the start of `bytes`, 8 bytes wide for width 8 and 4 for
/// every other width. Zero when `bytes` is shorter than that: a caller that
/// hands in a short slice gets no value, never a panic (task K2 stage GREEN
/// part 2 — `bytes[..4]` panicked for a head of width 1, 2 or 3, which
/// `census_under` now refuses by name before any word is read).
fn read_width(bytes: &[u8], width: u8) -> u64 {
    if width == 8 {
        bytes
            .get(..8)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map_or(0, u64::from_le_bytes)
    } else {
        bytes
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, |b| u64::from(u32::from_le_bytes(b)))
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
