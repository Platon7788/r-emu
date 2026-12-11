//! Call stacks out of a thread's context and the memory it ran in — wave 6
//! task 8, VectRE item 21.
//!
//! # What it is
//!
//! The same loop `RtlUnwindEx` and the host's `RtlCaptureStackBackTrace`
//! run, read-only: find the `RUNTIME_FUNCTION` that holds the pc, hand it to
//! [`virtual_unwind`](crate::unwind::virtual_unwind), take the caller's
//! context, repeat. The lookup is the
//! host's: the module that contains the pc and its `.pdata` first, then the
//! dynamic function tables (`RtlAddFunctionTable`, a dump's stream 13) for a
//! pc in no module, the first covering table answering. A pc inside a module
//! (or a covering dynamic table) but inside no entry is a **leaf** — the
//! return address is at `[rsp]` — which is the rule the host's walk applies
//! and the one [`crate::winapi::unwind`] documents.
//!
//! Compared frame for frame (every `rip` and `rsp`) with the host's own
//! `RtlLookupFunctionEntry` + `RtlVirtualUnwind` loop, and every `rip` with
//! `RtlCaptureStackBackTrace`, on a dump this test process writes of itself
//! from inside a four-deep chain of hand-assembled functions registered with
//! `RtlAddFunctionTable` — `tests/call_stack_host_oracle.rs`.
//!
//! # Where it stops, and that it says so
//!
//! The walk ends at the first frame it cannot unwind, and the last [`Frame`]
//! carries the reason in [`Frame::stop`] ([`WalkStop`]): the natural end
//! (a return address of zero — the frame below `RtlUserThreadStart`), or a
//! named stop (`PE0072`). **It never guesses past one by default.** In two
//! places that makes it stricter than the host. A pc in no module and in no
//! dynamic table is [`WalkStop::NoFunctionEntry`] here, where
//! `RtlWalkFrameChain` would treat it as a leaf and pop `[rsp]` — for code
//! nothing describes, "the return address is on top of the stack" is a
//! guess, and a dump analyst is better served by the named stop and the
//! opt-in scan ([`CallStackOptions::scan`]) than by a frame that may be a
//! spilled pointer. And past the first frame, a frame whose unwind reads a
//! volatile register is [`WalkStop::VolatileFrameRegister`] here, where the
//! host reads what the register still holds: `.setframe rax, 0` is the shape
//! that does it. Only the first frame's registers are the thread's own; no
//! unwind restores `Rax`, so below that frame it is whatever a callee left,
//! and a stale value that points into the stack yields a return address read
//! from nowhere the tables describe.
//! [`virtual_unwind`](crate::unwind::virtual_unwind) itself stays the host's
//! on the context it is given. [`crate::winapi::exceptions`] draws the same
//! line for its own reason, and at the first frame too.
//!
//! # What it reads
//!
//! Everything through `memory`: the stack, the code bytes at each pc (the
//! epilogue check of [`virtual_unwind`](crate::unwind::virtual_unwind) reads
//! them), the `UNWIND_INFO`s and
//! the `.pdata`. For a dump whose module pages were not captured —
//! `MiniDumpNormal` captures none — [`crate::MinidumpLoader::call_stack_of`]
//! hands a memory that falls back to the module's image on disk; see
//! [`crate::minidump_modules`].
//!
//! # 32-bit
//!
//! x86 has no `.pdata`, so nothing describes how to leave an x86 frame the
//! way `RUNTIME_FUNCTION`s do at x64 (x86-parity B.1). The walk follows the
//! `EBP` chain ([`FrameKind::FramePointerChain`]), validated link by link:
//! `EBP` is 4-aligned, at or above the frame's stack pointer and on the
//! stack when the stack is known; the saved `EBP` climbs (or is zero, the
//! end); the return address at `[ebp+4]` is in a module and directly
//! follows a `call`. A link that breaks a rule stops the walk by name
//! ([`WalkStop::FramePointerInvalid`], [`WalkStop::NotAfterACall`]). The end
//! of the stack is a zero return address or a zero saved `EBP`; a zero `EBP`
//! in the thread's own context is a named stop, since code without a frame
//! pointer can hold zero there as data. The
//! opt-in scan works at 4-byte slots. Windows' own DLLs keep frame pointers,
//! so the chain reaches through `ntdll` and `kernel32`; a function compiled
//! with `/Oy` (no frame pointer) is passed over, so a frame can be missing
//! between two that are shown. The chain is validated, and still a
//! heuristic: a stale `EBP` that points at a stack slot holding an old
//! return address passes every rule, so a frame shown can be one the thread
//! has already left.
//!
//! The first frame is the context's `eip`. When it stopped in a function
//! that has not yet pushed `EBP` (a prologue, or an `/Oy` leaf) the first
//! link goes to its caller's caller, and the caller is the frame that is
//! missing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use remu64::memory::MemoryTrait;

use crate::diagnostics::{CALL_STACK_STOPPED, Refusal};
use crate::limits::{MAX_CALL_STACK_FRAMES, MAX_SCAN_SLOTS};
use crate::pe_exception::{
    PeRuntimeFunction, lookup_runtime_function, read_pe_exception_directory_from_memory,
    resolve_indirect,
};
use crate::process_trait::{DynamicFunctionTable, ModuleHit, ProcessArchitecture, ProcessTrait};
use crate::thread_context::ThreadContext;
use crate::unwind::{HandlerType, virtual_unwind_traced};

/// Index of RSP in [`ThreadContext::gpr`].
const GPR_RSP: usize = 4;

/// One frame of a call stack.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Frame {
    /// The frame's instruction pointer: the context's `rip` for the first
    /// frame, a return address for every other.
    pub rip: u64,
    /// The stack pointer in this frame — for frame *n + 1*, the caller's
    /// `rsp` once frame *n* has returned. For an x86 frame it is `ESP`,
    /// zero-extended (for a [`FrameKind::FramePointerChain`] frame, the
    /// callee's `EBP + 8`, where its caller's `ESP` stood after the call
    /// returned).
    pub rsp: u64,
    /// The module `rip` is in, `None` for code no module covers.
    pub module: Option<ModuleHit>,
    /// `(begin, end)` VAs of the `RUNTIME_FUNCTION` that holds `rip`, with
    /// `RUNTIME_FUNCTION_INDIRECT` resolved — the entry the unwind used.
    /// `None` for a leaf (no entry) and for a pc nothing describes. For a
    /// chained fragment it is the fragment's own range; the primary's
    /// begin is where a function *symbol* would sit.
    pub function: Option<(u64, u64)>,
    /// How the walk reached this frame.
    pub how: FrameKind,
    /// On the **last** frame only: why the walk did not go further.
    /// `None` on every other frame.
    pub stop: Option<WalkStop>,
}

/// How a [`Frame`] was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum FrameKind {
    /// The first frame: the thread's context as handed in.
    Context,
    /// [`virtual_unwind`](crate::unwind::virtual_unwind) of the frame above,
    /// through its `RUNTIME_FUNCTION`.
    Unwound,
    /// The frame above was a leaf — inside a module (or a dynamic table's
    /// range) but in no entry — so its return address was at `[rsp]`.
    /// On x86: the thread's own context stood on a near `ret`, so where it
    /// returns is `[esp]` by that instruction's definition (the frameless
    /// system-call stub a waiting thread is parked in), and that target
    /// directly follows a `call`, so it is the caller. Proven, not
    /// heuristic, on both widths.
    LeafReturn,
    /// Found by scanning the stack for a value that is a return address,
    /// **only** when the caller asked for a scan
    /// ([`CallStackOptions::scan`]); never produced by default.
    ScannedReturnAddress,
    /// x86 only: the frame above's `EBP` chain, `[ebp+4]` as the return
    /// address and `[ebp]` as the caller's `EBP`. **Heuristic**: the chain is
    /// validated (the slot is on the stack and above the stack pointer, the
    /// saved `EBP` climbs, the return address is in a module and directly
    /// follows a `call`), but a function compiled without a frame pointer
    /// (`/Oy`) between two that keep one is passed over, not shown, so a
    /// frame can be missing between two that are real.
    FramePointerChain,
    /// x86 only: the caller computed from the code. A slot above the frame
    /// holds a return address that directly follows a `call` whose target
    /// the bytes give (the caller's entry); decoding every path from that
    /// entry to the frame's call site gives one stack height, and the slot
    /// is exactly that height above the frame's own exact stack pointer.
    /// Where ESP's height is not known (a frame built by `__SEH_prolog4`,
    /// an `_alloca`) EBP's height is used instead, when EBP is exact and
    /// every path makes it the frame pointer. Works where no frame pointer
    /// is kept (`/Oy`). When the caller's entry is not in the bytes (a
    /// virtual call, a callback), every path from the frame's call site to
    /// its `ret`s is decoded instead, and all of them must agree on one
    /// slot. Called functions are summarised from their own code a bounded
    /// number of levels deep; past that a call keeps EBP and leaves ESP
    /// unknown, as the calling convention says.
    ///
    /// Applied below a frame whose ESP at its call site is known: the
    /// thread's context, a `ret` frame that returns exactly as its function
    /// does, one of these, or a [`FramePointerChain`] frame. Below a chain
    /// frame it is as exact as the chain, and no more: a wrong chain frame
    /// is already wrong, and a frame found from it here is checked the same
    /// way as any other (measured: without it, code with no frame pointer
    /// below framed system code loses a fifth of its frames).
    /// **Heuristic**: a `switch` jump table's cases are not followed (see
    /// [`is_heuristic`](Self::is_heuristic)); measured against StackWalk64
    /// and a generated-program truth oracle with no wrong frame.
    StackHeight,
}

impl FrameKind {
    /// Whether the frame rests on a guess rather than on a table or the
    /// thread's own context: `true` for [`ScannedReturnAddress`] and
    /// [`FramePointerChain`], the two a caller should show as heuristic.
    ///
    /// [`ScannedReturnAddress`]: Self::ScannedReturnAddress
    /// [`FramePointerChain`]: Self::FramePointerChain
    pub fn is_heuristic(self) -> bool {
        matches!(
            self,
            Self::ScannedReturnAddress | Self::FramePointerChain | Self::StackHeight
        )
    }
}

/// Why a walk stopped, carried on the last [`Frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum WalkStop {
    /// The natural end: the next return address is zero (below
    /// `RtlUserThreadStart`). Not a finding; [`code`](Self::code) is `None`.
    EndOfStack,
    /// The walk reached the caller's `max_frames`, clamped to
    /// [`MAX_CALL_STACK_FRAMES`].
    MaxFrames {
        /// The limit that applied.
        max: usize,
    },
    /// `rip` is in no module and no dynamic function table covers it, so
    /// nothing describes how to leave the frame. See the module docs for why
    /// this is not treated as a leaf.
    NoFunctionEntry,
    /// The module's `.pdata` could not be read out of the memory handed in
    /// (a dump that captured the code but not the table, and no image on
    /// disk to fall back to).
    TableUnreadable {
        /// The module's base.
        module_base: u64,
        /// What the reader said.
        reason: String,
    },
    /// [`virtual_unwind`](crate::unwind::virtual_unwind) refused the frame.
    UnwindFailed {
        /// What it said.
        reason: String,
    },
    /// A leaf's return-address slot `[rsp]` could not be read.
    ReturnAddressUnreadable {
        /// The slot.
        rsp: u64,
    },
    /// The next frame's stack pointer is not above this one's: a walk that
    /// does not move up the stack is a loop.
    StackDidNotMoveUp {
        /// This frame's `rsp`.
        from: u64,
        /// The next frame's.
        to: u64,
    },
    /// The next frame's stack pointer is outside the thread's stack.
    LeftTheStack {
        /// The next frame's `rsp`.
        rsp: u64,
        /// The stack, `[low, high)`.
        stack: (u64, u64),
    },
    /// A scan was asked for and found no return address within
    /// [`MAX_SCAN_SLOTS`] slots; the stop that prompted it is `after`.
    ScanFoundNothing {
        /// The stop the scan tried to get past.
        after: Box<WalkStop>,
    },
    /// Past the first frame, this frame's unwind reads a volatile register:
    /// `register` (in encoding order) is what `SET_FPREG` rebases `Rsp` on, or
    /// what the saves are read off. No unwind restores such a register, so
    /// here it holds what a callee left, and the frame it would give is not
    /// one the tables vouch for. The first frame reads the thread's own, and
    /// unwinds. This frame is real: a return address led to it. Shipped code
    /// with such a frame makes no calls, so a walk meets it only as the first
    /// frame: of all System32, 28 `.setframe rax, 0` functions and eight on
    /// `r10` or `r11` in `smartscreen.dll` and `ThreatAssessment.dll`.
    VolatileFrameRegister {
        /// The register.
        register: u8,
    },
    /// x86: the frame's `EBP` is not a frame pointer this walk believes: it
    /// is below the stack pointer, misaligned, off the stack, or the saved
    /// `EBP` it holds does not climb.
    FramePointerInvalid {
        /// The `EBP` value refused.
        ebp: u64,
        /// Which rule it broke.
        reason: String,
    },
    /// x86: the value in the return-address slot is not in a module, or the
    /// bytes before it do not decode to a `call` ending there.
    NotAfterACall {
        /// The value.
        address: u64,
    },
}

impl WalkStop {
    /// `PE0072` for every stop but the natural end.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            WalkStop::EndOfStack => None,
            _ => Some(CALL_STACK_STOPPED),
        }
    }

    /// The stop as a diagnostic, `None` for the natural end. `subject` names
    /// the thread or context the walk was of.
    pub fn to_refusal(&self, subject: &str, rip: u64) -> Option<Refusal> {
        let code = self.code()?;
        Some(Refusal::degraded(
            subject,
            format!("the call stack stopped at the frame whose rip is {rip:#x}: {self}"),
            code,
        ))
    }
}

impl std::fmt::Display for WalkStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalkStop::EndOfStack => {
                write!(f, "the next return address is zero, the end of the stack")
            }
            WalkStop::MaxFrames { max } => write!(f, "reached the frame limit of {max}"),
            WalkStop::NoFunctionEntry => write!(
                f,
                "the pc is in no module and no dynamic function table covers it, so nothing describes how to unwind it (the default walk does not guess a leaf there)"
            ),
            WalkStop::TableUnreadable {
                module_base,
                reason,
            } => write!(
                f,
                "the .pdata of the module at {module_base:#x} cannot be read: {reason}"
            ),
            WalkStop::UnwindFailed { reason } => write!(f, "virtual_unwind refused: {reason}"),
            WalkStop::ReturnAddressUnreadable { rsp } => write!(
                f,
                "a leaf's return address slot at {rsp:#x} was not captured"
            ),
            WalkStop::StackDidNotMoveUp { from, to } => write!(
                f,
                "the next frame's rsp {to:#x} is not above this frame's {from:#x}"
            ),
            WalkStop::VolatileFrameRegister { register } => write!(
                f,
                "unwinding this frame reads register {register}, a volatile one no unwind restores, so past the first frame it holds what a callee left and the next frame would rest on that"
            ),
            WalkStop::LeftTheStack { rsp, stack } => write!(
                f,
                "the next frame's rsp {rsp:#x} is outside the thread's stack [{:#x}, {:#x})",
                stack.0, stack.1
            ),
            WalkStop::ScanFoundNothing { after } => write!(
                f,
                "a scan of {MAX_SCAN_SLOTS} stack slots found no return address after: {after}"
            ),
            WalkStop::FramePointerInvalid { ebp, reason } => write!(
                f,
                "EBP {ebp:#x} is not a frame pointer the walk believes: {reason}"
            ),
            WalkStop::NotAfterACall { address } => write!(
                f,
                "the return-address slot holds {address:#x}, which is in no module or does not follow a call"
            ),
        }
    }
}

/// What a walk may do beyond the default.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CallStackOptions {
    /// How many frames at most; clamped to [`MAX_CALL_STACK_FRAMES`].
    pub max_frames: usize,
    /// When the walk cannot unwind a frame, scan the stack above it for a
    /// value that is a return address — in a module, right after a `call`
    /// the bytes decode to — and continue from there as
    /// [`FrameKind::ScannedReturnAddress`]. Off by default: a scanned frame
    /// is a heuristic, and the default walk reports only what the tables
    /// say.
    pub scan: bool,
    /// The thread's stack, `[low, high)`: a next frame whose `rsp` leaves it
    /// is [`WalkStop::LeftTheStack`]. `None` checks only that the walk
    /// moves up.
    pub stack: Option<(u64, u64)>,
}

impl CallStackOptions {
    /// The default walk: no scan, no stack bounds, `max_frames` frames.
    pub fn new(max_frames: usize) -> Self {
        CallStackOptions {
            max_frames,
            scan: false,
            stack: None,
        }
    }

    /// Turn the return-address scan on or off.
    pub fn scan(mut self, scan: bool) -> Self {
        self.scan = scan;
        self
    }

    /// Bound the walk by the thread's stack, `[low, high)`.
    pub fn stack(mut self, stack: Option<(u64, u64)>) -> Self {
        self.stack = stack;
        self
    }
}

/// The `.pdata` of each module a walk visited, read once and shared — the
/// cache the audit's D4 asks for. `Send + Sync`: put it in an [`Arc`] and
/// hand it to walks of several threads at once (what
/// [`crate::MinidumpLoader::thread_stacks_all`] does), and each module's
/// table is read by whichever walk reaches it first.
///
/// A table that could not be read is cached as the reason, so a hundred
/// frames through one uncaptured module cost one failed read.
#[derive(Debug, Default)]
pub struct UnwindTables {
    tables: Mutex<TableCache>,
}

/// Module base to its table, or to why it could not be read.
type TableCache = HashMap<u64, std::result::Result<Arc<[PeRuntimeFunction]>, String>>;

impl UnwindTables {
    /// An empty cache.
    pub fn new() -> Self {
        UnwindTables::default()
    }

    /// The table of the module at `base`, read out of `memory` through
    /// [`read_pe_exception_directory_from_memory`] on first use. A module
    /// with no exception directory has an empty table: every pc in it is a
    /// leaf.
    pub fn table_for(
        &self,
        memory: &dyn MemoryTrait,
        base: u64,
    ) -> std::result::Result<Arc<[PeRuntimeFunction]>, String> {
        if let Some(cached) = self.lock().get(&base) {
            return cached.clone();
        }
        // Read outside the lock: two walks racing to the same module read it
        // twice and store the same answer, which is cheaper than holding the
        // lock across a 180 KiB read.
        let read = read_pe_exception_directory_from_memory(memory, base)
            .map(Arc::from)
            .map_err(|error| format!("{error:#}"));
        self.lock().entry(base).or_insert(read).clone()
    }

    /// Put the module at `base`'s table in the cache — for a caller that has
    /// it from elsewhere (a file, a PDB, a table it built) — replacing
    /// whatever was there. An empty table makes every pc in the module a
    /// leaf.
    ///
    /// **Refused, and not cached, unless the table is sorted and its
    /// entries do not overlap** ([`check_table`]): the walk binary-searches
    /// it, and on an unsorted table the search misses the entry that holds
    /// the pc, the frame is taken for a leaf and `[rsp]` — a local — becomes
    /// the next return address. The readers this crate has refuse such a
    /// table by the same rule; a table a caller built has to pass it too.
    pub fn insert(&self, base: u64, table: Vec<PeRuntimeFunction>) -> Result<()> {
        check_table(&table).map_err(|reason| {
            anyhow::anyhow!("the table for the module at {base:#x} is refused: {reason}")
        })?;
        self.lock().insert(base, Ok(Arc::from(table)));
        Ok(())
    }

    /// How many modules' tables (or refusals) are cached.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether nothing is cached yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TableCache> {
        // A walk that panicked left nothing half-written: every insert is
        // one complete entry.
        self.tables
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The call stack of `context`, walked through `memory`.
///
/// `modules` answers which module holds a pc; `tables` hands the `.pdata`
/// of the module at a base (`None`: not available, which stops the walk
/// with [`WalkStop::TableUnreadable`]; `Some(empty)`: the module has no
/// entries, every pc in it a leaf); `dynamic` is the process's dynamic
/// function tables, consulted for a pc in no module. Stops at the first
/// frame it cannot unwind, naming why in the last frame's
/// [`stop`](Frame::stop); never scans. `Err` only for a context that is
/// neither x86-64 nor x86; an x86 one is walked through its `EBP` chain (the
/// tables are not consulted). See the module docs.
pub fn call_stack(
    memory: &dyn MemoryTrait,
    modules: &dyn ProcessTrait,
    context: &ThreadContext,
    tables: &dyn Fn(u64) -> Option<Vec<PeRuntimeFunction>>,
    dynamic: &[DynamicFunctionTable],
    max_frames: usize,
) -> Result<Vec<Frame>> {
    let seen: std::cell::RefCell<TableCache> = std::cell::RefCell::new(HashMap::new());
    walk(
        memory,
        &|pc| modules.find_module_for_address(pc),
        context,
        &|base| {
            // Asked once per module, not once per frame, and checked before
            // it is searched — see `check_table`.
            if let Some(cached) = seen.borrow().get(&base) {
                return cached.clone();
            }
            let answer = match tables(base) {
                None => Err(format!(
                    "the caller's table source has no .pdata for the module at {base:#x}"
                )),
                Some(table) => check_table(&table)
                    .map(|()| Arc::from(table))
                    .map_err(|reason| format!("the caller's table is refused: {reason}")),
            };
            seen.borrow_mut().insert(base, answer.clone());
            answer
        },
        dynamic,
        &CallStackOptions::new(max_frames),
    )
}

/// [`call_stack`] with the tables read out of `memory` through a shared
/// [`UnwindTables`] cache, the module lookup as a closure (so a caller need
/// not be a [`ProcessTrait`]), and [`CallStackOptions`].
pub fn call_stack_with(
    memory: &dyn MemoryTrait,
    modules: &dyn Fn(u64) -> Option<ModuleHit>,
    context: &ThreadContext,
    tables: &UnwindTables,
    dynamic: &[DynamicFunctionTable],
    options: &CallStackOptions,
) -> Result<Vec<Frame>> {
    walk(
        memory,
        modules,
        context,
        &|base| tables.table_for(memory, base),
        dynamic,
        options,
    )
}

/// Whether `table` can be binary-searched: every entry begins strictly
/// after the one before it and no entry reaches past the next one's begin.
/// `Err` names the first entry that breaks the rule.
///
/// This is the check the `.pdata` readers make (`pe_exception`'s
/// `NotSorted`), plus overlap, which a caller-built table can have and a
/// linked image does not.
pub fn check_table(table: &[PeRuntimeFunction]) -> std::result::Result<(), String> {
    for (index, pair) in table.windows(2).enumerate() {
        let (previous, entry) = (&pair[0], &pair[1]);
        if entry.begin <= previous.begin {
            return Err(format!(
                "entry {} begins at RVA {:#x}, not after entry {index}'s {:#x}; the table is not sorted by BeginAddress, and the walk binary-searches it",
                index + 1,
                entry.begin,
                previous.begin
            ));
        }
        if previous.end > entry.begin {
            return Err(format!(
                "entry {index} ends at RVA {:#x}, past entry {}'s begin {:#x}; overlapping entries give a pc two answers",
                previous.end,
                index + 1,
                entry.begin
            ));
        }
    }
    Ok(())
}

/// What the lookup found for a pc.
enum Lookup {
    /// An entry, relative to `image_base`, indirection resolved.
    Entry {
        image_base: u64,
        entry: PeRuntimeFunction,
    },
    /// Inside a module or a dynamic table's range, inside no entry.
    Leaf,
}

type TableSource<'a> = dyn Fn(u64) -> std::result::Result<Arc<[PeRuntimeFunction]>, String> + 'a;

/// The loop behind every public door.
fn walk(
    memory: &dyn MemoryTrait,
    modules: &dyn Fn(u64) -> Option<ModuleHit>,
    context: &ThreadContext,
    tables: &TableSource<'_>,
    dynamic: &[DynamicFunctionTable],
    options: &CallStackOptions,
) -> Result<Vec<Frame>> {
    match context.architecture() {
        ProcessArchitecture::X64 => {}
        ProcessArchitecture::X86 => return Ok(walk_x86(memory, modules, context, options)),
        other => bail!("call_stack was handed a {other:?} context; it walks x86-64 and x86"),
    }
    let max = options.max_frames.min(MAX_CALL_STACK_FRAMES);
    let mut frames = Vec::new();
    if max == 0 {
        return Ok(frames);
    }
    let mut current = context.clone();
    let mut how = FrameKind::Context;
    loop {
        let pc = current.rip;
        let rsp = current.gpr[GPR_RSP];
        let module = modules(pc);
        let lookup = find_entry(memory, module.as_ref(), pc, tables, dynamic);
        let function = match &lookup {
            // `virtual_unwind` refuses an entry whose range does not fit above
            // the base, so an overflow here never reaches a frame that
            // unwound; it is `None`, never a saturated address.
            Ok(Lookup::Entry { image_base, entry }) => image_base
                .checked_add(u64::from(entry.begin))
                .zip(image_base.checked_add(u64::from(entry.end))),
            _ => None,
        };
        let mut frame = Frame {
            rip: pc,
            rsp,
            module,
            function,
            how,
            stop: None,
        };
        // The step is tried before the cap is applied, so a walk whose stack
        // really ends at the `max`-th frame says `EndOfStack`, and
        // `MaxFrames` means a next frame existed and was not taken.
        let at_cap = frames.len() + 1 == max;
        let step = lookup.and_then(|lookup| step(memory, &current, how, pc, rsp, lookup));
        let step = step.and_then(|(next, next_how)| {
            check_progress(rsp, &next, options.stack).map(|()| (next, next_how))
        });
        let next = match step {
            Ok(next) => Some(next),
            Err(WalkStop::EndOfStack) => {
                frame.stop = Some(WalkStop::EndOfStack);
                None
            }
            Err(stop) if options.scan => match scan(memory, modules, &current, rsp, options) {
                Some(next) => Some((next, FrameKind::ScannedReturnAddress)),
                None => {
                    frame.stop = Some(WalkStop::ScanFoundNothing {
                        after: Box::new(stop),
                    });
                    None
                }
            },
            Err(stop) => {
                frame.stop = Some(stop);
                None
            }
        };
        match next {
            Some(_) if at_cap => {
                frame.stop = Some(WalkStop::MaxFrames { max });
                frames.push(frame);
                return Ok(frames);
            }
            Some((next, next_how)) => {
                frames.push(frame);
                current = next;
                how = next_how;
            }
            None => {
                frames.push(frame);
                return Ok(frames);
            }
        }
    }
}

/// Index of RBP/EBP in [`ThreadContext::gpr`].
const GPR_RBP: usize = 5;

/// The x86 walk: the validated `EBP` chain (see the module docs).
fn walk_x86(
    memory: &dyn MemoryTrait,
    modules: &dyn Fn(u64) -> Option<ModuleHit>,
    context: &ThreadContext,
    options: &CallStackOptions,
) -> Vec<Frame> {
    let max = options.max_frames.min(MAX_CALL_STACK_FRAMES);
    let mut frames = Vec::new();
    if max == 0 {
        return frames;
    }
    let mut current = context.clone();
    let mut how = FrameKind::Context;
    // Where the frame's ESP is exact, and the instruction it is exact at:
    // the thread's PC and ESP; for a frame below, the call site before its
    // return address and the ESP just before that call (the slot the return
    // address was read from, plus 4), which holds below a chain frame too:
    // the call site's ESP does not depend on what the callee's `ret N`
    // pops. Below a chain frame it is as exact as the chain. The third
    // part is EBP when it is exact too (the context's, or one read back
    // from the slot the code says it was saved to).
    let mut heights = crate::stack_height::HeightAnalysis::new(memory);
    let mut exact: Option<(u32, u32, Option<u32>)> = u32::try_from(context.rip)
        .ok()
        .zip(u32::try_from(context.gpr[GPR_RSP]).ok())
        .map(|(point, esp)| (point, esp, u32::try_from(context.gpr[GPR_RBP]).ok()));
    loop {
        let pc = current.rip;
        let esp = current.gpr[GPR_RSP];
        let mut frame = Frame {
            rip: pc,
            rsp: esp,
            module: modules(pc),
            function: None,
            how,
            stop: None,
        };
        let at_cap = frames.len() + 1 == max;
        // The thread's own context stopped on a `ret`: where it returns is
        // `[esp]`, by the instruction's definition, whatever the function
        // did with EBP. This is the frame a frameless system-call stub
        // (`ret 0xC` after the transition) would otherwise lose. Only the
        // context's registers are exact; a later frame's ESP is the chain's
        // estimate, so the rule is not applied there.
        let returning = if how == FrameKind::Context {
            return_at_pc(memory, &current)
        } else {
            None
        };
        let mut next_exact = None;
        let (step, step_how) = match returning {
            Some(Ok(next)) => {
                // The `ret` frame's return address is where its `call` put
                // it only when the function returns with exactly this
                // `ret N`: `__SEH_prolog4`, `_chkstk` and their kind move
                // their return address, and summarise as unknown.
                let popped = (next.gpr[GPR_RSP].wrapping_sub(esp + 4)) as u32;
                let ebp = u32::try_from(current.gpr[GPR_RBP]).ok();
                next_exact = below(memory, esp as u32, ebp).filter(|&(site, _, _)| {
                    crate::stack_height::call_before(memory, (next.rip) as u32)
                        .filter(|call| call.at == site)
                        .and_then(|call| call.target)
                        .is_some_and(|target| heights.callee(target).pops() == Some(popped))
                });
                (Ok(next), FrameKind::LeafReturn)
            }
            Some(Err(stop)) => (Err(stop), FrameKind::LeafReturn),
            None => match exact.and_then(|(point, at, ebp)| {
                height_step(
                    &mut heights,
                    memory,
                    modules,
                    &current,
                    point,
                    at,
                    ebp,
                    options.stack,
                )
            }) {
                Some((next, slot, ebp)) => {
                    next_exact = below(memory, slot, ebp);
                    (Ok(next), FrameKind::StackHeight)
                }
                None => {
                    let next = frame_pointer_step(memory, modules, &current, how, options.stack);
                    // The chain read the return address from `ebp + 4`: the
                    // caller's ESP at its call site is that slot plus 4,
                    // whatever the callee's `ret N` pops, and its EBP the
                    // word the chain read from `[ebp]`.
                    if let Ok(next) = &next {
                        next_exact = u32::try_from(next.gpr[GPR_RSP].wrapping_sub(4))
                            .ok()
                            .and_then(|slot| {
                                below(memory, slot, u32::try_from(next.gpr[GPR_RBP]).ok())
                            });
                    }
                    (next, FrameKind::FramePointerChain)
                }
            },
        };
        let step = step.and_then(|next| check_progress(esp, &next, options.stack).map(|()| next));
        let next = match step {
            Ok(next) => Some((next, step_how)),
            Err(WalkStop::EndOfStack) => {
                frame.stop = Some(WalkStop::EndOfStack);
                None
            }
            Err(stop) if options.scan => match scan(memory, modules, &current, esp, options) {
                Some(next) => Some((next, FrameKind::ScannedReturnAddress)),
                None => {
                    frame.stop = Some(WalkStop::ScanFoundNothing {
                        after: Box::new(stop),
                    });
                    None
                }
            },
            Err(stop) => {
                frame.stop = Some(stop);
                None
            }
        };
        match next {
            Some(_) if at_cap => {
                frame.stop = Some(WalkStop::MaxFrames { max });
                frames.push(frame);
                return frames;
            }
            Some((next, next_how)) => {
                frames.push(frame);
                current = next;
                exact = if matches!(
                    next_how,
                    FrameKind::LeafReturn | FrameKind::StackHeight | FrameKind::FramePointerChain
                ) {
                    next_exact
                } else {
                    None
                };
                how = next_how;
            }
            None => {
                frames.push(frame);
                return frames;
            }
        }
    }
}

/// The exact point of the frame whose return address was read from
/// `slot`: the call instruction before it, and the ESP just before that
/// call (`slot + 4`). `None` when no call ends at the return address.
fn below(memory: &dyn MemoryTrait, slot: u32, ebp: Option<u32>) -> Option<(u32, u32, Option<u32>)> {
    let return_address = memory.read_u32(u64::from(slot)).ok()?;
    let site = crate::stack_height::call_before(memory, return_address)?;
    Some((site.at, slot.checked_add(4)?, ebp))
}

/// Tier 2: the caller of a frame whose ESP is exact at `point`, computed
/// from the code (see [`FrameKind::StackHeight`]). Each slot from `esp`
/// up is a candidate when it holds a return address in a module right
/// after a `call` whose target the bytes give; it is the caller only when
/// the code from that target to `point` puts the return address exactly
/// there: ESP's height above `esp`, or, where ESP's height is not known
/// (a frame built by `__SEH_prolog4`, an `_alloca`), EBP's height above
/// `ebp` when EBP is exact and every path makes it the frame pointer.
/// Returns the caller, the slot, and the caller's EBP when it is exact:
/// the frame's own when the paths leave it untouched, the saved entry
/// value when the code says where it is. Otherwise the caller's EBP is
/// zero: the frame's own EBP is not the caller's once the function wrote
/// it, so the chain below refuses it by name rather than following a
/// guess.
#[allow(clippy::too_many_arguments)]
fn height_step(
    analysis: &mut crate::stack_height::HeightAnalysis<'_>,
    memory: &dyn MemoryTrait,
    modules: &dyn Fn(u64) -> Option<ModuleHit>,
    current: &ThreadContext,
    point: u32,
    esp: u32,
    ebp: Option<u32>,
    stack: Option<(u64, u64)>,
) -> Option<(ThreadContext, u32, Option<u32>)> {
    // Each way gets its own slice of the walk's budget: a scan that proves
    // nothing must not spend what the frames below need.
    analysis
        .with_slice(|analysis| {
            entry_height_step(analysis, memory, modules, current, point, esp, ebp, stack)
        })
        .or_else(|| {
            analysis.with_slice(|analysis| {
                forward_step(analysis, memory, modules, current, point, esp, ebp, stack)
            })
        })
}

/// The caller's EBP when the code does not say it but the frame's exact
/// EBP sits right below the return slot: `[ebp]` is then the saved one, as
/// the chain reads it. A guess the chain would make, so it is shown in the
/// frame and never passed on as exact.
fn frame_pointer_word(memory: &dyn MemoryTrait, ebp: Option<u32>, slot: u32) -> Option<u32> {
    let ebp = ebp.filter(|&ebp| ebp.checked_add(4) == Some(slot))?;
    memory.read_u32(u64::from(ebp)).ok()
}

/// Tier 2 without the function's entry: every path from `point` decoded
/// forward to its `ret`s; when they all read the return address from one
/// slot (ESP's offset from `esp`, or EBP's from `ebp` after `mov esp, ebp`)
/// that holds a return address in a module right after a `call`, that is
/// the caller. This is what finds a frameless function reached through a
/// call the bytes do not resolve (a virtual call, a callback), whose entry
/// the slot scan cannot name. The caller's EBP is what the paths restore,
/// read from the stack where they pop it, when they agree.
#[allow(clippy::too_many_arguments)]
fn forward_step(
    analysis: &mut crate::stack_height::HeightAnalysis<'_>,
    memory: &dyn MemoryTrait,
    modules: &dyn Fn(u64) -> Option<ModuleHit>,
    current: &ThreadContext,
    point: u32,
    esp: u32,
    ebp: Option<u32>,
    stack: Option<(u64, u64)>,
) -> Option<(ThreadContext, u32, Option<u32>)> {
    use crate::stack_height::{Ebp, ReturnEsp};
    let read = |address: i64| {
        u32::try_from(address)
            .ok()
            .and_then(|a| memory.read_u32(u64::from(a)).ok())
    };
    let mut answer: Option<(i64, Option<u32>)> = None;
    for at in analysis.returns_from(point)? {
        let slot = match at.esp {
            ReturnEsp::BelowPointEsp(h) => i64::from(esp) - h,
            ReturnEsp::AbovePointEbp(o) => i64::from(ebp?) + o,
            ReturnEsp::Unknown => return None,
        };
        let caller_ebp = match at.ebp {
            Ebp::Entry => ebp,
            Ebp::Height(h) => u32::try_from(i64::from(esp) - h).ok(),
            Ebp::CallersSaved => ebp.and_then(|ebp| read(i64::from(ebp))),
            // A word popped from above `esp` is one the dump holds; one
            // below it is pushed after the point, and the dump's copy is
            // stale.
            Ebp::Word(h) if h <= 0 => read(i64::from(esp) - h),
            Ebp::Word(_) => None,
            Ebp::Unknown => None,
        };
        answer = match answer {
            None => Some((slot, caller_ebp)),
            Some((known, _)) if known != slot => return None,
            Some((known, known_ebp)) => Some((
                known,
                if known_ebp == caller_ebp {
                    known_ebp
                } else {
                    None
                },
            )),
        };
    }
    let (slot, caller_ebp) = answer?;
    let slot = u32::try_from(slot).ok().filter(|&slot| slot >= esp)?;
    if let Some((low, high)) = stack
        && !(low <= u64::from(slot) && u64::from(slot) + 4 <= high)
    {
        return None;
    }
    let value = memory.read_u32(u64::from(slot)).ok()?;
    if value == 0 || modules(u64::from(value)).is_none() {
        return None;
    }
    // When the call names the function it reached, the code must not show
    // that function to be a frame helper: a helper that
    // moved its return address (`__SEH_prolog4` re-pushes it, `_chkstk`
    // returns below it) reads its `ret` from a copy, not from the slot the
    // caller's `call` wrote, so the slot proves nothing about the caller's
    // ESP. A call through a register names none; helpers are called
    // directly.
    // Fail closed: a callee the code shows nothing about (decoded without
    // an answer, or cut by the budget) is not taken as ordinary either.
    let site = crate::stack_height::call_before(memory, value)?;
    if let Some(target) = site.target {
        match analysis.callee_within_budget(target) {
            None | Some(crate::stack_height::Callee::Opaque) => return None,
            Some(callee) if callee.is_frame_helper() => return None,
            Some(_) => {}
        }
    }
    let mut next = current.clone();
    next.rip = u64::from(value);
    next.gpr[GPR_RSP] = u64::from(slot) + 4;
    // The chain's `[ebp]` when the code does not say: shown, never exact.
    next.gpr[GPR_RBP] = caller_ebp
        .or_else(|| frame_pointer_word(memory, ebp, slot))
        .map_or(0, u64::from);
    Some((next, slot, caller_ebp))
}

#[allow(clippy::too_many_arguments)]
fn entry_height_step(
    analysis: &mut crate::stack_height::HeightAnalysis<'_>,
    memory: &dyn MemoryTrait,
    modules: &dyn Fn(u64) -> Option<ModuleHit>,
    current: &ThreadContext,
    point: u32,
    esp: u32,
    ebp: Option<u32>,
    stack: Option<(u64, u64)>,
) -> Option<(ThreadContext, u32, Option<u32>)> {
    use crate::stack_height::{Ebp, call_before};
    for index in 0..MAX_SCAN_SLOTS as u32 {
        let slot = esp.checked_add(index.checked_mul(4)?)?;
        if let Some((_, high)) = stack
            && u64::from(slot) + 4 > high
        {
            return None;
        }
        let Ok(value) = memory.read_u32(u64::from(slot)) else {
            return None;
        };
        if value == 0 || modules(u64::from(value)).is_none() {
            continue;
        }
        let Some(target) = call_before(memory, value).and_then(|site| site.target) else {
            continue;
        };
        // A stale return address's function is passed over on control flow
        // alone, before any callee of it is summarised.
        if !analysis.reaches(target, point) {
            continue;
        }
        // Each function is decoded once per walk; the analysis keeps it.
        let Some(at) = analysis.height_at(target, point) else {
            continue;
        };
        let proven = match (at.height, at.ebp, ebp) {
            (Some(height), _, _) => esp.checked_add(height) == Some(slot),
            // EBP can sit above the entry's ESP (`__SEH_prolog4` points it
            // into its caller's frame): the height is then negative.
            (None, Ebp::Height(height), Some(ebp)) => i64::from(ebp) + height == i64::from(slot),
            _ => false,
        };
        if !proven {
            continue;
        }
        let caller_ebp = match (at.ebp, at.entry_ebp_saved_at) {
            (Ebp::Entry, _) => ebp,
            (_, Some(saved)) => i64::from(slot)
                .checked_sub(saved + 4)
                .and_then(|a| u32::try_from(a).ok())
                .and_then(|a| memory.read_u32(u64::from(a)).ok()),
            _ => None,
        };
        let mut next = current.clone();
        next.rip = u64::from(value);
        next.gpr[GPR_RSP] = u64::from(slot) + 4;
        // The chain's `[ebp]` when the code does not say: shown, never exact.
        next.gpr[GPR_RBP] = caller_ebp
            .or_else(|| frame_pointer_word(memory, ebp, slot))
            .map_or(0, u64::from);
        return Some((next, slot, caller_ebp));
    }
    None
}

/// The caller of a context whose PC is at a 32-bit near `ret` (`ret`,
/// `ret imm16`, prefixed or not, as in `rep ret`): `[esp]` is the return
/// target and the caller's ESP is `esp + 4 + imm16`; EBP is untouched. The
/// target is taken as the caller only when it directly follows a `call`.
/// `None` when the PC is not at one (or its bytes cannot be read), when the
/// target follows no call, and for
/// the 16-bit-operand `ret` (`66 C3`), which pops two bytes and is not a
/// call's return; `Some(Err)` when it is one and `[esp]` cannot be read.
fn return_at_pc(
    memory: &dyn MemoryTrait,
    current: &ThreadContext,
) -> Option<std::result::Result<ThreadContext, WalkStop>> {
    // An instruction is at most 15 bytes; near the end of a mapping fewer
    // are readable, and a `ret` needs at most a few of them.
    let mut bytes = [0u8; 15];
    let length = [15usize, 8, 4, 3, 1]
        .into_iter()
        .find(|&n| memory.read(current.rip, &mut bytes[..n]).is_ok())?;
    let mut decoder = iced_x86::Decoder::with_ip(
        32,
        &bytes[..length],
        current.rip,
        iced_x86::DecoderOptions::NONE,
    );
    let instruction = decoder.decode();
    let popped = match instruction.code() {
        iced_x86::Code::Retnd => 0u64,
        iced_x86::Code::Retnd_imm16 => u64::from(instruction.immediate16()),
        _ => return None,
    };
    let esp = current.gpr[GPR_RSP];
    let return_address = match memory.read_u32(esp) {
        Ok(value) => u64::from(value),
        Err(_) => return Some(Err(WalkStop::ReturnAddressUnreadable { rsp: esp })),
    };
    // The `ret` proves where control goes, not that it goes back to a
    // caller: `push target; ret` is a jump, common in protected code. Only
    // a target right after a `call` is taken as the caller; any other is
    // left to the chain, which judges the frame by its own rules.
    if !follows_a_call(memory, return_address, true) {
        return None;
    }
    let mut next = current.clone();
    next.rip = return_address;
    next.gpr[GPR_RSP] = (esp + 4 + popped) & 0xFFFF_FFFF;
    Some(Ok(next))
}

/// One link of the `EBP` chain, every rule of the module docs checked.
fn frame_pointer_step(
    memory: &dyn MemoryTrait,
    modules: &dyn Fn(u64) -> Option<ModuleHit>,
    current: &ThreadContext,
    how: FrameKind,
    stack: Option<(u64, u64)>,
) -> std::result::Result<ThreadContext, WalkStop> {
    let ebp = current.gpr[GPR_RBP] & 0xFFFF_FFFF;
    let esp = current.gpr[GPR_RSP];
    let invalid = |reason: &str| WalkStop::FramePointerInvalid {
        ebp,
        reason: reason.to_string(),
    };
    // A zero EBP the chain itself saved is its end: the thread's first
    // frame (`RtlUserThreadStart`) starts the chain at zero. The context's
    // own EBP is another matter: in a frame compiled without a frame pointer
    // it is a scratch register, and zero one of its values, so there it is a
    // named stop, never the natural end.
    if ebp == 0 {
        return Err(if how == FrameKind::FramePointerChain {
            WalkStop::EndOfStack
        } else {
            // The context's own, or one a scanned frame carried over from
            // the frame above: neither is a value the chain saved.
            invalid(
                "EBP is zero and not one the chain saved; code without a frame pointer can hold zero there as data",
            )
        });
    }
    if !ebp.is_multiple_of(4) {
        return Err(invalid("it is not 4-aligned"));
    }
    if ebp < esp {
        return Err(invalid("it is below the frame's stack pointer"));
    }
    if let Some((low, high)) = stack
        && !(low <= ebp && ebp + 8 <= high)
    {
        return Err(invalid("its two slots are not on the thread's stack"));
    }
    let saved = memory
        .read_u32(ebp)
        .map_err(|_| WalkStop::ReturnAddressUnreadable { rsp: ebp })?;
    let return_address = memory
        .read_u32(ebp + 4)
        .map_err(|_| WalkStop::ReturnAddressUnreadable { rsp: ebp + 4 })?;
    let return_address = u64::from(return_address);
    if return_address == 0 {
        return Err(WalkStop::EndOfStack);
    }
    if modules(return_address).is_none() || !follows_a_call(memory, return_address, true) {
        return Err(WalkStop::NotAfterACall {
            address: return_address,
        });
    }
    let saved = u64::from(saved);
    if saved != 0 && saved <= ebp {
        return Err(WalkStop::FramePointerInvalid {
            ebp: saved,
            reason: "the saved EBP does not climb above the frame that saved it".to_string(),
        });
    }
    let mut next = current.clone();
    next.rip = return_address;
    next.gpr[GPR_RSP] = ebp + 8;
    next.gpr[GPR_RBP] = saved;
    Ok(next)
}

/// The host's lookup order: the module's `.pdata`, then the dynamic tables
/// for a pc in no module.
fn find_entry(
    memory: &dyn MemoryTrait,
    module: Option<&ModuleHit>,
    pc: u64,
    tables: &TableSource<'_>,
    dynamic: &[DynamicFunctionTable],
) -> std::result::Result<Lookup, WalkStop> {
    if let Some(module) = module {
        let table = tables(module.base).map_err(|reason| WalkStop::TableUnreadable {
            module_base: module.base,
            reason,
        })?;
        // A module is under 4 GiB; an offset that is not is in no entry.
        let Ok(rva) = u32::try_from(module.offset) else {
            return Ok(Lookup::Leaf);
        };
        let Some(entry) = lookup_runtime_function(&table, rva) else {
            return Ok(Lookup::Leaf);
        };
        let entry = resolve_indirect(memory, module.base, *entry).map_err(|error| {
            WalkStop::UnwindFailed {
                reason: format!("{error:#}"),
            }
        })?;
        return Ok(Lookup::Entry {
            image_base: module.base,
            entry,
        });
    }
    let Some(table) = dynamic
        .iter()
        .find(|table| table.min_address <= pc && pc < table.max_address)
    else {
        return Err(WalkStop::NoFunctionEntry);
    };
    let Some(rva) = pc
        .checked_sub(table.base_address)
        .and_then(|offset| u32::try_from(offset).ok())
    else {
        return Err(WalkStop::NoFunctionEntry);
    };
    // Linear, as the host scans a table registered unsorted.
    match table
        .entries
        .iter()
        .find(|entry| entry.begin <= rva && rva < entry.end)
    {
        Some(entry) => {
            let entry = resolve_indirect(memory, table.base_address, *entry).map_err(|error| {
                WalkStop::UnwindFailed {
                    reason: format!("{error:#}"),
                }
            })?;
            Ok(Lookup::Entry {
                image_base: table.base_address,
                entry,
            })
        }
        None => Ok(Lookup::Leaf),
    }
}

/// One frame up: the caller's context, or why not.
fn step(
    memory: &dyn MemoryTrait,
    current: &ThreadContext,
    how: FrameKind,
    pc: u64,
    rsp: u64,
    lookup: Lookup,
) -> std::result::Result<(ThreadContext, FrameKind), WalkStop> {
    match lookup {
        Lookup::Entry { image_base, entry } => {
            let traced =
                virtual_unwind_traced(memory, image_base, pc, &entry, current, HandlerType::None)
                    .map_err(|error| {
                    if how != FrameKind::Context
                        && let Some(dependency) =
                            error.downcast_ref::<crate::unwind::VolatileFrameDependency>()
                    {
                        return WalkStop::VolatileFrameRegister {
                            register: dependency.register,
                        };
                    }
                    WalkStop::UnwindFailed {
                        reason: format!("{error:#}"),
                    }
                })?;
            // Only the context handed in is the thread's own.
            if let (true, Some(register)) = (how != FrameKind::Context, traced.volatile_read) {
                return Err(WalkStop::VolatileFrameRegister { register });
            }
            Ok((traced.unwound.context, FrameKind::Unwound))
        }
        Lookup::Leaf => {
            let return_address = memory
                .read_u64(rsp)
                .map_err(|_| WalkStop::ReturnAddressUnreadable { rsp })?;
            let caller_rsp = rsp
                .checked_add(8)
                .ok_or(WalkStop::StackDidNotMoveUp { from: rsp, to: 0 })?;
            let mut next = current.clone();
            next.rip = return_address;
            next.gpr[GPR_RSP] = caller_rsp;
            Ok((next, FrameKind::LeafReturn))
        }
    }
}

/// The checks every step passes before its frame is believed: a zero
/// return address is the end, the stack pointer moves up, and it stays on
/// the stack when the stack is known.
fn check_progress(
    rsp: u64,
    next: &ThreadContext,
    stack: Option<(u64, u64)>,
) -> std::result::Result<(), WalkStop> {
    if next.rip == 0 {
        return Err(WalkStop::EndOfStack);
    }
    let next_rsp = next.gpr[GPR_RSP];
    if next_rsp <= rsp {
        return Err(WalkStop::StackDidNotMoveUp {
            from: rsp,
            to: next_rsp,
        });
    }
    if let Some((low, high)) = stack
        && !(low <= next_rsp && next_rsp < high)
    {
        return Err(WalkStop::LeftTheStack {
            rsp: next_rsp,
            stack: (low, high),
        });
    }
    Ok(())
}

/// The opt-in scan: the first slot at or above `rsp` holding an address
/// inside a module whose preceding bytes decode to a `call` that ends
/// exactly there.
fn scan(
    memory: &dyn MemoryTrait,
    modules: &dyn Fn(u64) -> Option<ModuleHit>,
    current: &ThreadContext,
    rsp: u64,
    options: &CallStackOptions,
) -> Option<ThreadContext> {
    let x86 = current.architecture() == ProcessArchitecture::X86;
    let width: u64 = if x86 { 4 } else { 8 };
    for index in 0..MAX_SCAN_SLOTS as u64 {
        let slot = rsp.checked_add(index.checked_mul(width)?)?;
        if let Some((_, high)) = options.stack
            && slot >= high
        {
            return None;
        }
        let value = if x86 {
            memory.read_u32(slot).map(u64::from)
        } else {
            memory.read_u64(slot)
        };
        let Ok(value) = value else {
            return None;
        };
        if value == 0 || modules(value).is_none() || !follows_a_call(memory, value, x86) {
            continue;
        }
        let mut next = current.clone();
        next.rip = value;
        next.gpr[GPR_RSP] = slot.checked_add(width)?;
        return Some(next);
    }
    None
}

/// Whether the bytes before `address` decode to a `call` that ends exactly
/// at `address` — the lengths a call has on x64: `ff d0` (2), `ff 50 xx` /
/// `41 ff d3` (3), `ff 14 24` … (3–4), `e8 rel32` (5), `ff 15 disp32` (6),
/// `ff 94 24 disp32` (7); the same lengths at x86, decoded at bitness 32.
fn follows_a_call(memory: &dyn MemoryTrait, address: u64, x86: bool) -> bool {
    // Each length reads only its own bytes, so a call at the very start of
    // a mapped range is still seen.
    (2..=7u64).any(|length| {
        let Some(start) = address.checked_sub(length) else {
            return false;
        };
        let mut bytes = [0u8; 7];
        let bytes = &mut bytes[..length as usize];
        if memory.read(start, bytes).is_err() {
            return false;
        }
        let mut decoder = iced_x86::Decoder::with_ip(
            if x86 { 32 } else { 64 },
            bytes,
            start,
            iced_x86::DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        !instruction.is_invalid()
            && instruction.len() as u64 == length
            && instruction.mnemonic() == iced_x86::Mnemonic::Call
    })
}
