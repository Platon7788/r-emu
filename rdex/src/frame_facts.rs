//! What an x64 function's `UNWIND_INFO` proves about its frame, with its
//! `UNW_FLAG_CHAININFO` chain folded into one answer — task FACADE4, VectRE
//! request R19′.
//!
//! # The question, and the invariant
//!
//! VectRE's stage CS writes function summaries: which nonvolatile registers a
//! function saves, where, how much stack it takes, whether it has a frame
//! register, and which handler guards it. On x64 the `UNWIND_INFO` the
//! compiler wrote for the unwinder *states* all of that, and the unwinder is
//! held to the host's own `RtlVirtualUnwind` (`tests/virtual_unwind_host_oracle.rs`).
//! [`frame_facts`] reads the same bytes through the same reader
//! ([`read_unwind_info_typed`], the one `UWOP_*` decoder) and answers in the
//! unwinder's terms. **The invariant: for a program counter in the body of
//! the function — at or past its `SizeOfProlog` and every prologue code's
//! `CodeOffset` (a version-2 `UWOP_EPILOG` slot's `CodeOffset` is an
//! epilogue's size or distance and does not count), outside every
//! epilogue —
//! [`crate::unwind::virtual_unwind`] restores each register in
//! [`FrameFacts::saved_integers`] and [`FrameFacts::saved_xmm`] from the slot
//! stated here, and leaves `Rsp` at the entry's stack pointer plus eight**,
//! the slot offsets and the allocation being relative to the stack pointer
//! the function was entered with (the return address's slot). Both the
//! rdex unwinder and the host's are held to that in
//! `tests/frame_facts_host_oracle.rs`.
//!
//! # What the facts are, and are not (fix round 1, review I3)
//!
//! * **Relative to what.** Every slot, the establisher frame, a frame
//!   register's value and the allocation are bytes from the stack pointer
//!   the function was entered with — **except when [`FrameFacts::machine_frame`]
//!   is `Some`**: an interrupt or exception entry, whose return address is
//!   the CPU's. Then they are bytes from the stack pointer at its first
//!   instruction, the machine frame (and an error code) above it, and the
//!   unwinder takes `Rip` and `Rsp` out of that frame rather than popping
//!   a return address. A machine frame is answered only as the first code
//!   the prologue runs, and only one (`PE0330` otherwise).
//! * **The fixed frame.** [`FrameFacts::stack_allocation`] is what the
//!   prologue's codes allocate. A function with a frame register can move
//!   its stack pointer further in the body (`alloca`, a `_chkstk` of a size
//!   known only at run time); the unwinder does not care, because it
//!   rebuilds the stack pointer from the frame register, and neither do the
//!   facts: the body's stack pointer is the entry's minus this only when
//!   [`FrameFacts::frame`] is `None`.
//! * **What the unwinder honours, not what the code does.** Nothing here
//!   reads the prologue's instructions. The facts are the `UNWIND_INFO`'s
//!   statement, checked to be one the unwinder undoes as stated — on a
//!   compiler's output the two are the same, and that is what the System32
//!   comparison measures. A hostile image can state saves its code never
//!   makes, because the statement matters only to exception dispatch: **on
//!   an image that may be hostile, do not rank these facts above evidence
//!   from the code itself.**
//!
//! # The chain, folded
//!
//! A fragment (an entry whose info sets `UNW_FLAG_CHAININFO`) is a chunk of
//! its primary's function: when it runs, the primary's prologue has run to
//! completion, and then the fragment's own codes. So the codes are taken in
//! execution order — the primary's last-written code first, the entry's own
//! codes last — and every push and allocation moves the stack pointer from
//! the one the *primary* was entered with. [`FrameFacts::chain`] keeps every
//! link's info as read, the entry's first and the primary last, for a
//! consumer that renders `UNWIND_INFO` itself.
//!
//! Two of the unwinder's rules follow the chain the way the host does, and
//! the facts follow them: the **frame base** a `UWOP_SAVE_NONVOL` or
//! `UWOP_SAVE_XMM128` slot is relative to is the *entry's* establisher frame
//! (its own `FrameRegister`, or the stack pointer in the body when it has
//! none), for the primary's codes as for its own; and the **handler** is the
//! primary's.
//!
//! # What is answered, and what is refused
//!
//! * No `UNWIND_INFO` at all — an `UnwindInfoAddress` of zero — is
//!   [`FrameFactsError::NoUnwindInfo`], distinct from one the memory does
//!   not hold ([`FrameFactsError::Info`] with
//!   [`UnwindInfoError::Unreadable`]) and from one that is refused
//!   (the other [`UnwindInfoError`] variants, and this module's own).
//! * A **leaf function** has no `RUNTIME_FUNCTION` and so nothing to ask
//!   here: its frame is the return address at `[rsp]`, the caller's rule.
//!   An entry with no codes is a frame of the return address alone:
//!   nothing saved, an allocation of zero.
//! * A chained record whose primary the memory does not hold is
//!   [`FrameFactsError::Info`] at the primary's depth — never the
//!   fragment's facts alone, which would state a frame without the
//!   primary's pushes.
//! * Version-2 epilogues ([`Epilogs`]): `NotApplicable` for a version-1
//!   info, `None` for a version-2 info without `UWOP_EPILOG` codes, and the
//!   described regions otherwise, read by the unwinder's own walk.
//! * A frame register with no allocation (`push rbp; mov rbp, rsp`) is
//!   answered as it is: the register, its value eight below the entry's
//!   stack pointer, an allocation of eight.
//!
//! Every count here comes out of the guest: the chain is followed at most
//! [`MAX_CHAIN_DEPTH`] deep — the unwinder's own bound — and a link that
//! comes back to an info already passed is a cycle; every info holds at
//! most 255 codes. Nothing is reserved from a count the file declares.

use std::collections::BTreeSet;
use std::fmt;

use remu64::memory::MemoryTrait;

use crate::limits::MAX_CHAIN_DEPTH;
use crate::pe_exception::{
    HandlerKind, PeRuntimeFunction, RUNTIME_FUNCTION_INDIRECT, UNW_FLAG_EHANDLER,
    UNW_FLAG_UHANDLER, UnwindCode, UnwindInfo, UnwindInfoError, read_unwind_info_typed,
    resolve_handler_kind, resolve_indirect,
};
use crate::unwind::described_epilogues;

/// One link of a folded chain: the `RUNTIME_FUNCTION` and the info read for
/// it. The first link is the entry's own (after `RUNTIME_FUNCTION_INDIRECT`
/// is resolved), the last the primary.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    /// The entry, as the table (or the chained copy before it) spells it.
    pub entry: PeRuntimeFunction,
    /// Its `UNWIND_INFO`, decoded.
    pub info: UnwindInfo,
}

/// How a register was saved.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SaveHow {
    /// `UWOP_PUSH_NONVOL`: pushed.
    Push,
    /// `UWOP_SAVE_NONVOL[_FAR]` or `UWOP_SAVE_XMM128[_FAR]`: moved to the
    /// frame base plus `displacement` bytes.
    Move {
        /// Bytes above the establisher frame: the near forms' scaled
        /// operand (×8 for an integer register, ×16 for an XMM one) or the
        /// far forms' byte count, the same unit either way.
        displacement: u32,
    },
}

/// One saved register and its slot.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SavedRegister {
    /// The register in encoding order (`RAX` = 0 … `R15` = 15), or the XMM
    /// number.
    pub register: u8,
    /// The slot, in bytes from the stack pointer the function was entered
    /// with: `-8` is the first push's.
    pub slot: i64,
    /// Pushed or moved.
    pub how: SaveHow,
    /// The `CodeOffset` of the code: the prologue offset at which the save
    /// is complete, in its own link's function.
    pub code_offset: u8,
    /// Which link of [`FrameFacts::chain`] the code is in.
    pub link: usize,
}

/// The frame register, as the entry's info declares it and the chain sets it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameRegister {
    /// `FrameRegister`, in encoding order.
    pub register: u8,
    /// `16 * FrameOffset`, in bytes: the frame base is the register minus
    /// this.
    pub offset: u32,
    /// The register's value in the body, in bytes from the entry's stack
    /// pointer: the stack pointer at its `UWOP_SET_FPREG` plus `offset` of
    /// that code's info.
    pub value: i64,
    /// Which link's `UWOP_SET_FPREG` set it.
    pub link: usize,
}

/// A `UWOP_PUSH_MACHFRAME`: an interrupt or exception handler's entry. The
/// slots and the allocation are then relative to the stack pointer at its
/// first instruction, the machine frame (and an error code) above it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MachineFrame {
    /// Whether an error code sits below the return address.
    pub error_code: bool,
    /// Which link.
    pub link: usize,
}

/// The version-2 epilogues of the entry's own info.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Epilogs {
    /// A version-1 info: epilogues are recognised by their bytes, and the
    /// info describes none.
    NotApplicable,
    /// A version-2 info with no `UWOP_EPILOG` code: the host replays the
    /// prologue at every pc of it (measured, `rdex::unwind`).
    None,
    /// The regions the codes describe, as the unwinder walks them.
    Described {
        /// Every region's size in bytes.
        size: u32,
        /// Each region's first RVA, in the order the host tries them.
        starts: Vec<u32>,
    },
}

/// The handler of the primary's info.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Handler {
    /// The primary's `UNW_FLAG_EHANDLER` and `UNW_FLAG_UHANDLER` bits.
    pub flags: u8,
    /// `ExceptionHandler`.
    pub rva: u32,
    /// Where the language-specific data starts.
    pub language_data_rva: u32,
    /// What the handler is, by name through the caller's resolver
    /// ([`frame_facts_resolving`]) and by the shape of its code
    /// ([`crate::pe_exception::identify_handler_by_code`]); `None` when
    /// neither knows — an import thunk of `__C_specific_handler` with no
    /// resolver, say. A bare `/GS` cookie check is
    /// [`HandlerKind::GsHandlerCheck`], apart from every handler that also
    /// runs `__try` or C++ EH.
    pub kind: Option<HandlerKind>,
}

/// What an x64 function's `UNWIND_INFO` proves, its chain folded — see the
/// module doc for the invariant every field is held to.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameFacts {
    /// The entry as it was handed in.
    pub function: PeRuntimeFunction,
    /// The entry the info was read for: `function`, or the
    /// `RUNTIME_FUNCTION` its `RUNTIME_FUNCTION_INDIRECT` names.
    pub resolved: PeRuntimeFunction,
    /// Every link read, the entry's own first and the primary last; one link
    /// when nothing is chained.
    pub chain: Vec<ChainLink>,
    /// The entry's own `Version`: 1 or 2.
    pub version: u8,
    /// The entry's own `SizeOfProlog`.
    pub size_of_prolog: u8,
    /// Every integer register the chain saves, in execution order (the
    /// primary's first). A register saved twice is listed twice; the
    /// caller's value is in the first ([`FrameFacts::integer_slot`]).
    pub saved_integers: Vec<SavedRegister>,
    /// Every XMM register saved, likewise.
    pub saved_xmm: Vec<SavedRegister>,
    /// The frame register, when the entry's info declares one.
    pub frame: Option<FrameRegister>,
    /// `EstablisherFrame` in the body, in bytes from the entry's stack
    /// pointer: the frame register minus its offset, or the stack pointer in
    /// the body when there is none. The base the moved saves are relative
    /// to, and the frame a handler's scope table is matched against.
    pub establisher_frame: i64,
    /// The stack the prologue takes: eight per push plus every
    /// `UWOP_ALLOC_*`, over the whole chain: the fixed frame. Without a
    /// frame register the body's stack pointer is the entry's minus this;
    /// with one, the body may allocate more (`alloca`) and this does not
    /// count it (module doc, "What the facts are").
    pub stack_allocation: u64,
    /// A machine frame, when the chain pushes one.
    pub machine_frame: Option<MachineFrame>,
    /// The entry's version-2 epilogues.
    pub epilogs: Epilogs,
    /// The primary's handler, when its info has a handler flag.
    pub handler: Option<Handler>,
}

impl FrameFacts {
    /// The slot the caller's value of integer register `register` is
    /// restored from: its first save in execution order.
    pub fn integer_slot(&self, register: u8) -> Option<i64> {
        self.saved_integers
            .iter()
            .find(|saved| saved.register == register)
            .map(|saved| saved.slot)
    }

    /// The slot the caller's value of `xmm{register}` is restored from.
    pub fn xmm_slot(&self, register: u8) -> Option<i64> {
        self.saved_xmm
            .iter()
            .find(|saved| saved.register == register)
            .map(|saved| saved.slot)
    }

    /// The primary's entry: the last link's.
    pub fn primary(&self) -> &PeRuntimeFunction {
        &self
            .chain
            .last()
            .expect("frame facts carry at least the entry's own link")
            .entry
    }
}

/// Why [`frame_facts`] gave no answer. One variant per refusal, each with
/// its registry code ([`code`](Self::code)): the reader's own refusals
/// arrive as [`Info`](Self::Info) with theirs (`PE0310`..`PE0316`), the
/// door's are `PE0317`..`PE0325` and `PE0329`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameFactsError {
    /// `PE0317`: the entry's `UnwindInfoAddress` is zero (indirect bit
    /// aside): there is no `UNWIND_INFO`, which is neither one the memory
    /// does not hold nor one that is refused.
    NoUnwindInfo {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
    },
    /// `PE0318`: the entry carries `RUNTIME_FUNCTION_INDIRECT` and the
    /// `RUNTIME_FUNCTION` it names cannot be read, or carries the bit
    /// itself.
    IndirectUnresolved {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// Why.
        reason: String,
    },
    /// The `UNWIND_INFO` at `depth` (0 is the entry's own) was refused by
    /// the reader; its code is the reader's.
    Info {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The link: 0 the entry's own, the last the primary.
        depth: usize,
        /// The `RUNTIME_FUNCTION` whose info it is.
        entry: PeRuntimeFunction,
        /// The reader's refusal.
        error: UnwindInfoError,
    },
    /// `PE0319`: a chained parent carries `RUNTIME_FUNCTION_INDIRECT`; the
    /// unwinder refuses it (what the host does with one is unmeasured).
    ChainedIndirect {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The depth of the link that names it.
        depth: usize,
        /// The parent as the chained copy spells it.
        parent: PeRuntimeFunction,
    },
    /// `PE0320`: the chain names an `UNWIND_INFO` it already passed.
    ChainCycle {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The depth at which it came back.
        depth: usize,
        /// The parent named again.
        repeated: PeRuntimeFunction,
    },
    /// `PE0321`: the chain is longer than [`MAX_CHAIN_DEPTH`] links past the
    /// entry.
    ChainTooDeep {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// [`MAX_CHAIN_DEPTH`].
        max: usize,
    },
    /// `PE0322`: op 6 in a version-1 info. Version 2 made op 6
    /// `UWOP_EPILOG`; in version 1 it is the `UWOP_SAVE_XMM` of old
    /// documentation, and the host replays it as nothing (measured,
    /// `rdex::unwind`) — so what it saved, if anything, is not stated.
    EpilogInVersion1 {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The link.
        depth: usize,
    },
    /// `PE0323`: `UWOP_SET_FPREG` in an info whose `FrameRegister` is zero,
    /// a hand-written `.setframe rax, 0` (14 functions each of `quartz.dll`
    /// and `mfperfhelper.dll`). [`virtual_unwind`](crate::unwind::virtual_unwind)
    /// unwinds such a frame as the host does, `Rsp` from `Rax`, but there
    /// are no facts to state: the establisher frame stays the body's `Rsp`,
    /// these functions move it, and the saves read off it, so a slot is no
    /// fixed distance from the entry (measured,
    /// `tests/frame_facts_host_oracle.rs`).
    SetFpregWithoutFrameRegister {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The link.
        depth: usize,
    },
    /// `PE0324`: the entry's info declares a frame register that no
    /// `UWOP_SET_FPREG` of the chain sets: in the body its value is the
    /// caller's, and the frame base the saves are relative to is unknown.
    FrameRegisterNeverSet {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The register.
        register: u8,
    },
    /// `PE0329`: the codes read forward state one frame and, undone in the
    /// unwinder's order from the body, another — no compiler's prologue,
    /// but a hostile one can (two `UWOP_SET_FPREG`s around a push of the
    /// frame register; allocations the undoing does not bring back to the
    /// entry's stack pointer). The stack pointer as an operand is
    /// [`StackPointerOperand`](Self::StackPointerOperand), refused before
    /// this check.
    Inconsistent {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// Where the two readings part.
        reason: String,
    },
    /// `PE0330`: a `UWOP_PUSH_MACHFRAME` that is not the first code the
    /// prologue runs (the primary's last code in the file), or a second
    /// one. The unwinder takes the stack pointer out of the frame, and
    /// every code it undoes after that is read from there, not from the
    /// entry's stack pointer the facts are relative to (fix round 1, review
    /// I1).
    MachineFrameMisplaced {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The link of the (first) machine frame.
        depth: usize,
        /// Which of the two.
        reason: String,
    },
    /// `PE0331`: the stack pointer as a frame operand — pushed, saved, or
    /// named the frame register. No compiler emits one; with one, where
    /// register 4 is restored from and where the frame puts the stack
    /// pointer are two answers (fix round 1, review I2).
    StackPointerOperand {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The link.
        depth: usize,
        /// What the info does with it.
        what: &'static str,
    },
    /// `PE0325`: the entry's version-2 `UWOP_EPILOG` puts an epilogue past
    /// the function's beginning, or the function ends before it begins.
    EpilogOutsideFunction {
        /// The module's base.
        base: u64,
        /// The entry.
        function: PeRuntimeFunction,
        /// The unwinder's sentence.
        reason: String,
    },
}

impl FrameFactsError {
    /// The registry code (`crate::diagnostics`): the reader's for
    /// [`Info`](Self::Info), `PE0317`..`PE0325` and `PE0329`..`PE0331` for
    /// the rest.
    pub fn code(&self) -> &'static str {
        use crate::diagnostics as codes;
        match self {
            FrameFactsError::NoUnwindInfo { .. } => codes::FRAME_FACTS_NO_UNWIND_INFO,
            FrameFactsError::IndirectUnresolved { .. } => codes::FRAME_FACTS_INDIRECT_UNRESOLVED,
            FrameFactsError::Info { error, .. } => error.code(),
            FrameFactsError::ChainedIndirect { .. } => codes::FRAME_FACTS_CHAINED_INDIRECT,
            FrameFactsError::ChainCycle { .. } => codes::FRAME_FACTS_CHAIN_CYCLE,
            FrameFactsError::ChainTooDeep { .. } => codes::FRAME_FACTS_CHAIN_TOO_DEEP,
            FrameFactsError::EpilogInVersion1 { .. } => codes::FRAME_FACTS_EPILOG_IN_VERSION_1,
            FrameFactsError::SetFpregWithoutFrameRegister { .. } => {
                codes::FRAME_FACTS_SET_FPREG_WITHOUT_FRAME_REGISTER
            }
            FrameFactsError::FrameRegisterNeverSet { .. } => {
                codes::FRAME_FACTS_FRAME_REGISTER_NEVER_SET
            }
            FrameFactsError::EpilogOutsideFunction { .. } => {
                codes::FRAME_FACTS_EPILOG_OUTSIDE_FUNCTION
            }
            FrameFactsError::Inconsistent { .. } => codes::FRAME_FACTS_INCONSISTENT,
            FrameFactsError::MachineFrameMisplaced { .. } => {
                codes::FRAME_FACTS_MACHINE_FRAME_MISPLACED
            }
            FrameFactsError::StackPointerOperand { .. } => codes::FRAME_FACTS_STACK_POINTER_OPERAND,
        }
    }
}

/// A `RUNTIME_FUNCTION`'s three RVAs, for a sentence.
fn describe(entry: &PeRuntimeFunction) -> String {
    format!(
        "(begin {:#x}, end {:#x}, unwind_info {:#x})",
        entry.begin, entry.end, entry.unwind_info
    )
}

impl fmt::Display for FrameFactsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use FrameFactsError as E;
        match self {
            E::NoUnwindInfo { base, function } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x} has no UNWIND_INFO: its UnwindInfoAddress is zero",
                describe(function)
            ),
            E::IndirectUnresolved {
                base,
                function,
                reason,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x} carries RUNTIME_FUNCTION_INDIRECT and the entry it names does not resolve: {reason}",
                describe(function)
            ),
            E::Info {
                base,
                function,
                depth,
                entry,
                error,
            } => write!(
                f,
                "frame facts of RUNTIME_FUNCTION {} of the module at {base:#x}: the UNWIND_INFO of {} at chain depth {depth}: {error}",
                describe(function),
                describe(entry)
            ),
            E::ChainedIndirect {
                base,
                function,
                depth,
                parent,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x} chains at depth {depth} to {}, whose UnwindInfoAddress carries RUNTIME_FUNCTION_INDIRECT; the unwinder refuses such a chain, and what the host does with one has not been measured",
                describe(function),
                describe(parent)
            ),
            E::ChainCycle {
                base,
                function,
                depth,
                repeated,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}: its UNWIND_INFO chain comes back at depth {depth} to {}, an info it already passed, which is a loop, not a function",
                describe(function),
                describe(repeated)
            ),
            E::ChainTooDeep {
                base,
                function,
                max,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}: its UNWIND_INFO chain is more than {max} deep (MAX_CHAIN_DEPTH, the unwinder's own bound), which is a loop, not a function",
                describe(function)
            ),
            E::EpilogInVersion1 {
                base,
                function,
                depth,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}: the version-1 UNWIND_INFO at chain depth {depth} carries op 6, which is UWOP_EPILOG only in version 2; in version 1 it is the retired UWOP_SAVE_XMM and the host replays it as nothing, so what the function saved is not stated",
                describe(function)
            ),
            E::SetFpregWithoutFrameRegister {
                base,
                function,
                depth,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}: the UNWIND_INFO at chain depth {depth} carries UWOP_SET_FPREG but declares no frame register (FrameRegister is 0)",
                describe(function)
            ),
            E::FrameRegisterNeverSet {
                base,
                function,
                register,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}: its UNWIND_INFO declares frame register {register}, which no UWOP_SET_FPREG of its chain sets, so the frame base its saves are relative to is the caller's register",
                describe(function)
            ),
            E::EpilogOutsideFunction {
                base,
                function,
                reason,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}: {reason}",
                describe(function)
            ),
            E::Inconsistent {
                base,
                function,
                reason,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}: its UNWIND_INFO states two frames: {reason}",
                describe(function)
            ),
            E::MachineFrameMisplaced {
                base,
                function,
                depth,
                reason,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}, chain depth {depth}: {reason}, so the codes undone after it are read from the frame's stack pointer, not the entry's",
                describe(function)
            ),
            E::StackPointerOperand {
                base,
                function,
                depth,
                what,
            } => write!(
                f,
                "RUNTIME_FUNCTION {} of the module at {base:#x}: the UNWIND_INFO at chain depth {depth} {what}, which no compiler emits and which makes register 4's slot and the frame's stack pointer two answers",
                describe(function)
            ),
        }
    }
}

impl std::error::Error for FrameFactsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FrameFactsError::Info { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// The frame facts of `function` in the module mapped at `base`, its chain
/// folded — see the module doc. The handler's kind is the one its code's
/// shape identifies ([`crate::pe_exception::identify_handler_by_code`]);
/// [`frame_facts_resolving`] also asks a name resolver.
pub fn frame_facts(
    memory: &dyn MemoryTrait,
    base: u64,
    function: &PeRuntimeFunction,
) -> Result<FrameFacts, FrameFactsError> {
    frame_facts_resolving(memory, base, function, &|_| None)
}

/// [`frame_facts`] with the handler's kind asked of `handler_names` first,
/// by address ([`resolve_handler_kind`]): an import thunk's import, an
/// export, a PDB symbol — what a code shape cannot tell.
pub fn frame_facts_resolving(
    memory: &dyn MemoryTrait,
    base: u64,
    function: &PeRuntimeFunction,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Result<FrameFacts, FrameFactsError> {
    let entry = *function;
    if entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT == 0 {
        return Err(FrameFactsError::NoUnwindInfo {
            base,
            function: entry,
        });
    }
    let resolved = if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
        let target = resolve_indirect(memory, base, entry).map_err(|error| {
            FrameFactsError::IndirectUnresolved {
                base,
                function: entry,
                reason: format!("{error:#}"),
            }
        })?;
        if target.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            return Err(FrameFactsError::IndirectUnresolved {
                base,
                function: entry,
                reason: format!(
                    "it names {}, which carries RUNTIME_FUNCTION_INDIRECT again; RtlLookupFunctionEntry follows one indirection",
                    describe(&target)
                ),
            });
        }
        if target.unwind_info == 0 {
            return Err(FrameFactsError::NoUnwindInfo {
                base,
                function: entry,
            });
        }
        target
    } else {
        entry
    };

    let chain = read_chain(memory, base, entry, resolved)?;
    let machine_frames: Vec<(usize, usize)> = chain
        .iter()
        .enumerate()
        .flat_map(|(depth, link)| {
            link.info
                .codes
                .iter()
                .enumerate()
                .filter(|(_, code)| matches!(code, UnwindCode::PushMachframe { .. }))
                .map(move |(index, _)| (depth, index))
        })
        .collect();
    if let Some(&(depth, index)) = machine_frames.first() {
        // The first code the primary runs is its last in the file, epilogue
        // descriptors aside: a machine frame anywhere else has codes run
        // before it, which the unwinder then reads from the frame's stack
        // pointer, not the entry's (fix round 1, review I1).
        let primary = chain.len() - 1;
        let first_run = chain[primary]
            .info
            .codes
            .iter()
            .rposition(|code| !matches!(code, UnwindCode::Epilog { .. }));
        let reason = if machine_frames.len() > 1 {
            Some(format!(
                "{} UWOP_PUSH_MACHFRAME codes; a function is entered by at most one machine frame",
                machine_frames.len()
            ))
        } else if depth != primary || Some(index) != first_run {
            Some(
                "its UWOP_PUSH_MACHFRAME is not the first code the prologue runs (the primary's last code in the file)"
                    .to_string(),
            )
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(FrameFactsError::MachineFrameMisplaced {
                base,
                function: entry,
                depth,
                reason,
            });
        }
    }
    for (depth, link) in chain.iter().enumerate() {
        // The stack pointer as a frame operand (fix round 1, review I2): no
        // compiler emits one, and each makes "where register 4 is restored
        // from" and "where the frame puts the stack pointer" two answers.
        let stack_pointer = |what: &'static str| FrameFactsError::StackPointerOperand {
            base,
            function: entry,
            depth,
            what,
        };
        if matches!(link.info.frame_register, Some((4, _))) {
            return Err(stack_pointer("names rsp its frame register"));
        }
        for code in &link.info.codes {
            match code {
                UnwindCode::PushNonvol { reg: 4, .. } => {
                    return Err(stack_pointer("pushes rsp (UWOP_PUSH_NONVOL of register 4)"));
                }
                UnwindCode::SaveNonvol { reg: 4, .. } => {
                    return Err(stack_pointer("saves rsp (UWOP_SAVE_NONVOL of register 4)"));
                }
                UnwindCode::Epilog { .. } if link.info.version == 1 => {
                    return Err(FrameFactsError::EpilogInVersion1 {
                        base,
                        function: entry,
                        depth,
                    });
                }
                UnwindCode::SetFpreg { .. } if link.info.frame_register.is_none() => {
                    return Err(FrameFactsError::SetFpregWithoutFrameRegister {
                        base,
                        function: entry,
                        depth,
                    });
                }
                _ => {}
            }
        }
    }

    // The codes in execution order: the primary's first, each info's codes
    // from the last in the file (the first instruction) to the first.
    let mut rsp = 0i64;
    // Every save in execution order; a move's slot is placed once the
    // establisher frame is known.
    let mut saves: Vec<Save> = Vec::new();
    let mut frame_set: Vec<(u8, i64, usize)> = Vec::new();
    let mut machine_frame = None;
    for (link_index, link) in chain.iter().enumerate().rev() {
        for code in link.info.codes.iter().rev() {
            match *code {
                UnwindCode::PushNonvol { offset, reg } => {
                    rsp -= 8;
                    saves.push(Save {
                        register: reg,
                        pushed_at: Some(rsp),
                        displacement: 0,
                        code_offset: offset,
                        link: link_index,
                        xmm: false,
                    });
                }
                UnwindCode::AllocLarge { size, .. } | UnwindCode::AllocSmall { size, .. } => {
                    rsp -= i64::from(size);
                }
                UnwindCode::SetFpreg { .. } => {
                    let (register, frame_offset) = link
                        .info
                        .frame_register
                        .expect("SET_FPREG without a frame register was refused above");
                    frame_set.push((register, rsp + 16 * i64::from(frame_offset), link_index));
                }
                UnwindCode::SaveNonvol { offset, reg, disp } => saves.push(Save {
                    register: reg,
                    pushed_at: None,
                    displacement: disp,
                    code_offset: offset,
                    link: link_index,
                    xmm: false,
                }),
                UnwindCode::SaveXmm128 { offset, reg, disp } => saves.push(Save {
                    register: reg,
                    pushed_at: None,
                    displacement: disp,
                    code_offset: offset,
                    link: link_index,
                    xmm: true,
                }),
                UnwindCode::PushMachframe { error_code, .. } => {
                    machine_frame.get_or_insert(MachineFrame {
                        error_code,
                        link: link_index,
                    });
                }
                UnwindCode::Epilog { .. } => {}
            }
        }
    }

    // The establisher frame in the body, by the entry's own info (the
    // unwinder's rule, `rdex::unwind`, step 1): its frame register minus
    // its offset, set by the last SET_FPREG of the chain that names it.
    let own = &chain[0].info;
    let (frame, establisher_frame) = match own.frame_register {
        Some((register, frame_offset)) => {
            let Some(&(_, value, link)) =
                frame_set.iter().rev().find(|(set, _, _)| *set == register)
            else {
                return Err(FrameFactsError::FrameRegisterNeverSet {
                    base,
                    function: entry,
                    register,
                });
            };
            let offset = 16 * u32::from(frame_offset);
            (
                Some(FrameRegister {
                    register,
                    offset,
                    value,
                    link,
                }),
                value - i64::from(offset),
            )
        }
        None => (None, rsp),
    };

    let mut saved_integers = Vec::new();
    let mut saved_xmm = Vec::new();
    for save in saves {
        let (slot, how) = match save.pushed_at {
            Some(slot) => (slot, SaveHow::Push),
            None => (
                establisher_frame + i64::from(save.displacement),
                SaveHow::Move {
                    displacement: save.displacement,
                },
            ),
        };
        let saved = SavedRegister {
            register: save.register,
            slot,
            how,
            code_offset: save.code_offset,
            link: save.link,
        };
        if save.xmm {
            saved_xmm.push(saved);
        } else {
            saved_integers.push(saved);
        }
    }

    let epilogs = if own.version == 1 {
        Epilogs::NotApplicable
    } else {
        match described_epilogues(&resolved, own) {
            Err(reason) => {
                return Err(FrameFactsError::EpilogOutsideFunction {
                    base,
                    function: entry,
                    reason,
                });
            }
            Ok(None) => Epilogs::None,
            Ok(Some(regions)) => Epilogs::Described {
                size: regions.size,
                starts: regions
                    .starts
                    .iter()
                    .map(|start| resolved.begin.wrapping_add(*start))
                    .collect(),
            },
        }
    };

    let primary = &chain.last().expect("the chain holds the entry").info;
    let handler_flags = primary.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER);
    let handler = match (
        handler_flags,
        primary.handler_rva,
        primary.language_data_rva,
    ) {
        (flags, Some(rva), Some(language_data_rva)) if flags != 0 => Some(Handler {
            flags,
            rva,
            language_data_rva,
            kind: resolve_handler_kind(memory, base, rva, handler_names),
        }),
        _ => None,
    };

    let facts = FrameFacts {
        function: entry,
        resolved,
        version: own.version,
        size_of_prolog: own.size_of_prolog,
        saved_integers,
        saved_xmm,
        frame,
        establisher_frame,
        stack_allocation: rsp.unsigned_abs(),
        machine_frame,
        epilogs,
        handler,
        chain,
    };
    // The body value of every register a SET_FPREG sets: its last one in
    // execution order.
    let mut frame_values: Vec<(u8, i64)> = Vec::new();
    for &(register, value, _) in &frame_set {
        frame_values.retain(|(set, _)| *set != register);
        frame_values.push((register, value));
    }
    replay_agrees(&facts, &frame_values).map_err(|reason| FrameFactsError::Inconsistent {
        base,
        function: entry,
        reason,
    })?;
    Ok(facts)
}

/// A register's value during [`replay_agrees`]: the entry's stack pointer
/// plus a known offset, or anything else.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    At(i64),
    Other,
}

/// The facts, read forward from the prologue, against the unwinder's own
/// replay of the same codes, read backward from the body (`rdex::unwind`,
/// step 3): from the body's stack pointer and frame register, every code
/// undone in the unwinder's order must land the stack pointer on the
/// entry's and restore each register from the slot the facts name. A
/// prologue no compiler emits — two `UWOP_SET_FPREG`s with the frame
/// register pushed between them — can state two different frames this way;
/// that is refused, not answered with one of them (found by the
/// `frame_facts` fuzz target, task FACADE4). Every register a
/// `UWOP_SET_FPREG` of the chain sets starts at its body value (`frame_values`),
/// not only the entry's frame register: a fragment with no frame register of
/// its own runs with the one its primary set (fix round 1, review M1). A
/// machine frame, placed first in execution by the door's own check, is the
/// last code undone: the stack pointer is then the entry's, and the frame's
/// return address and stack pointer above it.
fn replay_agrees(facts: &FrameFacts, frame_values: &[(u8, i64)]) -> Result<(), String> {
    const RSP: usize = 4;
    let mut gpr = [Value::Other; 16];
    gpr[RSP] = Value::At(-(facts.stack_allocation as i64));
    for &(register, value) in frame_values {
        gpr[usize::from(register)] = Value::At(value);
    }
    if let Some(frame) = &facts.frame {
        gpr[usize::from(frame.register)] = Value::At(frame.value);
    }
    let mut integer: [Option<i64>; 16] = [None; 16];
    let mut xmm: [Option<i64>; 16] = [None; 16];
    let at = |value: Value, what: &str| match value {
        Value::At(offset) => Ok(offset),
        Value::Other => Err(format!(
            "replayed backward, {what} is not a known offset from the entry's stack pointer"
        )),
    };
    for (depth, link) in facts.chain.iter().enumerate() {
        for code in &link.info.codes {
            match *code {
                UnwindCode::PushNonvol { reg, .. } => {
                    let slot = at(gpr[RSP], "the stack pointer at a push")?;
                    integer[usize::from(reg)] = Some(slot);
                    gpr[usize::from(reg)] = Value::Other;
                    gpr[RSP] = Value::At(slot + 8);
                }
                UnwindCode::AllocLarge { size, .. } | UnwindCode::AllocSmall { size, .. } => {
                    gpr[RSP] = Value::At(
                        at(gpr[RSP], "the stack pointer at an allocation")? + i64::from(size),
                    );
                }
                UnwindCode::SetFpreg { .. } => {
                    let (register, offset) = link
                        .info
                        .frame_register
                        .expect("SET_FPREG without a frame register was refused");
                    let value = at(
                        gpr[usize::from(register)],
                        &format!("frame register {register} at the UWOP_SET_FPREG of link {depth}"),
                    )?;
                    gpr[RSP] = Value::At(value - 16 * i64::from(offset));
                }
                UnwindCode::SaveNonvol { reg, disp, .. } => {
                    integer[usize::from(reg)] = Some(facts.establisher_frame + i64::from(disp));
                    gpr[usize::from(reg)] = Value::Other;
                }
                UnwindCode::SaveXmm128 { reg, disp, .. } => {
                    xmm[usize::from(reg)] = Some(facts.establisher_frame + i64::from(disp));
                }
                UnwindCode::PushMachframe { .. } | UnwindCode::Epilog { .. } => {}
            }
        }
    }
    if gpr[RSP] != Value::At(0) {
        return Err(
            "replayed backward, the codes do not bring the stack pointer back to the entry's: the allocation they state forward is not the frame they undo".to_string(),
        );
    }
    for register in 0..16u8 {
        if usize::from(register) != RSP
            && integer[usize::from(register)] != facts.integer_slot(register)
        {
            return Err(format!(
                "replayed backward, register {register} is restored from {:?}, not from the slot {:?} its first save states",
                integer[usize::from(register)],
                facts.integer_slot(register)
            ));
        }
        if xmm[usize::from(register)] != facts.xmm_slot(register) {
            return Err(format!(
                "replayed backward, xmm{register} is restored from {:?}, not from the slot {:?} its first save states",
                xmm[usize::from(register)],
                facts.xmm_slot(register)
            ));
        }
    }
    Ok(())
}

/// One save as the walk meets it: a push's slot is known at once, a move's
/// once the establisher frame is.
struct Save {
    register: u8,
    pushed_at: Option<i64>,
    displacement: u32,
    code_offset: u8,
    link: usize,
    xmm: bool,
}

/// The chain from `resolved` to its primary, every link read once.
fn read_chain(
    memory: &dyn MemoryTrait,
    base: u64,
    function: PeRuntimeFunction,
    resolved: PeRuntimeFunction,
) -> Result<Vec<ChainLink>, FrameFactsError> {
    let mut chain: Vec<ChainLink> = Vec::new();
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    let mut current = resolved;
    loop {
        let depth = chain.len();
        seen.insert(current.unwind_info);
        let info = read_unwind_info_typed(memory, base, current.unwind_info).map_err(|error| {
            FrameFactsError::Info {
                base,
                function,
                depth,
                entry: current,
                error,
            }
        })?;
        let parent = info.chained;
        chain.push(ChainLink {
            entry: current,
            info,
        });
        let Some(parent) = parent else {
            return Ok(chain);
        };
        // A parent with no info has none, as an entry with none has none —
        // not the image's `MZ` read as a header (fix round 1, review M7).
        if parent.unwind_info & !RUNTIME_FUNCTION_INDIRECT == 0 {
            return Err(FrameFactsError::NoUnwindInfo { base, function });
        }
        if parent.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            return Err(FrameFactsError::ChainedIndirect {
                base,
                function,
                depth,
                parent,
            });
        }
        if seen.contains(&parent.unwind_info) {
            return Err(FrameFactsError::ChainCycle {
                base,
                function,
                depth: depth + 1,
                repeated: parent,
            });
        }
        if depth == MAX_CHAIN_DEPTH {
            return Err(FrameFactsError::ChainTooDeep {
                base,
                function,
                max: MAX_CHAIN_DEPTH,
            });
        }
        current = parent;
    }
}
