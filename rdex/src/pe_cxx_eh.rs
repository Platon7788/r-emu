//! MSVC C++ exception-handling data: the `FuncInfo` behind
//! `__CxxFrameHandler3` and the compressed `FuncInfo4` behind
//! `__CxxFrameHandler4` — wave 6, task 3 (VectRE item 10b; audit D2, D8).
//!
//! # Where the layouts come from
//!
//! Nothing here is inferred from a binary. The two formats are transcribed
//! from the CRT headers Microsoft ships with the compiler on this host,
//! `C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Tools\MSVC\14.52.36520\include\`
//! (`ehdata4_export.h` is byte-identical in 14.44.35207 and 14.51.36231;
//! `ehdata.h` differs between 14.44 and 14.52 only by the ARM64 SVE union
//! over `dispUwindHelp`, which does not change the x64 or x86 layout):
//!
//! * `ehdata.h` — `_s_FuncInfo`, `_s_UnwindMapEntry`, `_s_TryBlockMapEntry`,
//!   `_s_HandlerType`, `IptoStateMapEntry`; `ehdata_values.h` —
//!   `EH_MAGIC_NUMBER1..3`, `FI_*`, `HT_*`; `ehdata_forceinclude.h` —
//!   `_EH_RELATIVE_FUNCINFO` (1 on x64, 0 on x86) and `TypeDescriptor`.
//! * `ehdata4_export.h` — the on-disk comment block at its head,
//!   `FuncInfoHeader`, `HandlerTypeHeader`, `UnwindMapEntry4::Type`,
//!   `ReadUnsigned` with `s_negLengthTab`/`s_shiftTab`, `DecompFuncInfo`,
//!   `UWMap4::ReadEntry`, `TryBlockMap4::DecompTryBlock`,
//!   `HandlerMap4::DecompHandler`, `IPtoStateMap4::decompIP2State`,
//!   `SepIPtoStateMap4`. (The brief named an `ehdata4_forward.h`; no file
//!   of that name exists in any of the three toolsets on this host — the
//!   forward declarations live in `ehdata4.h`, which only includes the
//!   export header.)
//!
//! # `FuncInfo` (v3, `__CxxFrameHandler3`), as `ehdata.h` lays it out
//!
//! With `_EH_RELATIVE_FUNCINFO` (x64), ten 4-byte fields, image-relative:
//!
//! | offset | field | note |
//! |---|---|---|
//! | 0 | `magicNumber:29`, `bbtFlags:3` | `0x19930520` (1), `0x19930521` (2: `dispESTypeList` valid), `0x19930522` (3: `EHFlags` valid) |
//! | 4 | `maxState` | "highest state number plus one (thus number of entries in unwind map)" |
//! | 8 | `dispUnwindMap` | RVA of `UnwindMapEntry[maxState]`: `{ toState: i32, action: i32 RVA }`, 8 bytes each |
//! | 12 | `nTryBlocks` | |
//! | 16 | `dispTryBlockMap` | RVA of `TryBlockMapEntry[nTryBlocks]`: `{ tryLow, tryHigh, catchHigh, nCatches, dispHandlerArray }`, 20 bytes each |
//! | 20 | `nIPMapEntries` | |
//! | 24 | `dispIPtoStateMap` | RVA of `IptoStateMapEntry[n]`: `{ Ip: u32 RVA, State: i32 }`, 8 bytes each |
//! | 28 | `dispUwindHelp` | frame displacement, not read here |
//! | 32 | `dispESTypeList` | magic ≥ 2 |
//! | 36 | `EHFlags` | magic ≥ 3: `FI_EHS_FLAG 1`, `FI_DYNSTKALIGN_FLAG 2`, `FI_EHNOEXCEPT_FLAG 4` |
//!
//! `HandlerType` (x64): `{ adjectives: u32, dispType: i32 RVA, dispCatchObj:
//! i32, dispOfHandler: i32 RVA, dispFrame: i32 }`, 20 bytes.
//!
//! Without it (x86, [`Layout::X86Absolute`]): the same fields with absolute
//! pointers in place of RVAs and **no** `dispUwindHelp` — nine fields, 36
//! bytes; `HandlerType` is `{ adjectives, pType: ptr, dispCatchObj,
//! addressOfHandler: ptr }`, 16 bytes; the IP-to-state map does not exist
//! (`nIPMapEntries` is "NYI (reserved)") and is read only when non-zero.
//! Measured 2026-09-19 on `cxx_eh.cpp` built for x86 by `cl.exe` 14.51:
//! `22 05 93 19 | 02 00 00 00 | 18 50 00 10 | 01 00 00 00 | 3c 50 00 10 |
//! 00 00 00 00 | 00 00 00 00 | 00 00 00 00 | 01 00 00 00` — magic 3, two
//! states, a pointer at `0x10005018`, one try block, no IP map, `EHs`. On
//! x86 there is no `.pdata`: each function's `__ehhandler$` thunk does
//! `mov eax, <FuncInfo>` and jumps to `___CxxFrameHandler3` (the `FF 25`
//! import thunk), and the thunk is registered from the prologue. **x86 has
//! no `__CxxFrameHandler4`** (measured: the x86 build of the same source
//! names `___CxxFrameHandler3` alone).
//!
//! # `FuncInfo4` (v4, `__CxxFrameHandler4`), as `ehdata4_export.h` lays it out
//!
//! There is no magic number ("with FH4 there is no magic number before
//! FuncInfoHeader in the image"). The first byte is `FuncInfoHeader`:
//!
//! | bit | field |
//! |---|---|
//! | 0 | `isCatch` — this is a catch funclet's FuncInfo |
//! | 1 | `isSeparated` — the function has separated code segments |
//! | 2 | `BBT` — `bbtFlags` follows |
//! | 3 | `UnwindMap` — `dispUnwindMap` follows |
//! | 4 | `TryBlockMap` — `dispTryBlockMap` follows |
//! | 5 | `EHs` |
//! | 6 | `NoExcept` |
//! | 7 | `reserved` — "Have to be 0" |
//!
//! then, in this order and only when its bit says so: `bbtFlags` (varint),
//! `dispUnwindMap` (4 bytes), `dispTryBlockMap` (4 bytes),
//! `dispIPtoStateMap` (4 bytes, always — an `IPtoStateMap` or, under
//! `isSeparated`, a `SepIPtoStateMap`), `dispFrame` (varint, `isCatch`).
//!
//! The varint (`ReadUnsigned`, ".NET uint32_t integer compression scheme")
//! reads its length from the low four bits of the first byte: `xxx0` one
//! byte, value `b >> 1`; `xx01` two, `(b16 >> 2)`; `x011` three,
//! `(b24 >> 3)`; `0111` four, `(b32 >> 4)`; `1111` five, the next four
//! bytes verbatim. `ReadInt` is a plain little-endian `i32`.
//!
//! * `UWMap4`: `NumEntries` (varint), then per entry `nextOffset << 2 |
//!   type` (varint) and, for `DtorWithObj` (1) and `DtorWithPtrToObj` (2),
//!   `action` (4 bytes) + `object` (varint); for `RVA` (3), `action` (4
//!   bytes); for `NoUW` (0) nothing. **The target state is an offset, not a
//!   number**: `nextOffset` is the byte distance from the start of this
//!   entry back to the start of the entry it unwinds to; a distance that
//!   lands before the first entry is state `-1`. This reader walks the map
//!   once, records where each entry starts, and turns every offset into the
//!   state whose entry starts there — an offset that lands nowhere is a
//!   refusal by name, never a guessed state.
//! * `TryBlockMap4`: `NumEntries` (varint), then per entry `tryLow`,
//!   `tryHigh`, `catchHigh` (varints, **not** `+1` encoded — `compTryBlockMap`
//!   writes them raw) and `dispHandlerArray` (4 bytes).
//! * `HandlerMap4`: `NumEntries` (varint), then per entry a
//!   `HandlerTypeHeader` byte — bit 0 `adjectives`, 1 `dispType`, 2
//!   `dispCatchObj`, 3 `contIsRVA`, bits 4..5 `contAddr` (0 none, 1 one, 2
//!   two, 3 reserved) — then `adjectives` (varint), `dispType` (4 bytes),
//!   `dispCatchObj` (varint), each only when its bit says so, then
//!   `dispOfHandler` (4 bytes), then the continuation addresses: `contIsRVA`
//!   ? 4-byte RVAs : function-relative varints.
//! * `IPtoStateMap4`: `NumEntries` (varint), then per entry `Ip` (varint,
//!   function-relative **and** delta-encoded from the previous entry) and
//!   `State + 1` (varint — `-1` is stored as `0`). The function start comes
//!   from the `RUNTIME_FUNCTION` (`DecompFuncInfo`'s `functionStart`), which
//!   is why every v4 reader here takes `function_begin_rva`.
//! * `SepIPtoStateMap4`: `NumEntries` (varint), then per entry
//!   `addrStartRVA` (4 bytes) and `dispOfIPMap` (4 bytes) — one IP map per
//!   separated code segment, each relative to its own segment start. The
//!   brief called these "separated funclets with their own FuncInfo"; the
//!   header says segments with their own **IP map**, and that is what
//!   [`FuncInfo4::separated_segments`] holds.
//!
//! # What was measured (2026-09-19, `tests/pe_cxx_eh_host_oracle.rs`)
//!
//! `hierarchy.cpp` and `cxx_eh.cpp` compiled by this host's `cl.exe`
//! (14.51; `/EHsc` → `__CxxFrameHandler4`, `/d2FH4-` → `__CxxFrameHandler3`,
//! both still honoured by 14.44, 14.51 and 14.52), decoded function by
//! function and compared with the source, the PDB's `?catch$N@…` funclet
//! names and — the third reference — Microsoft's own decoder, `dumpbin
//! /unwindinfo`, whose printout of every FuncInfo in those DLLs is parsed
//! and held to this reader field for field. Then the shipped CRT images
//! (`vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140.dll`,
//! `ucrtbase.dll`), really loaded, under the four invariants the brief
//! names. Two things the host settled:
//!
//! * **`__GSHandlerCheck_EH`/`_EH4`'s data is the FuncInfo RVA and then
//!   the GS data** (`gshandlereh.cpp:78`, `gshandlereh4.cpp:50`:
//!   `(PULONG)HandlerData + 1`): `eh_catch_with_gs_buffer`'s handler data
//!   is `c4 4b 00 00 | 73 00 00 00` — the FuncInfo at `0x4bc4`, then cookie
//!   offset `0x70` with `EHandler | UHandler`. `gs_handler_data_of` reads
//!   at `+4`; this reader reads the first four bytes. Both are right.
//! * **A catch funclet has a FuncInfo of its own only when it has states
//!   of its own.** Under FH3 every catch funclet's `UNWIND_INFO` names the
//!   parent's FuncInfo again (so `hierarchy.dll` built with `/d2FH4-` shows
//!   13 `__CxxFrameHandler3` entries for 5 functions); under FH4 a plain
//!   catch funclet has no handler at all, and a catch with a `try` inside
//!   it (`eh_try_in_catch`) gets a FuncInfo with `isCatch` and a
//!   `dispFrame` (`0x38`, measured) whose IP map is relative to the
//!   **funclet's** own `RUNTIME_FUNCTION` begin.
//!
//! # Ceilings
//!
//! Every count read from the image is held to a named constant in
//! [`crate::limits`] before anything is allocated: [`MAX_CXX_EH_STATES`],
//! [`MAX_CXX_EH_TRY_BLOCKS`], [`MAX_CXX_EH_HANDLERS`],
//! [`MAX_CXX_EH_IP_ENTRIES`], [`MAX_CXX_EH_SEGMENTS`] — 65,536 each. Every
//! address is checked arithmetic; every refusal is one variant of
//! [`PeCxxEhError`], reached through the `_typed` doors, with the `anyhow`
//! doors as wrappers (task 1's shape).

use core::fmt;

use anyhow::Result;
use remu64::memory::MemoryTrait;

/// The ceilings, from the registry.
pub use crate::limits::{
    MAX_CXX_EH_HANDLERS, MAX_CXX_EH_HANDLERS_TOTAL, MAX_CXX_EH_IP_ENTRIES,
    MAX_CXX_EH_IP_ENTRIES_TOTAL, MAX_CXX_EH_SEGMENTS, MAX_CXX_EH_STATES, MAX_CXX_EH_TRY_BLOCKS,
};
use crate::pe_exception::{HandlerKind, UnwindInfo};

mod x86;

pub use x86::{
    CallEnd, CatchFunclet, FrameThis, FuncletArg, FuncletExit, FuncletTarget, FuncletThis, HOPS,
    HandlerTargetKind, NoReturnBasis, PrologForm, RecordAt, RecordBase, RecordGap, RecordPlace,
    TargetGap, UnwindFunclet, UnwindFuncletKind, X86CxxFrame, X86EhProlog, X86HandlerTarget,
    x86_cxx_frame,
};
pub(crate) use x86::{ThrowSites, find_continuations, find_x64_continuations};
// `Continuations` and `ContinuationGap` are defined below, beside `CatchHandler`.

/// `EH_MAGIC_NUMBER1`: the original `FuncInfo`.
pub const EH_MAGIC_NUMBER1: u32 = 0x1993_0520;
/// `EH_MAGIC_NUMBER2`: `dispESTypeList` is valid.
pub const EH_MAGIC_NUMBER2: u32 = 0x1993_0521;
/// `EH_MAGIC_NUMBER3`: `EHFlags` is valid.
pub const EH_MAGIC_NUMBER3: u32 = 0x1993_0522;

/// `FI_EHS_FLAG`: the function was compiled with `/EHs`.
pub const FI_EHS_FLAG: u32 = 0x1;
/// `FI_DYNSTKALIGN_FLAG`: dynamic stack alignment.
pub const FI_DYNSTKALIGN_FLAG: u32 = 0x2;
/// `FI_EHNOEXCEPT_FLAG`: the function is `noexcept`.
pub const FI_EHNOEXCEPT_FLAG: u32 = 0x4;

/// `HT_IsConst`.
pub const HT_IS_CONST: u32 = 0x1;
/// `HT_IsVolatile`.
pub const HT_IS_VOLATILE: u32 = 0x2;
/// `HT_IsUnaligned`.
pub const HT_IS_UNALIGNED: u32 = 0x4;
/// `HT_IsReference`: the catch is by reference.
pub const HT_IS_REFERENCE: u32 = 0x8;
/// `HT_IsResumable` (reserved).
pub const HT_IS_RESUMABLE: u32 = 0x10;
/// `HT_IsStdDotDot`: a standard `catch(...)`, C++ exceptions only.
pub const HT_IS_STD_DOT_DOT: u32 = 0x40;
/// `HT_IsBadAllocCompat`.
pub const HT_IS_BAD_ALLOC_COMPAT: u32 = 0x80;
/// `HT_IsComplusEh`.
pub const HT_IS_COMPLUS_EH: u32 = 0x8000_0000;

/// Which of the two C++ frame handlers a function's handler is — the two
/// `FuncInfo` formats. Comes from [`HandlerKind`] through
/// [`CxxHandlerKind::of`]: the GS-wrapped kinds map to the handler they
/// wrap.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CxxHandlerKind {
    /// `__CxxFrameHandler3` (or `__GSHandlerCheck_EH`): the uncompressed
    /// `FuncInfo`.
    Frame3,
    /// `__CxxFrameHandler4` (or `__GSHandlerCheck_EH4`): the compressed
    /// `FuncInfo4`.
    Frame4,
}

impl CxxHandlerKind {
    /// The C++ handler `kind` is or wraps; `None` for every other kind.
    pub fn of(kind: &HandlerKind) -> Option<CxxHandlerKind> {
        match kind {
            HandlerKind::CxxFrameHandler3 | HandlerKind::GsHandlerCheckEh => {
                Some(CxxHandlerKind::Frame3)
            }
            HandlerKind::CxxFrameHandler4 | HandlerKind::GsHandlerCheckEh4 => {
                Some(CxxHandlerKind::Frame4)
            }
            _ => None,
        }
    }
}

impl fmt::Display for CxxHandlerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CxxHandlerKind::Frame3 => "__CxxFrameHandler3",
            CxxHandlerKind::Frame4 => "__CxxFrameHandler4",
        })
    }
}

/// Whether a v3 `FuncInfo` holds RVAs (`_EH_RELATIVE_FUNCINFO`, x64) or
/// absolute pointers (x86).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Layout {
    /// x64: ten fields, image-relative offsets, a 20-byte `HandlerType`
    /// with `dispFrame`, an IP-to-state map.
    X64Relative,
    /// x86: nine fields, absolute pointers (turned into RVAs against
    /// `base` on the way out), a 16-byte `HandlerType`, no IP-to-state map.
    X86Absolute,
}

/// What an unwind-map entry does when its state is unwound.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum UnwindAction {
    /// Nothing (`NoUW`; a v3 `action` of 0).
    None,
    /// v4 `DtorWithObj`: call the destructor at `action` on the object at
    /// frame offset `object`.
    DtorWithObj {
        /// The destructor's RVA.
        action_rva: u32,
        /// The object's frame offset.
        object: u32,
    },
    /// v4 `DtorWithPtrToObj`: call the destructor at `action` on the object
    /// whose pointer is at frame offset `object`.
    DtorWithPtrToObj {
        /// The destructor's RVA.
        action_rva: u32,
        /// The frame offset of the pointer.
        object: u32,
    },
    /// A funclet that knows what to destroy (v4 `RVA`; every v3 entry with
    /// a non-zero `action`).
    Funclet {
        /// The funclet's RVA.
        action_rva: u32,
    },
}

impl UnwindAction {
    /// The RVA of the code this action runs, if any — a destructor or a
    /// funclet; both are function starts and become seeds.
    pub fn action_rva(&self) -> Option<u32> {
        match self {
            UnwindAction::None => None,
            UnwindAction::DtorWithObj { action_rva, .. }
            | UnwindAction::DtorWithPtrToObj { action_rva, .. }
            | UnwindAction::Funclet { action_rva } => Some(*action_rva),
        }
    }
}

/// One unwind-map entry: state `index` unwinds to `to_state` running
/// `action`. `#[non_exhaustive]` (D6): build one with [`UnwindEntry::new`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UnwindEntry {
    /// The state this action leaves the frame in; `-1` is "no state".
    pub to_state: i32,
    /// What runs.
    pub action: UnwindAction,
}

impl UnwindEntry {
    /// An entry with every field named.
    pub fn new(to_state: i32, action: UnwindAction) -> Self {
        UnwindEntry { to_state, action }
    }
}

/// One `HandlerType`: a `catch` clause. `#[non_exhaustive]`: build one
/// with [`CatchHandler::new`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CatchHandler {
    /// `HT_*` bits.
    pub adjectives: u32,
    /// The `TypeDescriptor` the clause catches, as an RVA; `0` for
    /// `catch(...)`.
    pub type_descriptor_rva: u32,
    /// `dispCatchObj`: where the caught object is placed in the frame.
    pub catch_object_disp: i32,
    /// The catch funclet's RVA.
    pub handler_rva: u32,
    /// v3 x64 `dispFrame`: the function frame's displacement from the
    /// establisher frame. `None` for v4 (which carries it on the funclet's
    /// own FuncInfo) and for x86.
    pub frame_disp: Option<i32>,
    /// Where normal flow resumes after the clause, and whether that is all of it:
    /// v4's recorded addresses, or what [`x86_cxx_frame`] and
    /// [`crate::crt_helpers::x64_cxx_func_info_in`] read from the clause's code.
    /// [`Continuations::Unknown`] when neither says.
    pub continuations: Continuations,
    /// The clause's code as [`x86_cxx_frame`] or
    /// [`crate::crt_helpers::x64_cxx_func_info_in`] walked it: its extent and exits,
    /// from the same walk as its continuations. `None` from any other reader.
    pub funclet: Option<CatchFunclet>,
    /// What the clause catches, as its `TypeDescriptor` names it. Every FuncInfo reader
    /// gives it; `None` only from [`CatchHandler::new`].
    pub caught: Option<CaughtType>,
}

/// What a `catch` clause catches ([`CatchHandler::caught`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CaughtType {
    /// `catch(...)`: the clause names no type descriptor.
    Any,
    /// The type its descriptor names.
    #[non_exhaustive]
    Type {
        /// The descriptor, as an RVA.
        descriptor_rva: u32,
        /// The descriptor's name bytes: `.?AVexception@std@@`, `.H`, `.PAD`.
        raw_name: String,
        /// The name demangled as rdex names a descriptor (`class std::exception`,
        /// `int`, `char *`): the keyword or the `*` says what kind of type it is.
        /// `None` when the demangler refuses it.
        name: Option<String>,
    },
    /// The descriptor could not be read as one, and why.
    #[non_exhaustive]
    Unknown {
        /// The descriptor, as an RVA.
        descriptor_rva: u32,
        /// Why.
        reason: CaughtTypeGap,
    },
}

/// Why a [`CaughtType`] is [`CaughtType::Unknown`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CaughtTypeGap {
    /// The memory does not hold the descriptor's name.
    Unreadable,
    /// The bytes there are not a descriptor's name: it begins with `.` and is text.
    NotADescriptor,
    /// No terminating zero within [`crate::limits::MAX_MSVC_MANGLED_LENGTH`] bytes.
    NameTooLong,
}

/// A clause's `HT_*` adjectives, one by one ([`CatchHandler::adjectives_decoded`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CatchAdjectives {
    /// `HT_IsConst`.
    pub is_const: bool,
    /// `HT_IsVolatile`.
    pub is_volatile: bool,
    /// `HT_IsUnaligned`.
    pub is_unaligned: bool,
    /// `HT_IsReference`: the object is caught by reference.
    pub is_reference: bool,
    /// `HT_IsResumable`.
    pub is_resumable: bool,
    /// `HT_IsStdDotDot`: a standard `catch(...)`, which catches C++ exceptions only.
    pub is_std_dot_dot: bool,
    /// `HT_IsBadAllocCompat`.
    pub is_bad_alloc_compat: bool,
    /// `HT_IsComplusEh`.
    pub is_complus: bool,
    /// The bits no `HT_*` names.
    pub other: u32,
}

impl CatchAdjectives {
    /// The adjectives `bits` hold.
    pub fn of(bits: u32) -> Self {
        let named = HT_IS_CONST
            | HT_IS_VOLATILE
            | HT_IS_UNALIGNED
            | HT_IS_REFERENCE
            | HT_IS_RESUMABLE
            | HT_IS_STD_DOT_DOT
            | HT_IS_BAD_ALLOC_COMPAT
            | HT_IS_COMPLUS_EH;
        CatchAdjectives {
            is_const: bits & HT_IS_CONST != 0,
            is_volatile: bits & HT_IS_VOLATILE != 0,
            is_unaligned: bits & HT_IS_UNALIGNED != 0,
            is_reference: bits & HT_IS_REFERENCE != 0,
            is_resumable: bits & HT_IS_RESUMABLE != 0,
            is_std_dot_dot: bits & HT_IS_STD_DOT_DOT != 0,
            is_bad_alloc_compat: bits & HT_IS_BAD_ALLOC_COMPAT != 0,
            is_complus: bits & HT_IS_COMPLUS_EH != 0,
            other: bits & !named,
        }
    }
}

/// What the clause whose descriptor is at `descriptor_rva` catches: the name after
/// the descriptor's two pointers (`pVFTable`, `spare`), `pointer_bytes` wide each.
fn caught_type(
    memory: &dyn MemoryTrait,
    base: u64,
    descriptor_rva: u32,
    pointer_bytes: u64,
) -> CaughtType {
    if descriptor_rva == 0 {
        return CaughtType::Any;
    }
    let unknown = |reason| CaughtType::Unknown {
        descriptor_rva,
        reason,
    };
    let Some(start) = base
        .checked_add(u64::from(descriptor_rva))
        .and_then(|address| address.checked_add(2 * pointer_bytes))
    else {
        return unknown(CaughtTypeGap::Unreadable);
    };
    // Read in pieces, so a short name near the end of a region is still read.
    const PIECE: usize = 64;
    let mut name = Vec::new();
    loop {
        if name.len() > crate::limits::MAX_MSVC_MANGLED_LENGTH {
            return unknown(CaughtTypeGap::NameTooLong);
        }
        let Some(at) = start.checked_add(name.len() as u64) else {
            return unknown(CaughtTypeGap::Unreadable);
        };
        let mut piece = [0u8; PIECE];
        let read = match memory.read(at, &mut piece) {
            Ok(()) => &piece[..],
            Err(_) => {
                let mut byte = [0u8; 1];
                if memory.read(at, &mut byte).is_err() {
                    return unknown(CaughtTypeGap::Unreadable);
                }
                piece[0] = byte[0];
                &piece[..1]
            }
        };
        match read.iter().position(|&byte| byte == 0) {
            Some(end) => {
                name.extend_from_slice(&read[..end]);
                break;
            }
            None => name.extend_from_slice(read),
        }
    }
    if name.len() > crate::limits::MAX_MSVC_MANGLED_LENGTH {
        return unknown(CaughtTypeGap::NameTooLong);
    }
    let text = match String::from_utf8(name) {
        Ok(text) if text.starts_with('.') && text.bytes().all(|b| b.is_ascii_graphic()) => text,
        _ => return unknown(CaughtTypeGap::NotADescriptor),
    };
    let name = crate::demangle::msvc(&text)
        .ok()
        .filter(|name| name.len() <= crate::limits::MAX_DEMANGLED_LEN);
    CaughtType::Type {
        descriptor_rva,
        raw_name: text,
        name,
    }
}

/// Give each clause of `try_blocks` what it catches.
fn name_the_caught(
    memory: &dyn MemoryTrait,
    base: u64,
    pointer_bytes: u64,
    try_blocks: &mut [TryBlock],
) {
    for handler in try_blocks.iter_mut().flat_map(|block| &mut block.handlers) {
        handler.caught = Some(caught_type(
            memory,
            base,
            handler.type_descriptor_rva,
            pointer_bytes,
        ));
    }
}

/// Where normal flow resumes after a `catch` clause ([`CatchHandler::continuations`]).
///
/// What the code of an x86 clause gives is read taking every call to return, unless it
/// is known not to; nothing is known not to yet. So [`NeverReturns`](Self::NeverReturns)
/// is sound whenever it is given, [`Exact`](Self::Exact) is an upper bound (every place
/// the clause goes on at is in it, and one may lie after a call that never returns:
/// unoptimised code keeps `mov eax, label; ret` after the call that throws), and
/// [`Unknown`](Self::Unknown) can come of a walk that ran on past such a call. Knowing
/// which calls do not return tightens these answers without changing their kinds.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Continuations {
    /// Every address the clause can resume at, as RVAs; never empty. In v4's order,
    /// which its funclet returns an index into; ascending for x86, where it is an upper
    /// bound (see above).
    Exact(Vec<u32>),
    /// No path of the clause resumes: each throws, or ends at a dead end.
    NeverReturns,
    /// Not known, and why.
    #[non_exhaustive]
    Unknown {
        /// What kept the addresses from being known.
        reason: ContinuationGap,
        /// The addresses seen before that, ascending: seen, not complete.
        found: Vec<u32>,
    },
}

/// Why a clause's continuations are [`Continuations::Unknown`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ContinuationGap {
    /// The metadata does not record them and the clause's code was not read: v3 data
    /// read alone, and v4 with no addresses, whose funclet returns the address itself.
    NotRead,
    /// A path of the clause returns an address it computes rather than names.
    Computed,
    /// A path leaves by an indirect jump, or a transaction, that the walk does not follow.
    Unfollowed,
    /// A path runs into bytes that do not decode.
    Undecodable,
    /// The instructions a function's clauses may be read for ran out first.
    Budget,
    /// An x64 v4 clause returns an index past the continuations its metadata records.
    IndexOutOfRange,
}

impl Continuations {
    /// Not known: `reason`, with nothing seen.
    pub fn unknown(reason: ContinuationGap) -> Self {
        Continuations::Unknown {
            reason,
            found: Vec::new(),
        }
    }

    /// Not known: `reason`, after `found` was seen.
    pub fn unknown_after(reason: ContinuationGap, found: Vec<u32>) -> Self {
        Continuations::Unknown { reason, found }
    }

    /// The addresses, when they are all known: empty when the clause never resumes.
    pub fn exact(&self) -> Option<&[u32]> {
        match self {
            Continuations::Exact(addresses) => Some(addresses),
            Continuations::NeverReturns => Some(&[]),
            Continuations::Unknown { .. } => None,
        }
    }
}

impl CatchHandler {
    /// A clause with every field named.
    pub fn new(
        adjectives: u32,
        type_descriptor_rva: u32,
        catch_object_disp: i32,
        handler_rva: u32,
        frame_disp: Option<i32>,
        continuations: Continuations,
    ) -> Self {
        CatchHandler {
            adjectives,
            type_descriptor_rva,
            catch_object_disp,
            handler_rva,
            frame_disp,
            continuations,
            funclet: None,
            caught: None,
        }
    }

    /// The adjectives, one by one.
    pub fn adjectives_decoded(&self) -> CatchAdjectives {
        CatchAdjectives::of(self.adjectives)
    }

    /// Whether this is a `catch(...)`: no type descriptor.
    pub fn is_catch_all(&self) -> bool {
        self.type_descriptor_rva == 0
    }

    /// `HT_IsReference`.
    pub fn is_by_reference(&self) -> bool {
        self.adjectives & HT_IS_REFERENCE != 0
    }
}

/// One `TryBlockMapEntry`: a `try` with its catches. `#[non_exhaustive]`:
/// build one with [`TryBlock::new`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TryBlock {
    /// Lowest state of the try body.
    pub try_low: i32,
    /// Highest state of the try body.
    pub try_high: i32,
    /// Highest state of any of its catches: the catch states are
    /// `(try_high, catch_high]`.
    pub catch_high: i32,
    /// The catch clauses, in order.
    pub handlers: Vec<CatchHandler>,
}

impl TryBlock {
    /// A try block with every field named.
    pub fn new(try_low: i32, try_high: i32, catch_high: i32, handlers: Vec<CatchHandler>) -> Self {
        TryBlock {
            try_low,
            try_high,
            catch_high,
            handlers,
        }
    }
}

/// One IP-to-state entry: from `ip_rva` on, the frame is in `state`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct IpToState {
    /// The instruction's RVA.
    pub ip_rva: u32,
    /// The state; `-1` is "none".
    pub state: i32,
}

impl IpToState {
    /// An entry with both fields named.
    pub fn new(ip_rva: u32, state: i32) -> Self {
        IpToState { ip_rva, state }
    }
}

/// One separated code segment of a v4 function (`SepIPtoStateMapEntry4`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SeparatedSegment {
    /// `addrStartRVA`: where the segment's code starts — its own
    /// `RUNTIME_FUNCTION` begin.
    pub start_rva: u32,
    /// `dispOfIPMap`: the segment's IP-to-state map.
    pub ip_to_state_rva: u32,
    /// How many of [`FuncInfo4::ip_to_state`]'s entries are this segment's
    /// (they are stored segment after segment, in this order).
    pub ip_entries: usize,
}

impl SeparatedSegment {
    /// A segment with every field named.
    pub fn new(start_rva: u32, ip_to_state_rva: u32, ip_entries: usize) -> Self {
        SeparatedSegment {
            start_rva,
            ip_to_state_rva,
            ip_entries,
        }
    }
}

/// The uncompressed `FuncInfo` (`__CxxFrameHandler3`). `#[non_exhaustive]`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FuncInfo3 {
    /// The RVA the FuncInfo was read at.
    pub rva: u32,
    /// Which layout it was read with.
    pub layout: Layout,
    /// `magicNumber` — one of the three `EH_MAGIC_NUMBER*`.
    pub magic: u32,
    /// `bbtFlags`, the top three bits of the first word.
    pub bbt_flags: u32,
    /// `maxState`: the number of unwind-map entries.
    pub max_state: u32,
    /// The unwind map, state by state.
    pub unwind_map: Vec<UnwindEntry>,
    /// The try blocks.
    pub try_blocks: Vec<TryBlock>,
    /// The IP-to-state map (x64; empty on x86).
    pub ip_to_state: Vec<IpToState>,
    /// `dispUwindHelp` (x64 only).
    pub unwind_help_disp: Option<i32>,
    /// `dispESTypeList` / `pESTypeList` as an RVA, when the magic says it
    /// is valid and it is non-zero.
    pub es_type_list_rva: Option<u32>,
    /// `EHFlags` when the magic says it is valid, else `0`.
    pub flags: u32,
}

impl FuncInfo3 {
    /// `FI_EHNOEXCEPT_FLAG`.
    pub fn is_noexcept(&self) -> bool {
        self.flags & FI_EHNOEXCEPT_FLAG != 0
    }
}

/// The compressed `FuncInfo4` (`__CxxFrameHandler4`), decoded.
/// `#[non_exhaustive]`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FuncInfo4 {
    /// The RVA the FuncInfo was read at.
    pub rva: u32,
    /// The `FuncInfoHeader` byte as read.
    pub header: u8,
    /// `bbtFlags`, when `header.BBT`.
    pub bbt_flags: Option<u32>,
    /// `dispFrame`, when `header.isCatch`: this is a catch funclet's
    /// FuncInfo and this is its frame's displacement from the establisher
    /// frame.
    pub frame_disp: Option<u32>,
    /// The unwind map, state by state (`to_state` resolved from the byte
    /// offsets — see the module doc).
    pub unwind_map: Vec<UnwindEntry>,
    /// The try blocks.
    pub try_blocks: Vec<TryBlock>,
    /// The IP-to-state map, every entry's `ip_rva` absolute (segment start
    /// plus the decoded deltas), segment after segment under `isSeparated`.
    pub ip_to_state: Vec<IpToState>,
    /// The separated segments when `header.isSeparated`; one implicit
    /// segment at the function begin otherwise (empty).
    pub separated_segments: Vec<SeparatedSegment>,
    /// The RVA of the unwind map, when there is one.
    pub unwind_map_rva: Option<u32>,
    /// The RVA of the try-block map, when there is one.
    pub try_block_map_rva: Option<u32>,
    /// `dispIPtoStateMap`: the IP map, or the separated map.
    pub ip_to_state_rva: u32,
}

impl FuncInfo4 {
    /// `header.isCatch`.
    pub fn is_catch(&self) -> bool {
        self.header & 0x01 != 0
    }
    /// `header.isSeparated`.
    pub fn is_separated(&self) -> bool {
        self.header & 0x02 != 0
    }
    /// `header.EHs`.
    pub fn is_ehs(&self) -> bool {
        self.header & 0x20 != 0
    }
    /// `header.NoExcept`.
    pub fn is_noexcept(&self) -> bool {
        self.header & 0x40 != 0
    }
    /// The number of states: the unwind map's length.
    pub fn max_state(&self) -> u32 {
        self.unwind_map.len() as u32
    }
}

/// A decoded FuncInfo of either version.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CxxFuncInfo {
    /// `__CxxFrameHandler3`'s.
    V3(FuncInfo3),
    /// `__CxxFrameHandler4`'s.
    V4(FuncInfo4),
}

impl CxxFuncInfo {
    /// The unwind map of either version.
    pub fn unwind_map(&self) -> &[UnwindEntry] {
        match self {
            CxxFuncInfo::V3(info) => &info.unwind_map,
            CxxFuncInfo::V4(info) => &info.unwind_map,
        }
    }

    /// The try blocks of either version.
    pub fn try_blocks(&self) -> &[TryBlock] {
        match self {
            CxxFuncInfo::V3(info) => &info.try_blocks,
            CxxFuncInfo::V4(info) => &info.try_blocks,
        }
    }

    /// The IP-to-state map of either version.
    pub fn ip_to_state(&self) -> &[IpToState] {
        match self {
            CxxFuncInfo::V3(info) => &info.ip_to_state,
            CxxFuncInfo::V4(info) => &info.ip_to_state,
        }
    }

    /// The number of states: `maxState` (v3) or the unwind map's length (v4).
    pub fn max_state(&self) -> u32 {
        match self {
            CxxFuncInfo::V3(info) => info.max_state,
            CxxFuncInfo::V4(info) => info.max_state(),
        }
    }

    /// The RVA the FuncInfo was read at.
    pub fn rva(&self) -> u32 {
        match self {
            CxxFuncInfo::V3(info) => info.rva,
            CxxFuncInfo::V4(info) => info.rva,
        }
    }

    /// Which version.
    pub fn kind(&self) -> CxxHandlerKind {
        match self {
            CxxFuncInfo::V3(_) => CxxHandlerKind::Frame3,
            CxxFuncInfo::V4(_) => CxxHandlerKind::Frame4,
        }
    }

    /// Every catch clause of every try block.
    pub fn catch_handlers(&self) -> impl Iterator<Item = &CatchHandler> {
        self.try_blocks().iter().flat_map(|t| t.handlers.iter())
    }
}

// ===========================================================================
// Refusals
// ===========================================================================

/// Why a FuncInfo was refused — one variant per refusal the readers make.
/// `Display` is the sentence; the `anyhow` doors wrap it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeCxxEhError {
    /// `base + rva` overflows a 64-bit address.
    RvaAboveBase {
        /// The module's base.
        base: u64,
        /// The RVA.
        rva: u32,
        /// What the RVA is.
        what: &'static str,
    },
    /// A walk ran past the end of the address space.
    PastAddressSpace {
        /// What was being read.
        what: &'static str,
        /// The FuncInfo's RVA.
        func_info_rva: u32,
    },
    /// The memory does not hold what was asked for.
    Unreadable {
        /// What was being read.
        what: &'static str,
        /// Where.
        address: u64,
        /// The FuncInfo's RVA (`0` while reading the handler data).
        func_info_rva: u32,
        /// The memory's own sentence.
        reason: String,
    },
    /// A v3 `magicNumber` outside `0x19930520..=0x19930522`.
    BadMagic {
        /// The FuncInfo's RVA.
        func_info_rva: u32,
        /// What was there.
        magic: u32,
    },
    /// A count is negative (`maxState`, a v3 `nCatches`).
    NegativeCount {
        /// Which count.
        what: &'static str,
        /// The FuncInfo's RVA.
        func_info_rva: u32,
        /// The value.
        value: i32,
    },
    /// A count is above its ceiling.
    AboveCeiling {
        /// Which count.
        what: &'static str,
        /// The FuncInfo's RVA.
        func_info_rva: u32,
        /// The count.
        count: u64,
        /// The ceiling.
        cap: u64,
    },
    /// A v4 header byte with the reserved bit set ("Have to be 0").
    ReservedHeaderBit {
        /// The FuncInfo's RVA.
        func_info_rva: u32,
        /// The header byte.
        header: u8,
    },
    /// A v4 unwind entry's `nextOffset` lands on no entry start.
    UnwindOffsetLandsNowhere {
        /// The FuncInfo's RVA.
        func_info_rva: u32,
        /// Which entry (its state).
        state: u32,
        /// Its `nextOffset`.
        next_offset: u32,
    },
    /// A v4 `HandlerTypeHeader` with `contAddr == 3` (reserved).
    ReservedContinuation {
        /// The FuncInfo's RVA.
        func_info_rva: u32,
        /// The handler's index within its try block.
        handler: usize,
    },
    /// A v4 state, decoded, does not fit an `i32`, or a v4 IP delta runs
    /// past the 32-bit address space.
    ValueOutOfRange {
        /// Which value.
        what: &'static str,
        /// The FuncInfo's RVA.
        func_info_rva: u32,
        /// The value.
        value: u64,
    },
    /// `isSeparated` with `dispIPtoStateMap == 0` — the CRT fast-fails on
    /// it (`DecompFuncInfo`: "should not be possible").
    SeparatedMapZero {
        /// The FuncInfo's RVA.
        func_info_rva: u32,
    },
    /// An x86 absolute pointer that does not lie above `base`.
    PointerBelowBase {
        /// Which pointer.
        what: &'static str,
        /// The FuncInfo's RVA.
        func_info_rva: u32,
        /// The pointer.
        pointer: u32,
        /// The module's base.
        base: u64,
    },
    /// The `UNWIND_INFO` of an x64 function was refused, so its FuncInfo could not be
    /// reached.
    UnwindInfo {
        /// The function's first byte, as an RVA.
        function_rva: u32,
        /// Why.
        error: crate::pe_exception::UnwindInfoError,
    },
}

impl fmt::Display for PeCxxEhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeCxxEhError::RvaAboveBase { base, rva, what } => write!(
                f,
                "the {what} at RVA {rva:#x} does not fit above the module at {base:#x}"
            ),
            PeCxxEhError::PastAddressSpace {
                what,
                func_info_rva,
            } => write!(
                f,
                "the {what} of the FuncInfo at RVA {func_info_rva:#x} runs past the end of the address space"
            ),
            PeCxxEhError::Unreadable {
                what,
                address,
                func_info_rva,
                reason,
            } => write!(
                f,
                "reading the {what} at {address:#x} (FuncInfo at RVA {func_info_rva:#x}): {reason}"
            ),
            PeCxxEhError::BadMagic {
                func_info_rva,
                magic,
            } => write!(
                f,
                "the FuncInfo at RVA {func_info_rva:#x} has magic {magic:#x}, not one of 0x19930520..=0x19930522; not a __CxxFrameHandler3 FuncInfo"
            ),
            PeCxxEhError::NegativeCount {
                what,
                func_info_rva,
                value,
            } => write!(
                f,
                "the FuncInfo at RVA {func_info_rva:#x} declares {what} = {value}, which is negative"
            ),
            PeCxxEhError::AboveCeiling {
                what,
                func_info_rva,
                count,
                cap,
            } => write!(
                f,
                "the FuncInfo at RVA {func_info_rva:#x} declares {count} {what}, more than any compiler emits ({cap}); refused"
            ),
            PeCxxEhError::ReservedHeaderBit {
                func_info_rva,
                header,
            } => write!(
                f,
                "the FuncInfo4 at RVA {func_info_rva:#x} has header byte {header:#04x} with the reserved bit set; not a __CxxFrameHandler4 FuncInfo"
            ),
            PeCxxEhError::UnwindOffsetLandsNowhere {
                func_info_rva,
                state,
                next_offset,
            } => write!(
                f,
                "the FuncInfo4 at RVA {func_info_rva:#x}: unwind entry for state {state} unwinds {next_offset} bytes back, which is the start of no entry"
            ),
            PeCxxEhError::ReservedContinuation {
                func_info_rva,
                handler,
            } => write!(
                f,
                "the FuncInfo4 at RVA {func_info_rva:#x}: catch handler {handler} has the reserved continuation form (contAddr 3)"
            ),
            PeCxxEhError::ValueOutOfRange {
                what,
                func_info_rva,
                value,
            } => write!(
                f,
                "the FuncInfo4 at RVA {func_info_rva:#x}: {what} decodes to {value:#x}, outside its range"
            ),
            PeCxxEhError::SeparatedMapZero { func_info_rva } => write!(
                f,
                "the FuncInfo4 at RVA {func_info_rva:#x} says isSeparated with a zero SepIPtoStateMap RVA, which the CRT fast-fails on"
            ),
            PeCxxEhError::PointerBelowBase {
                what,
                func_info_rva,
                pointer,
                base,
            } => write!(
                f,
                "the FuncInfo at RVA {func_info_rva:#x}: {what} {pointer:#x} does not lie above the module at {base:#x}"
            ),
            PeCxxEhError::UnwindInfo {
                function_rva,
                error,
            } => write!(
                f,
                "the UNWIND_INFO of the function at RVA {function_rva:#x} was refused: {error}"
            ),
        }
    }
}

impl std::error::Error for PeCxxEhError {}

type Typed<T> = std::result::Result<T, PeCxxEhError>;

// ===========================================================================
// A checked cursor over guest memory
// ===========================================================================

/// A reading position: every read is checked against the address space and
/// names what it was reading when it fails.
struct Cursor<'a> {
    memory: &'a dyn MemoryTrait,
    address: u64,
    func_info_rva: u32,
    what: &'static str,
}

impl<'a> Cursor<'a> {
    fn new(
        memory: &'a dyn MemoryTrait,
        address: u64,
        func_info_rva: u32,
        what: &'static str,
    ) -> Self {
        Cursor {
            memory,
            address,
            func_info_rva,
            what,
        }
    }

    fn at(&self, offset: u64) -> Typed<u64> {
        self.address
            .checked_add(offset)
            .ok_or(PeCxxEhError::PastAddressSpace {
                what: self.what,
                func_info_rva: self.func_info_rva,
            })
    }

    fn bytes<const N: usize>(&mut self) -> Typed<[u8; N]> {
        let mut buf = [0u8; N];
        self.at(N as u64)?;
        self.memory
            .read(self.address, &mut buf)
            .map_err(|error| PeCxxEhError::Unreadable {
                what: self.what,
                address: self.address,
                func_info_rva: self.func_info_rva,
                reason: error.to_string(),
            })?;
        self.address += N as u64;
        Ok(buf)
    }

    fn u8(&mut self) -> Typed<u8> {
        Ok(self.bytes::<1>()?[0])
    }

    fn u32(&mut self) -> Typed<u32> {
        Ok(u32::from_le_bytes(self.bytes::<4>()?))
    }

    fn i32(&mut self) -> Typed<i32> {
        Ok(i32::from_le_bytes(self.bytes::<4>()?))
    }

    /// `ReadUnsigned`: the .NET compressed integer, one to five bytes.
    fn varint(&mut self) -> Typed<u32> {
        let first = self.u8()?;
        Ok(match first & 0x0F {
            b if b & 0b0001 == 0 => u32::from(first >> 1),
            b if b & 0b0011 == 0b0001 => {
                let second = self.u8()?;
                (u32::from(first) | (u32::from(second) << 8)) >> 2
            }
            b if b & 0b0111 == 0b0011 => {
                let rest = self.bytes::<2>()?;
                (u32::from(first) | (u32::from(rest[0]) << 8) | (u32::from(rest[1]) << 16)) >> 3
            }
            0b0111 => {
                let rest = self.bytes::<3>()?;
                (u32::from(first)
                    | (u32::from(rest[0]) << 8)
                    | (u32::from(rest[1]) << 16)
                    | (u32::from(rest[2]) << 24))
                    >> 4
            }
            _ => u32::from_le_bytes(self.bytes::<4>()?),
        })
    }
}

fn above(base: u64, rva: u32, what: &'static str) -> Typed<u64> {
    base.checked_add(u64::from(rva))
        .ok_or(PeCxxEhError::RvaAboveBase { base, rva, what })
}

fn ceiling(what: &'static str, func_info_rva: u32, count: u64, cap: u64) -> Typed<()> {
    if count > cap {
        return Err(PeCxxEhError::AboveCeiling {
            what,
            func_info_rva,
            count,
            cap,
        });
    }
    Ok(())
}

// ===========================================================================
// The readers
// ===========================================================================

/// The FuncInfo of a function whose handler data is at `language_data_rva`
/// — the four bytes there are the FuncInfo's RVA for every C++ kind
/// (`__CxxFrameHandler3/4` and the two `__GSHandlerCheck_EH*` wrappers,
/// whose GS data follows). `function_begin_rva` is the `RUNTIME_FUNCTION`'s
/// `BeginAddress`: a v4 IP map is relative to it (a catch funclet's, to
/// the funclet's own entry). The `anyhow` door.
pub fn read_cxx_func_info(
    memory: &dyn MemoryTrait,
    base: u64,
    language_data_rva: u32,
    handler_kind: CxxHandlerKind,
    function_begin_rva: u32,
) -> Result<CxxFuncInfo> {
    read_cxx_func_info_typed(
        memory,
        base,
        language_data_rva,
        handler_kind,
        function_begin_rva,
    )
    .map_err(anyhow::Error::from)
}

/// [`read_cxx_func_info`], the typed door.
pub fn read_cxx_func_info_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    language_data_rva: u32,
    handler_kind: CxxHandlerKind,
    function_begin_rva: u32,
) -> Typed<CxxFuncInfo> {
    let data = above(base, language_data_rva, "handler data")?;
    let mut cursor = Cursor::new(memory, data, 0, "FuncInfo RVA in the handler data");
    let func_info_rva = cursor.u32()?;
    match handler_kind {
        CxxHandlerKind::Frame3 => {
            read_func_info3_typed(memory, base, func_info_rva, Layout::X64Relative)
                .map(CxxFuncInfo::V3)
        }
        CxxHandlerKind::Frame4 => {
            read_func_info4_typed(memory, base, func_info_rva, function_begin_rva)
                .map(CxxFuncInfo::V4)
        }
    }
}

/// The FuncInfo of the function `info` describes, when its handler
/// resolves — through the caller's `handler_kind` (a name resolver folded
/// through [`HandlerKind::from_name`], or [`crate::pe_exception::resolve_handler_kind`]
/// for one that also reads code shapes) — to a C++ kind. `None` for an
/// info without a handler, a handler the resolver cannot place, and every
/// non-C++ kind; a refusal is an error naming it, never `None`. The shape
/// of `scope_table_of`.
pub fn cxx_func_info_of(
    memory: &dyn MemoryTrait,
    base: u64,
    info: &UnwindInfo,
    function_begin_rva: u32,
    handler_kind: &dyn Fn(u64) -> Option<HandlerKind>,
) -> Result<Option<CxxFuncInfo>> {
    cxx_func_info_of_typed(memory, base, info, function_begin_rva, handler_kind)
        .map_err(anyhow::Error::from)
}

/// [`cxx_func_info_of`], the typed door.
pub fn cxx_func_info_of_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    info: &UnwindInfo,
    function_begin_rva: u32,
    handler_kind: &dyn Fn(u64) -> Option<HandlerKind>,
) -> Typed<Option<CxxFuncInfo>> {
    let Some(handler_rva) = info.handler_rva else {
        return Ok(None);
    };
    let Some(handler) = base.checked_add(u64::from(handler_rva)) else {
        return Ok(None);
    };
    let Some(kind) = handler_kind(handler).as_ref().and_then(CxxHandlerKind::of) else {
        return Ok(None);
    };
    let Some(data_rva) = info.language_data_rva else {
        return Ok(None);
    };
    read_cxx_func_info_typed(memory, base, data_rva, kind, function_begin_rva).map(Some)
}

/// The v3 `FuncInfo` at `func_info_rva` above `base`, in `layout`. The
/// `anyhow` door.
pub fn read_func_info3(
    memory: &dyn MemoryTrait,
    base: u64,
    func_info_rva: u32,
    layout: Layout,
) -> Result<FuncInfo3> {
    read_func_info3_typed(memory, base, func_info_rva, layout).map_err(anyhow::Error::from)
}

/// [`read_func_info3`], the typed door.
pub fn read_func_info3_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    func_info_rva: u32,
    layout: Layout,
) -> Typed<FuncInfo3> {
    let address = above(base, func_info_rva, "FuncInfo")?;
    let mut cursor = Cursor::new(memory, address, func_info_rva, "FuncInfo header");
    let first = cursor.u32()?;
    let magic = first & 0x1FFF_FFFF;
    let bbt_flags = first >> 29;
    if !(EH_MAGIC_NUMBER1..=EH_MAGIC_NUMBER3).contains(&magic) {
        return Err(PeCxxEhError::BadMagic {
            func_info_rva,
            magic,
        });
    }
    let max_state = cursor.i32()?;
    let max_state = u32::try_from(max_state).map_err(|_| PeCxxEhError::NegativeCount {
        what: "maxState",
        func_info_rva,
        value: max_state,
    })?;
    ceiling(
        "states",
        func_info_rva,
        u64::from(max_state),
        u64::from(MAX_CXX_EH_STATES),
    )?;

    // A pointer field: an RVA on x64, an absolute pointer on x86 (0 stays 0).
    let pointer = |cursor: &mut Cursor<'_>, what: &'static str| -> Typed<u32> {
        let raw = cursor.u32()?;
        match layout {
            Layout::X64Relative => Ok(raw),
            Layout::X86Absolute => {
                if raw == 0 {
                    return Ok(0);
                }
                u64::from(raw)
                    .checked_sub(base)
                    .and_then(|rva| u32::try_from(rva).ok())
                    .ok_or(PeCxxEhError::PointerBelowBase {
                        what,
                        func_info_rva,
                        pointer: raw,
                        base,
                    })
            }
        }
    };
    let unwind_map_rva = pointer(&mut cursor, "pUnwindMap")?;
    let n_try_blocks = cursor.u32()?;
    ceiling(
        "try blocks",
        func_info_rva,
        u64::from(n_try_blocks),
        u64::from(MAX_CXX_EH_TRY_BLOCKS),
    )?;
    let try_block_map_rva = pointer(&mut cursor, "pTryBlockMap")?;
    let n_ip_entries = cursor.u32()?;
    ceiling(
        "IP-to-state entries",
        func_info_rva,
        u64::from(n_ip_entries),
        u64::from(MAX_CXX_EH_IP_ENTRIES),
    )?;
    let ip_to_state_rva = pointer(&mut cursor, "pIPtoStateMap")?;
    let unwind_help_disp = match layout {
        Layout::X64Relative => Some(cursor.i32()?),
        Layout::X86Absolute => None,
    };
    let es_type_list_rva = if magic >= EH_MAGIC_NUMBER2 {
        Some(pointer(&mut cursor, "pESTypeList")?).filter(|rva| *rva != 0)
    } else {
        None
    };
    let flags = if magic >= EH_MAGIC_NUMBER3 {
        cursor.u32()?
    } else {
        0
    };

    // The unwind map: `maxState` entries of `{ toState, action }`.
    // Grown as the entries are read, not reserved from the count the file
    // declares (task FUZZ: at the ceiling that was 1 MiB before the first
    // entry was known to be there); likewise every list below.
    let mut unwind_map = Vec::new();
    if max_state > 0 {
        let mut cursor = Cursor::new(
            memory,
            above(base, unwind_map_rva, "unwind map")?,
            func_info_rva,
            "unwind map",
        );
        for _ in 0..max_state {
            let to_state = cursor.i32()?;
            let action = pointer(&mut cursor, "unwind action")?;
            unwind_map.push(UnwindEntry::new(
                to_state,
                if action == 0 {
                    UnwindAction::None
                } else {
                    UnwindAction::Funclet { action_rva: action }
                },
            ));
        }
    }

    // The try blocks, each with its handler array. `handlers_read` is the
    // running total across the blocks: every block may name the *same*
    // handler array, so the per-block ceiling is not the allocation bound
    // (fix round 1, H2).
    let mut handlers_read = 0u64;
    let mut try_blocks = Vec::new();
    if n_try_blocks > 0 {
        let mut cursor = Cursor::new(
            memory,
            above(base, try_block_map_rva, "try block map")?,
            func_info_rva,
            "try block map",
        );
        for _ in 0..n_try_blocks {
            let try_low = cursor.i32()?;
            let try_high = cursor.i32()?;
            let catch_high = cursor.i32()?;
            let n_catches = cursor.i32()?;
            let n_catches = u32::try_from(n_catches).map_err(|_| PeCxxEhError::NegativeCount {
                what: "nCatches",
                func_info_rva,
                value: n_catches,
            })?;
            ceiling(
                "catch handlers",
                func_info_rva,
                u64::from(n_catches),
                u64::from(MAX_CXX_EH_HANDLERS),
            )?;
            handlers_read += u64::from(n_catches);
            ceiling(
                "catch handlers (all try blocks)",
                func_info_rva,
                handlers_read,
                MAX_CXX_EH_HANDLERS_TOTAL,
            )?;
            let handler_array_rva = pointer(&mut cursor, "pHandlerArray")?;
            let mut handlers = Vec::new();
            if n_catches > 0 {
                let mut handler_cursor = Cursor::new(
                    memory,
                    above(base, handler_array_rva, "handler array")?,
                    func_info_rva,
                    "handler array",
                );
                for _ in 0..n_catches {
                    let adjectives = handler_cursor.u32()?;
                    let type_descriptor_rva = pointer(&mut handler_cursor, "pType")?;
                    let catch_object_disp = handler_cursor.i32()?;
                    let handler_rva = pointer(&mut handler_cursor, "addressOfHandler")?;
                    let frame_disp = match layout {
                        Layout::X64Relative => Some(handler_cursor.i32()?),
                        Layout::X86Absolute => None,
                    };
                    handlers.push(CatchHandler::new(
                        adjectives,
                        type_descriptor_rva,
                        catch_object_disp,
                        handler_rva,
                        frame_disp,
                        Continuations::unknown(ContinuationGap::NotRead),
                    ));
                }
            }
            try_blocks.push(TryBlock::new(try_low, try_high, catch_high, handlers));
        }
    }

    // The IP-to-state map (x64; "NYI (reserved)" on x86, read only when
    // both the count and the pointer are non-zero).
    let mut ip_to_state = Vec::new();
    if n_ip_entries > 0 && (layout == Layout::X64Relative || ip_to_state_rva != 0) {
        let mut cursor = Cursor::new(
            memory,
            above(base, ip_to_state_rva, "IP-to-state map")?,
            func_info_rva,
            "IP-to-state map",
        );
        for _ in 0..n_ip_entries {
            let ip = cursor.u32()?;
            let state = cursor.i32()?;
            ip_to_state.push(IpToState::new(ip, state));
        }
    }

    let pointer_bytes = match layout {
        Layout::X86Absolute => 4,
        Layout::X64Relative => 8,
    };
    name_the_caught(memory, base, pointer_bytes, &mut try_blocks);
    Ok(FuncInfo3 {
        rva: func_info_rva,
        layout,
        magic,
        bbt_flags,
        max_state,
        unwind_map,
        try_blocks,
        ip_to_state,
        unwind_help_disp,
        es_type_list_rva,
        flags,
    })
}

/// The v4 `FuncInfo4` at `func_info_rva` above `base`, its IP map decoded
/// against `function_begin_rva`. The `anyhow` door.
pub fn read_func_info4(
    memory: &dyn MemoryTrait,
    base: u64,
    func_info_rva: u32,
    function_begin_rva: u32,
) -> Result<FuncInfo4> {
    read_func_info4_typed(memory, base, func_info_rva, function_begin_rva)
        .map_err(anyhow::Error::from)
}

/// [`read_func_info4`], the typed door.
pub fn read_func_info4_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    func_info_rva: u32,
    function_begin_rva: u32,
) -> Typed<FuncInfo4> {
    let address = above(base, func_info_rva, "FuncInfo4")?;
    let mut cursor = Cursor::new(memory, address, func_info_rva, "FuncInfo4 header");
    // `DecompFuncInfo`, field for field.
    let header = cursor.u8()?;
    if header & 0x80 != 0 {
        return Err(PeCxxEhError::ReservedHeaderBit {
            func_info_rva,
            header,
        });
    }
    let bbt_flags = if header & 0x04 != 0 {
        Some(cursor.varint()?)
    } else {
        None
    };
    let unwind_map_rva = if header & 0x08 != 0 {
        Some(cursor.u32()?)
    } else {
        None
    };
    let try_block_map_rva = if header & 0x10 != 0 {
        Some(cursor.u32()?)
    } else {
        None
    };
    let ip_to_state_rva = cursor.u32()?;
    let frame_disp = if header & 0x01 != 0 {
        Some(cursor.varint()?)
    } else {
        None
    };

    // `UWMap4`: the entries, then the back-offsets turned into states.
    let mut unwind_map = Vec::new();
    if let Some(map_rva) = unwind_map_rva.filter(|rva| *rva != 0) {
        let mut cursor = Cursor::new(
            memory,
            above(base, map_rva, "unwind map")?,
            func_info_rva,
            "unwind map",
        );
        let count = cursor.varint()?;
        ceiling(
            "states",
            func_info_rva,
            u64::from(count),
            u64::from(MAX_CXX_EH_STATES),
        )?;
        let start = cursor.address;
        let mut entry_starts: Vec<u64> = Vec::new();
        let mut raw: Vec<(u64, u32, UnwindAction)> = Vec::new();
        for _ in 0..count {
            let entry_start = cursor.address;
            entry_starts.push(entry_start);
            let packed = cursor.varint()?;
            let next_offset = packed >> 2;
            let action = match packed & 0b11 {
                0 => UnwindAction::None,
                1 => {
                    let action_rva = cursor.u32()?;
                    let object = cursor.varint()?;
                    UnwindAction::DtorWithObj { action_rva, object }
                }
                2 => {
                    let action_rva = cursor.u32()?;
                    let object = cursor.varint()?;
                    UnwindAction::DtorWithPtrToObj { action_rva, object }
                }
                _ => UnwindAction::Funclet {
                    action_rva: cursor.u32()?,
                },
            };
            raw.push((entry_start, next_offset, action));
        }
        for (state, (entry_start, next_offset, action)) in raw.into_iter().enumerate() {
            // `WalkBack`: `origOffset - nextOffset`; a target before the
            // buffer's start is state -1 (the entry for -1 "doesn't
            // explicitly exist in the table"). An offset of 0 would name
            // the entry itself; the compiler never writes one.
            let back = u64::from(next_offset);
            let to_state = if back == 0 {
                return Err(PeCxxEhError::UnwindOffsetLandsNowhere {
                    func_info_rva,
                    state: state as u32,
                    next_offset,
                });
            } else if back > entry_start - start {
                -1
            } else {
                match entry_starts.binary_search(&(entry_start - back)) {
                    Ok(index) => index as i32,
                    Err(_) => {
                        return Err(PeCxxEhError::UnwindOffsetLandsNowhere {
                            func_info_rva,
                            state: state as u32,
                            next_offset,
                        });
                    }
                }
            };
            unwind_map.push(UnwindEntry::new(to_state, action));
        }
    }

    // `TryBlockMap4` and, per try, `HandlerMap4`. `handlers_read` is the
    // running total across the blocks (fix round 1, H2 — see
    // `MAX_CXX_EH_HANDLERS_TOTAL`).
    let mut handlers_read = 0u64;
    let mut try_blocks = Vec::new();
    if let Some(map_rva) = try_block_map_rva.filter(|rva| *rva != 0) {
        let mut cursor = Cursor::new(
            memory,
            above(base, map_rva, "try block map")?,
            func_info_rva,
            "try block map",
        );
        let count = cursor.varint()?;
        ceiling(
            "try blocks",
            func_info_rva,
            u64::from(count),
            u64::from(MAX_CXX_EH_TRY_BLOCKS),
        )?;
        for _ in 0..count {
            let try_low = state_of(cursor.varint()?, "tryLow", func_info_rva)?;
            let try_high = state_of(cursor.varint()?, "tryHigh", func_info_rva)?;
            let catch_high = state_of(cursor.varint()?, "catchHigh", func_info_rva)?;
            let handler_array_rva = cursor.u32()?;
            let mut handlers = Vec::new();
            if handler_array_rva != 0 {
                let mut handler_cursor = Cursor::new(
                    memory,
                    above(base, handler_array_rva, "handler array")?,
                    func_info_rva,
                    "handler array",
                );
                let n_handlers = handler_cursor.varint()?;
                ceiling(
                    "catch handlers",
                    func_info_rva,
                    u64::from(n_handlers),
                    u64::from(MAX_CXX_EH_HANDLERS),
                )?;
                handlers_read += u64::from(n_handlers);
                ceiling(
                    "catch handlers (all try blocks)",
                    func_info_rva,
                    handlers_read,
                    MAX_CXX_EH_HANDLERS_TOTAL,
                )?;
                for index in 0..n_handlers {
                    let header = handler_cursor.u8()?;
                    let adjectives = if header & 0x01 != 0 {
                        handler_cursor.varint()?
                    } else {
                        0
                    };
                    let type_descriptor_rva = if header & 0x02 != 0 {
                        handler_cursor.u32()?
                    } else {
                        0
                    };
                    let catch_object_disp = if header & 0x04 != 0 {
                        // Every other narrowing in this file refuses by
                        // name; this one did not (fix round 1, L1).
                        let raw = handler_cursor.varint()?;
                        i32::try_from(raw).map_err(|_| PeCxxEhError::ValueOutOfRange {
                            what: "dispCatchObj",
                            func_info_rva,
                            value: u64::from(raw),
                        })?
                    } else {
                        0
                    };
                    let handler_rva = handler_cursor.u32()?;
                    let cont_is_rva = header & 0x08 != 0;
                    let cont_count = match (header >> 4) & 0b11 {
                        0 => 0,
                        1 => 1,
                        2 => 2,
                        _ => {
                            return Err(PeCxxEhError::ReservedContinuation {
                                func_info_rva,
                                handler: index as usize,
                            });
                        }
                    };
                    let mut continuations = Vec::with_capacity(cont_count);
                    for _ in 0..cont_count {
                        continuations.push(if cont_is_rva {
                            handler_cursor.u32()?
                        } else {
                            let relative = handler_cursor.varint()?;
                            function_begin_rva.checked_add(relative).ok_or(
                                PeCxxEhError::ValueOutOfRange {
                                    what: "continuation address",
                                    func_info_rva,
                                    value: u64::from(function_begin_rva) + u64::from(relative),
                                },
                            )?
                        });
                    }
                    handlers.push(CatchHandler::new(
                        adjectives,
                        type_descriptor_rva,
                        catch_object_disp,
                        handler_rva,
                        None,
                        match continuations.is_empty() {
                            // The funclet returns the address itself.
                            true => Continuations::unknown(ContinuationGap::NotRead),
                            false => Continuations::Exact(continuations),
                        },
                    ));
                }
            }
            try_blocks.push(TryBlock::new(try_low, try_high, catch_high, handlers));
        }
    }

    // `IPtoStateMap4`, directly or through `SepIPtoStateMap4`.
    let mut ip_to_state = Vec::new();
    let mut separated_segments = Vec::new();
    let mut read_ip_map = |map_rva: u32, segment_start: u32| -> Typed<usize> {
        if map_rva == 0 {
            return Ok(0);
        }
        let mut cursor = Cursor::new(
            memory,
            above(base, map_rva, "IP-to-state map")?,
            func_info_rva,
            "IP-to-state map",
        );
        let count = cursor.varint()?;
        ceiling(
            "IP-to-state entries",
            func_info_rva,
            u64::from(count),
            u64::from(MAX_CXX_EH_IP_ENTRIES),
        )?;
        // The running total across the segments: every segment may name
        // the *same* map (fix round 1, H2).
        ceiling(
            "IP-to-state entries (all segments)",
            func_info_rva,
            ip_to_state.len() as u64 + u64::from(count),
            MAX_CXX_EH_IP_ENTRIES_TOTAL,
        )?;
        let mut previous = 0u32;
        for _ in 0..count {
            let delta = cursor.varint()?;
            let relative = previous
                .checked_add(delta)
                .ok_or(PeCxxEhError::ValueOutOfRange {
                    what: "IP delta",
                    func_info_rva,
                    value: u64::from(previous) + u64::from(delta),
                })?;
            let ip_rva =
                segment_start
                    .checked_add(relative)
                    .ok_or(PeCxxEhError::ValueOutOfRange {
                        what: "IP",
                        func_info_rva,
                        value: u64::from(segment_start) + u64::from(relative),
                    })?;
            let state = ip_state_of(cursor.varint()?, func_info_rva)?;
            ip_to_state.push(IpToState::new(ip_rva, state));
            previous = relative;
        }
        Ok(count as usize)
    };
    if header & 0x02 != 0 {
        if ip_to_state_rva == 0 {
            return Err(PeCxxEhError::SeparatedMapZero { func_info_rva });
        }
        let mut cursor = Cursor::new(
            memory,
            above(base, ip_to_state_rva, "separated IP-to-state map")?,
            func_info_rva,
            "separated IP-to-state map",
        );
        let count = cursor.varint()?;
        ceiling(
            "separated segments",
            func_info_rva,
            u64::from(count),
            u64::from(MAX_CXX_EH_SEGMENTS),
        )?;
        let mut segments = Vec::new();
        for _ in 0..count {
            let start_rva = cursor.u32()?;
            let map_rva = cursor.u32()?;
            segments.push((start_rva, map_rva));
        }
        for (start_rva, map_rva) in segments {
            let entries = read_ip_map(map_rva, start_rva)?;
            separated_segments.push(SeparatedSegment::new(start_rva, map_rva, entries));
        }
    } else {
        read_ip_map(ip_to_state_rva, function_begin_rva)?;
    }

    name_the_caught(memory, base, 8, &mut try_blocks);
    Ok(FuncInfo4 {
        rva: func_info_rva,
        header,
        bbt_flags,
        frame_disp,
        unwind_map,
        try_blocks,
        ip_to_state,
        separated_segments,
        unwind_map_rva,
        try_block_map_rva,
        ip_to_state_rva,
    })
}

/// What an x86 `__ehhandler$` thunk names: the FuncInfo it loads into
/// `eax` and the `___CxxFrameHandler3` it jumps to. `#[non_exhaustive]`
/// like its siblings, so build one with [`X86EhThunk::new`] (fix round 1,
/// L3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct X86EhThunk {
    /// The `mov eax, imm32` operand: the FuncInfo's absolute VA.
    pub func_info_va: u32,
    /// The FuncInfo's RVA against the base the thunk was read above.
    pub func_info_rva: u32,
    /// The `jmp rel32` target's RVA — `___CxxFrameHandler3`, or the `FF 25`
    /// import thunk that jumps to it; a name question for the caller.
    pub jump_target_rva: u32,
    /// Where the `mov` sits, from the thunk's start: `0` for a plain thunk,
    /// past the `__security_check_cookie` call for a `/GS` one.
    pub mov_offset: usize,
}

impl X86EhThunk {
    /// A thunk with every field named.
    pub fn new(
        func_info_va: u32,
        func_info_rva: u32,
        jump_target_rva: u32,
        mov_offset: usize,
    ) -> Self {
        X86EhThunk {
            func_info_va,
            func_info_rva,
            jump_target_rva,
            mov_offset,
        }
    }
}

/// The search bound of [`x86_eh_thunk`], from the registry.
pub use crate::limits::MAX_X86_EH_THUNK_BYTES;

/// The x86 form of "which FuncInfo does this function have": PE32 has no
/// `.pdata`, and a function's C++ handler is a per-function
/// `__ehhandler$<name>` thunk, registered from the prologue, whose body is
/// `mov eax, <FuncInfo VA>; jmp ___CxxFrameHandler3` — behind a
/// `__security_check_cookie` call under `/GS` (measured 2026-09-19 on
/// `hierarchy.cpp` x86: `B8 B8 50 00 10 E9 5B FE FF FF` at `0x3D63`, after
/// `8B 54 24 08 8D 42 0C 8B 4A C0 33 C8 E8 …`). This reads that tail from
/// the thunk at `base + thunk_rva`: the first `B8 imm32` immediately followed
/// by `E9 rel32` within [`MAX_X86_EH_THUNK_BYTES`], with `imm32` above
/// `base`. `None` when the bytes do not have that shape — a thunk of
/// another kind, or not a thunk. The FuncInfo itself is then
/// [`read_func_info3`] with [`Layout::X86Absolute`]; whether the jump
/// target is really `___CxxFrameHandler3` is the caller's name resolver's
/// question.
pub fn x86_eh_thunk(memory: &dyn MemoryTrait, base: u64, thunk_rva: u32) -> Option<X86EhThunk> {
    let address = base.checked_add(u64::from(thunk_rva))?;
    let mut window = [0u8; MAX_X86_EH_THUNK_BYTES];
    let mut got = 0;
    // One read of the whole window when all of it is readable (task
    // X86-SMALLPERF: x86 discovery asks this of every relocated pointer into
    // code, and 64 one-byte reads were 5 % of its time on small images); a
    // window that is not, or whose end passes the address space, is read
    // byte by byte as before, so the bytes and the stop are the same.
    if address.checked_add(window.len() as u64).is_some()
        && memory.read(address, &mut window).is_ok()
    {
        got = window.len();
    }
    while got < window.len() {
        match memory.read_u8(address.checked_add(got as u64)?) {
            Ok(byte) => {
                window[got] = byte;
                got += 1;
            }
            Err(_) => break,
        }
    }
    let bytes = &window[..got];
    for offset in 0..bytes.len().saturating_sub(9) {
        if bytes[offset] != 0xB8 || bytes[offset + 5] != 0xE9 {
            continue;
        }
        let imm = u32::from_le_bytes(bytes[offset + 1..offset + 5].try_into().ok()?);
        let Some(func_info_rva) = u64::from(imm)
            .checked_sub(base)
            .and_then(|rva| u32::try_from(rva).ok())
        else {
            continue;
        };
        let disp = i32::from_le_bytes(bytes[offset + 6..offset + 10].try_into().ok()?);
        let jump_target_rva =
            u32::try_from(i64::from(thunk_rva) + offset as i64 + 10 + i64::from(disp)).ok()?;
        return Some(X86EhThunk::new(imm, func_info_rva, jump_target_rva, offset));
    }
    None
}

/// A v4 try-block state as stored (`tryLow`/`tryHigh`/`catchHigh` are
/// written raw by `compTryBlockMap`). Refused above `i32::MAX`.
fn state_of(raw: u32, what: &'static str, func_info_rva: u32) -> Typed<i32> {
    i32::try_from(raw).map_err(|_| PeCxxEhError::ValueOutOfRange {
        what,
        func_info_rva,
        value: u64::from(raw),
    })
}

/// A v4 IP-map state as stored: `EHstate + 1`, so that `-1` is `0`
/// (`compIP2State` / `decompIP2State`).
fn ip_state_of(raw: u32, func_info_rva: u32) -> Typed<i32> {
    i32::try_from(i64::from(raw) - 1).map_err(|_| PeCxxEhError::ValueOutOfRange {
        what: "state + 1",
        func_info_rva,
        value: u64::from(raw),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use remu64::memory::{OwnedMemory, Permission};

    fn memory_with(base: u64, bytes: &[u8]) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        memory
            .map(base, 0x2000, Permission::READ | Permission::WRITE)
            .expect("map");
        memory.write(base, bytes).expect("write");
        memory
    }

    /// A descriptor's name is read after its two pointers, and only a `.`-led text name
    /// ending in a zero within the cap is one; the rest say why not.
    #[test]
    fn a_caught_type_is_read_from_its_descriptor_or_says_why_not() {
        let base = 0x10_000;
        let descriptor = |name: &[u8], pointer: usize| {
            let mut bytes = vec![0u8; 0x100 + 2 * pointer];
            bytes.extend_from_slice(name);
            memory_with(base, &bytes)
        };
        let named = |memory: &OwnedMemory, pointer: u64| caught_type(memory, base, 0x100, pointer);

        assert_eq!(
            named(&descriptor(b"", 4), 4),
            CaughtType::Unknown {
                descriptor_rva: 0x100,
                reason: CaughtTypeGap::NotADescriptor,
            }
        );
        assert_eq!(
            caught_type(&descriptor(b"", 4), base, 0, 4),
            CaughtType::Any
        );
        for pointer in [4, 8] {
            let memory = descriptor(b".?AVexception@std@@\0", pointer as usize);
            assert_eq!(
                named(&memory, pointer),
                CaughtType::Type {
                    descriptor_rva: 0x100,
                    raw_name: ".?AVexception@std@@".into(),
                    name: Some("class std::exception".into()),
                }
            );
        }
        // Read at the wrong width, the name begins inside `spare`.
        let wrong = named(&descriptor(b".H\0", 8), 4);
        assert_eq!(
            wrong,
            CaughtType::Unknown {
                descriptor_rva: 0x100,
                reason: CaughtTypeGap::NotADescriptor,
            }
        );
        for name in [&b"H\0"[..], b".H\x01\0", b". \0", b".\xC3\xA9\0"] {
            let reason = match named(&descriptor(name, 4), 4) {
                CaughtType::Unknown { reason, .. } => reason,
                other => panic!("{name:x?}: {other:?}"),
            };
            assert_eq!(reason, CaughtTypeGap::NotADescriptor, "{name:x?}");
        }
        // A name the demangler refuses keeps its bytes.
        let refused = named(&descriptor(b".?AV\0", 4), 4);
        assert!(
            matches!(&refused, CaughtType::Type { raw_name, name: None, .. } if raw_name == ".?AV"),
            "{refused:?}"
        );

        // Short of the end of the mapping, read byte by byte.
        let mut tail = vec![0u8; 0x2000];
        tail[0x2000 - 3..].copy_from_slice(b".H\0");
        let memory = memory_with(base, &tail);
        let at_end = caught_type(&memory, base, 0x2000 - 3 - 8, 4);
        assert!(
            matches!(at_end, CaughtType::Type { ref raw_name, .. } if raw_name == ".H"),
            "{at_end:?}"
        );
        // No zero before the mapping ends.
        tail[0x2000 - 1] = b'X';
        let memory = memory_with(base, &tail);
        assert_eq!(
            caught_type(&memory, base, 0x2000 - 3 - 8, 4),
            CaughtType::Unknown {
                descriptor_rva: 0x2000 - 3 - 8,
                reason: CaughtTypeGap::Unreadable,
            }
        );
        // No zero within the cap.
        let mut long = vec![b'.'];
        long.resize(crate::limits::MAX_MSVC_MANGLED_LENGTH + 10, b'A');
        long.push(0);
        let mut memory = OwnedMemory::new();
        memory
            .map(base, 0x2000, Permission::READ | Permission::WRITE)
            .expect("map");
        memory.write(base + 0x108, &long).expect("write");
        assert_eq!(
            caught_type(&memory, base, 0x100, 4),
            CaughtType::Unknown {
                descriptor_rva: 0x100,
                reason: CaughtTypeGap::NameTooLong,
            }
        );
        // A name exactly at the cap is read.
        let mut at_cap = vec![b'.'];
        at_cap.resize(crate::limits::MAX_MSVC_MANGLED_LENGTH, b'A');
        at_cap.push(0);
        memory.write(base + 0x108, &at_cap).expect("write");
        assert!(matches!(
            caught_type(&memory, base, 0x100, 4),
            CaughtType::Type { .. }
        ));
    }

    #[test]
    fn the_adjectives_are_decoded_one_by_one() {
        let all = CatchAdjectives::of(u32::MAX);
        assert!(all.is_const && all.is_volatile && all.is_unaligned && all.is_reference);
        assert!(
            all.is_resumable && all.is_std_dot_dot && all.is_bad_alloc_compat && all.is_complus
        );
        assert_eq!(
            all.other,
            !(0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x40 | 0x80 | 0x8000_0000)
        );
        assert_eq!(CatchAdjectives::of(0), CatchAdjectives::default());
        assert_eq!(CatchAdjectives::of(0x20).other, 0x20);
        let reference = CatchAdjectives::of(HT_IS_REFERENCE | HT_IS_CONST);
        assert!(reference.is_reference && reference.is_const && !reference.is_volatile);
        assert_eq!(reference.other, 0);
    }

    // `getNETencoded` is **not** transcribed here: the copy that matters
    // is the one in `tests/pe_cxx_eh_test.rs`, which is an external check
    // on this decoder rather than a second statement of it, and two
    // transcriptions of the same header table can drift apart unnoticed
    // (fix round 1, L4). The two tests that needed an encoder — the varint
    // round trip at every length and the unwind-offset refusal — live
    // there with it.

    #[test]
    fn a_v3_magic_outside_the_three_is_refused_by_name() {
        let base = 0x1000;
        let mut bytes = vec![0u8; 40];
        bytes[..4].copy_from_slice(&0x1993_0523u32.to_le_bytes());
        let memory = memory_with(base, &bytes);
        let error = read_func_info3_typed(&memory, base, 0, Layout::X64Relative).unwrap_err();
        assert!(
            matches!(
                error,
                PeCxxEhError::BadMagic {
                    magic: 0x1993_0523,
                    ..
                }
            ),
            "{error}"
        );
        assert!(error.to_string().contains("0x19930523"));
    }

    #[test]
    fn a_v3_state_count_above_the_ceiling_is_refused_before_allocating() {
        let base = 0x1000;
        let mut bytes = vec![0u8; 40];
        bytes[..4].copy_from_slice(&EH_MAGIC_NUMBER3.to_le_bytes());
        bytes[4..8].copy_from_slice(&(MAX_CXX_EH_STATES + 1).to_le_bytes());
        let memory = memory_with(base, &bytes);
        let error = read_func_info3_typed(&memory, base, 0, Layout::X64Relative).unwrap_err();
        assert!(
            matches!(
                error,
                PeCxxEhError::AboveCeiling {
                    what: "states",
                    count,
                    ..
                } if count == u64::from(MAX_CXX_EH_STATES) + 1
            ),
            "{error}"
        );
    }

    #[test]
    fn a_v4_header_with_the_reserved_bit_is_refused() {
        let base = 0x1000;
        let memory = memory_with(base, &[0x80, 0, 0, 0, 0]);
        let error = read_func_info4_typed(&memory, base, 0, 0).unwrap_err();
        assert!(
            matches!(error, PeCxxEhError::ReservedHeaderBit { header: 0x80, .. }),
            "{error}"
        );
    }

    #[test]
    fn every_refusal_prints_a_sentence_with_its_numbers() {
        let error = PeCxxEhError::AboveCeiling {
            what: "try blocks",
            func_info_rva: 0x1234,
            count: 70_000,
            cap: 65_536,
        };
        let text = error.to_string();
        assert!(
            text.contains("0x1234") && text.contains("70000") && text.contains("65536"),
            "{text}"
        );
        let wrapped = anyhow::Error::from(error.clone());
        assert_eq!(wrapped.to_string(), text);
        assert_eq!(wrapped.downcast_ref::<PeCxxEhError>(), Some(&error));
    }
}
