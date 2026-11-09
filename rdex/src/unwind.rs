//! The x64 unwinder: `RtlVirtualUnwind` over a guest memory view.
//!
//! # What it is for
//!
//! x64 exception handling is table-driven, and every consumer of the
//! `.pdata` table — the exception dispatcher, `RtlUnwindEx`, a stack walk,
//! VectRE's call-stack view of a dump — needs the same operation:
//! given a `RUNTIME_FUNCTION`, its `UNWIND_INFO` and a thread's context
//! whose `Rip` is inside the function, produce the **caller's** context.
//! That is [`virtual_unwind`]. Wave 3 proved `rdex` reads the table the host
//! unwinds with and wave 4 let the guest look an entry up; this is the
//! first thing that *follows* `UnwindInfoAddress`, and the only measure of
//! its correctness is the host's own unwinder on the same frame, which is
//! what `tests/virtual_unwind_host_oracle.rs` does: a synthetic stack the
//! host's `RtlVirtualUnwind` and this function both read, compared register
//! for register on 6,417 functions of four shipped `System32` images (every
//! chained or handler-carrying one among them) at three program counters
//! each and under all three handler types, and on hand-built fixtures at
//! every byte.
//!
//! # What it does, in the host's order
//!
//! 1. **The establisher frame.** `Rsp` when the function has no frame
//!    register. With one: the register minus `16 * FrameOffset` once the
//!    frame is established — the pc is at or past `SizeOfProlog`, or the
//!    info is chained, or the pc is at or past the `SET_FPREG` code's
//!    offset — and `Rsp` before that.
//! 2. **A version-1 epilogue is recognised by its bytes, not by any code.**
//!    The host reads the instructions at the pc: an optional
//!    `add rsp, imm8/imm32` or `lea rsp, [frame_register + disp8/disp32]`,
//!    any number of `pop`s, then a return — `ret`, `ret imm16` or `f3 c3`,
//!    but not `f3 c2` —
//!    `jmp [rip + disp32]`, a REX.W-prefixed (`48`–`4f`, not `41`; measured)
//!    indirect `jmp`, or a `jmp rel8/rel32` that leaves the function (or
//!    re-enters it at its beginning). One `f2` (`bnd`) may stand before any
//!    of those, and counts in a jump's length (measured; see
//!    `PREFIX_REPNE`). This is the host's matcher, which is wider than the
//!    epilogue forms Microsoft documents. The pc need not be at an instruction
//!    boundary: at `begin + 1` the host reads whatever bytes are there, and
//!    so does this. If that is what the bytes say, the epilogue is
//!    **emulated forward** — the adjustment applied, each `pop` performed,
//!    the return address popped into `Rip` — and no handler is returned,
//!    whatever the flags say. The prologue codes are not consulted at all
//!    on this path; a register the prologue saved with `SAVE_NONVOL` stays
//!    as it was. **The establisher frame on this path is the stack pointer
//!    at the `ret`** — the return address's slot — when the info has a
//!    frame register, and the incoming `Rsp` when it has none; not the
//!    frame-register base of step 1: the brief had that, the host reports
//!    the slot at every epilogue offset of the canonical fixture, and the
//!    host wins. Measured against the host on the canonical fixture
//!    (`tests/unwind_fixture/mod.rs`) at every byte of the function and on
//!    a frame-register-less one, 2026-09-18. Whether a `jmp rel` leaves the
//!    function is decided as the host decides it: a target outside
//!    `[begin, end)` is a leave unless the entry that contains it chains to
//!    the same primary as this one — which needs the module's table, read
//!    out of guest memory on that path only. A version-2 info takes none of
//!    this path; see below.
//! 3. **Otherwise the prologue is replayed backwards.** The codes are stored
//!    last-instruction-first, and each whose `CodeOffset` is at or below the
//!    pc's offset into the function is undone in that order: a push is
//!    popped, an allocation is released, `SET_FPREG` rebases `Rsp` on the
//!    frame register, a save is restored from the frame base, a machine
//!    frame yields `Rip` and `Rsp` directly. `SET_FPREG` in an info whose
//!    `FrameRegister` is zero, which a hand-written `.setframe rax, 0`
//!    assembles to (14 functions each of `quartz.dll` and
//!    `mfperfhelper.dll`), rebases `Rsp` on `Rax`, less `16 * FrameOffset`,
//!    while step 1 reads the same zero as no frame register: the establisher
//!    frame stays the incoming `Rsp`, and the saves read off that (measured
//!    2026-11-06 on those images and on fixtures). That is the operation on
//!    the context handed in, whatever `Rax` holds; whether a caller can believe
//!    the frame is its own question, and `call_stack` and the dispatcher each
//!    answer it (`Traced`). At `begin` nothing has been
//!    pushed and nothing is replayed: `[Rsp]` is the return address. At
//!    `begin + 1` exactly the codes with `CodeOffset <= 1` replay. A
//!    chained info then continues into its primary's codes, all of them,
//!    up to [`MAX_CHAIN_DEPTH`] deep; a loop is an error naming the depth.
//!    Unless a machine frame supplied it, the return address is popped last
//!    and becomes `Rip`.
//! 4. **The handler** is returned only when the requested
//!    [`HandlerType`]'s flag is set in the **primary's** `UNWIND_INFO` —
//!    the last in the chain, which for an unchained entry is its own — with
//!    the language-specific data's address beside it, **and the pc is at or
//!    past the entry's `SizeOfProlog` or the entry is chained**: inside the
//!    prologue the frame is not established and the host returns no handler
//!    for either type (measured 2026-09-18 at every byte of the canonical
//!    fixture, versions 1 and 2; the brief did not say so), while a chained
//!    fragment's frame is the primary's and already established, so its own
//!    `SizeOfProlog` does not withhold the handler (measured on
//!    `wintrust.dll`'s entry 56, a fragment with a 31-byte prologue of its
//!    own, probed at its `begin`). A chained fragment's info carries
//!    no handler flags of its own, and the host answers for it with the
//!    primary's handler: measured the same day on the chain fixture (the
//!    brief, and the first draft, had the entry's own flags, and the host
//!    returned the primary's handler for the fragment) and on every chained
//!    entry of the four sample images.
//!
//! # Version 2 and `UWOP_EPILOG`
//!
//! A version-2 `UNWIND_INFO` may begin with `UWOP_EPILOG` slots. None of
//! this is in the documentation. The encoding is read off the seven
//! version-2 infos `wintrust.dll` ships (the other three sample images have
//! none) and its meaning to the host is measured on fixtures with one, two
//! and three epilogues, at every byte of each, on 2026-09-18, in
//! `tests/virtual_unwind_host_oracle.rs`:
//!
//! - **The replay loop consumes the slots two at a time** — read as one,
//!   the host's replay swallows the next code's header and executes its
//!   operand as a push: measured, and that is how the count was found —
//!   which is why MSVC pads an odd run with a `0600` slot. The reader keeps
//!   that pairing ([`UnwindCode::Epilog`]).
//! - **The epilogue walk reads them one at a time.** The first slot's
//!   `CodeOffset` is every epilogue's size in bytes — the pops and the
//!   `ret`, not the `add rsp` before them — and its `OpInfo` bit 0 puts
//!   one at `[end - size, end)`. Each following slot whose op nibble is 6
//!   puts another at `[end - distance, end - distance + size)`, the
//!   distance being its twelve bits `OpInfo << 8 | CodeOffset`, and the
//!   first slot that is not op 6 ends the list. The pairing plays no part
//!   in this walk: a later code's size-and-flag slot is a distance like
//!   any other, and its at-end bit means nothing (measured). A distance of
//!   zero, or one reaching past the function's beginning, describes
//!   nothing. The regions are tried in that order and the first containing
//!   the pc answers (measured on overlapping distance regions; the at-end
//!   region's precedence over an overlapping distance region is not, MSVC
//!   emitting no such pair).
//! - **A version-2 info consults no bytes.** With a slot present, a pc
//!   outside every region replays the prologue even when its bytes are
//!   `add rsp; pop; pop; ret`; with no slot at all, every pc does. A
//!   version-1 info with the slots treats them as a no-op and reads the
//!   bytes as always.
//! - **Inside a region**, `e = pc - start`, and the `PUSH_NONVOL` codes in
//!   file order are the pops: each is performed iff `e` is at or before its
//!   first byte, counting a REX pop (register 8 and up) as two bytes and
//!   any other as one; then the return address is popped. No other code
//!   replays — not `ALLOC_*`, not `SET_FPREG`, not a save — and no handler
//!   is returned. (A region MSVC describes holds only pops and the return;
//!   a fixture that puts an `add rsp` inside one gets exactly this
//!   arithmetic from the host, and so from here.) A **chained** fragment
//!   inside its own region pops only its own `PUSH_NONVOL` codes — the
//!   primary's are not walked on this path (measured on a fragment that
//!   pushes r12 and chains to a primary pushing rbp and rbx: the host
//!   popped r12 and returned).
//!
//! # What is not the unwinder's
//!
//! A **leaf function** — a pc in no `RUNTIME_FUNCTION` — is the caller's
//! rule: the return address is at `[Rsp]`, and the dispatcher pops it
//! itself. This function takes an entry and unwinds through it; it does not
//! decide whether one exists. A `RUNTIME_FUNCTION_INDIRECT` entry is the
//! lookup's to resolve ([`crate::winapi::unwind`] does, as the host's
//! `RtlLookupFunctionEntry` does); handed one unresolved, the reader refuses
//! by name. A 32-bit context is refused: x86 has no `.pdata`.
//!
//! # Guest data
//!
//! Every count and offset comes out of guest memory, and every address
//! computed from one is `checked_*` with an error naming what overflowed —
//! a dump that says a frame is at `0xffff_ffff_ffff_fff8` is a dump that
//! gets an error, not a wrapped pointer. The reads themselves are through
//! `memory` only; the host's memory is never consulted, and a stack page
//! the dump did not capture is an error naming the address.

use anyhow::{Context, Result, bail};
use remu64::memory::MemoryTrait;

use crate::pe_exception::{
    PeRuntimeFunction, RUNTIME_FUNCTION_INDIRECT, UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER,
    UNW_FLAG_UHANDLER, UnwindCode, UnwindInfo, far_integer_save_codes, lookup_runtime_function,
    read_pe_exception_directory_from_memory, read_unwind_info, resolve_indirect,
};
use crate::thread_context::ProcessArchitecture;
use crate::thread_context::ThreadContext;

/// Which handler `virtual_unwind` is asked for — the `HandlerType` argument
/// of `RtlVirtualUnwind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerType {
    /// `UNW_FLAG_NHANDLER`: unwind only; no handler is ever returned.
    None,
    /// `UNW_FLAG_EHANDLER`: the exception handler, for dispatch.
    Exception,
    /// `UNW_FLAG_UHANDLER`: the termination handler, for unwinding.
    Unwind,
}

impl HandlerType {
    /// The `UNWIND_INFO.Flags` bit this type asks about; zero for
    /// [`HandlerType::None`], which matches no flag.
    pub fn flag(self) -> u8 {
        match self {
            HandlerType::None => 0,
            HandlerType::Exception => UNW_FLAG_EHANDLER,
            HandlerType::Unwind => UNW_FLAG_UHANDLER,
        }
    }
}

/// What [`virtual_unwind`] produces: the caller's context and the three
/// things `RtlVirtualUnwind` returns beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwound {
    /// The caller's context: `Rip` is the return address, `Rsp` the caller's
    /// stack pointer, every nonvolatile register the prologue saved is
    /// restored. Registers the prologue did not touch are as they came in.
    pub context: ThreadContext,
    /// `EstablisherFrame`: the frame's base — `Rsp` after the prologue, or
    /// the frame register minus its offset — the value handler scope tables
    /// and `RtlUnwindEx`'s target frame are compared against. On the
    /// epilogue paths it is the return address's slot when the info has a
    /// frame register and the incoming `Rsp` when it has none (module docs,
    /// step 2).
    pub establisher_frame: u64,
    /// The handler's address, when the primary's info (the entry's own, or
    /// the end of its chain) has the requested [`HandlerType`]'s flag, the
    /// pc is past the entry's prologue (or the entry is chained), and the
    /// pc is not in an epilogue.
    pub handler: Option<u64>,
    /// The language-specific data's address (the bytes after the handler
    /// RVA), present exactly when `handler` is.
    pub language_data: Option<u64>,
    /// Where each restored nonvolatile came from — what `RtlVirtualUnwind`
    /// writes into a caller's `KNONVOLATILE_CONTEXT_POINTERS`.
    pub restored_from: ContextPointers,
}

/// `KNONVOLATILE_CONTEXT_POINTERS`: for each register the unwind restored,
/// the guest address of the slot it was restored from; `None` for a register
/// the unwind left alone.
///
/// **Measured against the host on 2026-09-18** (the canonical fixture and a
/// `SAVE_XMM128` fixture at every offset, `tests/unwind_host_oracle.rs`):
/// a `PUSH_NONVOL` replay writes the integer slot with the stack address the
/// register was popped from, a `SAVE_NONVOL` with the frame-relative slot,
/// a `SAVE_XMM128` the xmm slot likewise — and **the epilogue path fills
/// them too**: each `pop` the host emulates forward writes the register's
/// slot, which the brief's reading of the documentation did not say. The
/// return address's pop writes nothing, and neither does a machine frame.
///
/// **The one place this says more than the host** (measured 2026-11-06 on
/// `nvcpl.dll` and on a fixture, `tests/virtual_unwind_host_oracle.rs`): the
/// host restores a `UWOP_SAVE_NONVOL_FAR` register and writes **no** integer
/// pointer for it, though `UWOP_SAVE_XMM128_FAR` gets one. The reader folds
/// the far form into [`UnwindCode::SaveNonvol`], so this names the slot there
/// too, which is where the register did come from. A guest is told what the
/// host tells it: `RtlVirtualUnwind`'s shim leaves that slot alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContextPointers {
    /// `IntegerContext[16]`, in encoding order (RAX = 0 … R15 = 15).
    pub integer: [Option<u64>; 16],
    /// `FloatingContext[16]`, XMM0 … XMM15.
    pub xmm: [Option<u64>; 16],
}

impl ContextPointers {
    fn set_integer(&mut self, reg: u8, address: u64) {
        if let Some(slot) = self.integer.get_mut(usize::from(reg)) {
            *slot = Some(address);
        }
    }

    fn set_xmm(&mut self, reg: u8, address: u64) {
        if let Some(slot) = self.xmm.get_mut(usize::from(reg)) {
            *slot = Some(address);
        }
    }
}

/// How many chained infos [`virtual_unwind`] follows before calling the
/// chain a loop. Lives in the ceilings registry since wave 6 (D7);
/// re-exported here because this is the path callers found it at.
pub use crate::limits::MAX_CHAIN_DEPTH;
use crate::limits::MAX_EPILOGUE_POPS;

/// Index of RSP in [`ThreadContext::gpr`].
const GPR_RSP: usize = 4;
/// `Rax`, which is what `SET_FPREG` reads when `FrameRegister` is zero.
const FRAME_REGISTER_ZERO: u8 = 0;
/// How many GPRs a context has, for the message that names a register
/// number out of range.
const GPR_COUNT: usize = 16;

/// The x64 unwinder over a memory view: given a context whose `Rip` is
/// `control_pc` inside `function` of the module at `image_base`, return the
/// caller's context. `handler_type` selects `UNW_FLAG_EHANDLER` /
/// `UNW_FLAG_UHANDLER` as `RtlVirtualUnwind` does. Reads through `memory`
/// (the guest's), never the host's. See the module docs for the order of
/// operations and what was measured.
///
/// `control_pc` must be inside `[begin, end)` of `function` — the entry
/// `RtlLookupFunctionEntry` would have returned for it — and equal to
/// `context.rip` is not required: the dispatcher unwinds frame *n + 1* with
/// the return address it just popped, and the context it hands in is the
/// one it has.
pub fn virtual_unwind(
    memory: &dyn MemoryTrait,
    image_base: u64,
    control_pc: u64,
    function: &PeRuntimeFunction,
    context: &ThreadContext,
    handler_type: HandlerType,
) -> Result<Unwound> {
    virtual_unwind_traced(
        memory,
        image_base,
        control_pc,
        function,
        context,
        handler_type,
    )
    .map(|traced| traced.unwound)
}

/// What [`virtual_unwind`] answered, and what the answer rests on that
/// [`Unwound`] has no field for: two callers need it and the rest of the
/// world does not, so it stays in the crate.
pub(crate) struct Traced {
    /// The answer.
    pub(crate) unwound: Unwound,
    /// The first volatile register the answer was computed from: by
    /// `SET_FPREG`, by a `lea rsp` off it, or as the frame a replayed save is
    /// read from. On the context the unwinder was handed that is the host's
    /// operation; to a stack walk past its first frame it is a value no
    /// unwind restored ([`crate::call_stack`]).
    pub(crate) volatile_read: Option<u8>,
    /// The volatile register [`Unwound::establisher_frame`] was computed from.
    /// Apart from `volatile_read`, because the two have different readers: a
    /// stack walk never uses the establisher frame, so a frame that names such
    /// a register and replays nothing off it still finds its caller, while a
    /// dispatcher hands this value to a language handler and compares it to
    /// `TargetFrame` ([`crate::winapi`]'s `exceptions`).
    pub(crate) establisher_read: Option<u8>,
    /// `ContextPointers.IntegerContext` as the host writes it: what
    /// [`Unwound::restored_from`] says, less each `UWOP_SAVE_NONVOL_FAR`, for
    /// which the host writes nothing ([`ContextPointers`]).
    pub(crate) host_integer: [Option<u64>; 16],
}

/// `Rax`, `Rcx`, `Rdx` and `R8`..`R11`, by encoding number: the registers the
/// Windows x64 calling convention lets a callee leave holding anything.
fn is_volatile(register: u8) -> bool {
    matches!(register, 0..=2 | 8..=11)
}

/// What one unwind noticed on its way, beside the context it changes.
#[derive(Default)]
struct Trace {
    machine_frame: bool,
    restored_from: ContextPointers,
    /// The frame register the establisher frame was read from, when it was.
    established_on: Option<u8>,
    volatile_read: Option<u8>,
    host_integer: [Option<u64>; 16],
}

impl Trace {
    /// The answer has just been computed from `register`.
    fn read_frame_register(&mut self, register: u8) {
        if is_volatile(register) && self.volatile_read.is_none() {
            self.volatile_read = Some(register);
        }
    }

    /// The answer has just been read off the establisher frame.
    fn read_establisher_frame(&mut self) {
        if let Some(register) = self.established_on {
            self.read_frame_register(register);
        }
    }

    /// `reg` came from `address`, by any code but a far save.
    fn restored_integer(&mut self, reg: u8, address: u64) {
        self.restored_from.set_integer(reg, address);
        if let Some(slot) = self.host_integer.get_mut(usize::from(reg)) {
            *slot = Some(address);
        }
    }
}

/// A dependency reached before an unwind failed. Keeping it as typed
/// error context lets a stack walk reject stale volatile registers even
/// when the subsequent save/return-address read could not complete.
#[derive(Debug)]
pub(crate) struct VolatileFrameDependency {
    pub(crate) register: u8,
}

impl std::fmt::Display for VolatileFrameDependency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unwind depends on volatile register {}", self.register)
    }
}

/// [`virtual_unwind`], with what its answer rests on, including on error.
pub(crate) fn virtual_unwind_traced(
    memory: &dyn MemoryTrait,
    image_base: u64,
    control_pc: u64,
    function: &PeRuntimeFunction,
    context: &ThreadContext,
    handler_type: HandlerType,
) -> Result<Traced> {
    let mut trace = Trace::default();
    virtual_unwind_traced_inner(
        memory,
        image_base,
        control_pc,
        function,
        context,
        handler_type,
        &mut trace,
    )
    .map_err(|error| match trace.volatile_read {
        Some(register) => error.context(VolatileFrameDependency { register }),
        None => error,
    })
}

fn virtual_unwind_traced_inner(
    memory: &dyn MemoryTrait,
    image_base: u64,
    control_pc: u64,
    function: &PeRuntimeFunction,
    context: &ThreadContext,
    handler_type: HandlerType,
    trace: &mut Trace,
) -> Result<Traced> {
    if context.architecture() != ProcessArchitecture::X64 {
        bail!(
            "virtual_unwind was handed a {:?} context; x86 has no .pdata and its frames are unwound through the FS:[0] handler chain, not through RUNTIME_FUNCTIONs",
            context.architecture()
        );
    }
    let function_start = image_base
        .checked_add(u64::from(function.begin))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "RUNTIME_FUNCTION {function:?} of the module at {image_base:#x}: its begin does not fit above the base"
            )
        })?;
    let function_end = image_base
        .checked_add(u64::from(function.end))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "RUNTIME_FUNCTION {function:?} of the module at {image_base:#x}: its end does not fit above the base"
            )
        })?;
    if control_pc < function_start || control_pc >= function_end {
        bail!(
            "control pc {control_pc:#x} is not inside RUNTIME_FUNCTION {function:?} of the module at {image_base:#x} ([{function_start:#x}, {function_end:#x})); the entry to unwind with is the one that contains the pc"
        );
    }
    // Inside the entry, so the offset fits: an entry spans less than 4 GiB.
    let prolog_offset = u32::try_from(control_pc - function_start)
        .expect("an offset inside a RUNTIME_FUNCTION fits a u32");

    let info = read_unwind_info(memory, image_base, function.unwind_info)?;
    let mut unwound = context.clone();

    let (establisher_frame, established_on) = establisher_frame(&info, prolog_offset, &unwound)?;
    trace.established_on = established_on;

    if let Some(epilogue) = epilogue_at(memory, image_base, control_pc, function, &info)? {
        let establisher_frame = emulate_epilogue(memory, &epilogue, &info, &mut unwound, trace)?;
        let host_integer = trace.restored_from.integer;
        return Ok(Traced {
            unwound: Unwound {
                context: unwound,
                establisher_frame,
                handler: None,
                language_data: None,
                restored_from: std::mem::take(&mut trace.restored_from),
            },
            volatile_read: trace.volatile_read,
            // The frame here is the stack pointer at the `ret`, so it rests on
            // a frame register only by the `lea rsp` that got it there, and
            // with no frame register it is the incoming `Rsp`.
            establisher_read: info.frame_register.and(trace.volatile_read),
            host_integer,
        });
    }

    let mut current = info.clone();
    let mut current_rva = function.unwind_info;
    let mut current_offset = prolog_offset;
    let mut depth = 0usize;
    loop {
        replay_prologue(
            memory,
            image_base,
            current_rva,
            &current,
            current_offset,
            establisher_frame,
            &mut unwound,
            trace,
        )?;
        let Some(parent) = current.chained else {
            break;
        };
        if depth == MAX_CHAIN_DEPTH {
            bail!(
                "RUNTIME_FUNCTION {function:?} of the module at {image_base:#x}: its UNWIND_INFO chain is more than {MAX_CHAIN_DEPTH} deep (the entry at depth {MAX_CHAIN_DEPTH} chains to {parent:?}), which is a loop, not a function"
            );
        }
        // The static reader of the same shape, `pe_exception::chain_parent`,
        // resolves an indirect parent the way a *lookup* would and names a
        // primary for it; this walk refuses it because ntdll's chain walk
        // reads the chained copy's `UnwindData` as-is and what that yields
        // has not been measured (final review, L2). One fixture registered
        // with `RtlAddFunctionTable` decides which of the two the host does.
        if parent.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            bail!(
                "RUNTIME_FUNCTION {function:?} of the module at {image_base:#x} chains at depth {depth} to {parent:?}, whose UnwindInfoAddress carries RUNTIME_FUNCTION_INDIRECT; no shipped image in the oracle sample chains to an indirect entry, and what the host does with one has not been measured"
            );
        }
        current = read_unwind_info(memory, image_base, parent.unwind_info).with_context(|| {
            format!("following the chain of RUNTIME_FUNCTION {function:?} at depth {depth}")
        })?;
        current_rva = parent.unwind_info;
        // The primary's prologue ran to completion before the fragment was
        // reached: every one of its codes replays.
        current_offset = u32::MAX;
        depth += 1;
    }

    if !trace.machine_frame {
        let rsp = unwound.gpr[GPR_RSP];
        unwound.rip = memory
            .read_u64(rsp)
            .with_context(|| format!("reading the return address at [rsp] = {rsp:#x}"))?;
        unwound.gpr[GPR_RSP] = rsp.checked_add(8).ok_or_else(|| {
            anyhow::anyhow!("popping the return address from {rsp:#x} wraps the stack pointer")
        })?;
    }

    // `current` is now the primary's info — the entry's own when nothing
    // chained — and the handler is its, unless the pc is still inside the
    // entry's prologue. Both measured: see the module docs, step 4.
    let primary = current;
    let past_prologue =
        info.flags & UNW_FLAG_CHAININFO != 0 || prolog_offset >= u32::from(info.size_of_prolog);
    let (handler, language_data) = if past_prologue && primary.flags & handler_type.flag() != 0 {
        let handler = primary
            .handler_rva
            .and_then(|rva| image_base.checked_add(u64::from(rva)));
        let language_data = primary
            .language_data_rva
            .and_then(|rva| image_base.checked_add(u64::from(rva)));
        if handler.is_none() || language_data.is_none() {
            bail!(
                "RUNTIME_FUNCTION {function:?} of the module at {image_base:#x}: the primary's handler RVA {:?} does not fit above the base",
                primary.handler_rva
            );
        }
        (handler, language_data)
    } else {
        (None, None)
    };

    Ok(Traced {
        unwound: Unwound {
            context: unwound,
            establisher_frame,
            handler,
            language_data,
            restored_from: std::mem::take(&mut trace.restored_from),
        },
        volatile_read: trace.volatile_read,
        establisher_read: established_on.filter(|register| is_volatile(*register)),
        host_integer: trace.host_integer,
    })
}

/// The frame register's value minus `16 * offset`.
fn frame_base(context: &ThreadContext, register: u8, offset: u8) -> Result<u64> {
    let value = gpr(context, register)?;
    value
        .checked_sub(u64::from(offset) * 16)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "the frame register (register {register}) holds {value:#x}, below the {} bytes its FrameOffset subtracts",
                u64::from(offset) * 16
            )
        })
}

/// `context.gpr[register]`, for a register number that came out of guest
/// data.
fn gpr(context: &ThreadContext, register: u8) -> Result<u64> {
    context
        .gpr
        .get(usize::from(register))
        .copied()
        .ok_or_else(|| anyhow::anyhow!("register number {register} is not one of the sixteen GPRs"))
}

/// `EstablisherFrame`, by the host's rule — see the module docs, step 1 —
/// and the frame register it came from, when it did.
fn establisher_frame(
    info: &UnwindInfo,
    prolog_offset: u32,
    context: &ThreadContext,
) -> Result<(u64, Option<u8>)> {
    let rsp = context.gpr[GPR_RSP];
    let Some((register, offset)) = info.frame_register else {
        return Ok((rsp, None));
    };
    let established = prolog_offset >= u32::from(info.size_of_prolog)
        || info.flags & UNW_FLAG_CHAININFO != 0
        || match info
            .codes
            .iter()
            .find(|code| matches!(code, UnwindCode::SetFpreg { .. }))
        {
            Some(set_fpreg) => prolog_offset >= u32::from(set_fpreg.offset()),
            // A frame register with no SET_FPREG code is an info no compiler
            // emits; the host would read the byte after the last code as the
            // offset to compare. Not established is the answer that does not
            // depend on that byte.
            None => false,
        };
    if established {
        Ok((frame_base(context, register, offset)?, Some(register)))
    } else {
        Ok((rsp, None))
    }
}

/// `FrameOffset` of the `UNWIND_INFO` at `info_rva`, read from its byte: the
/// reader keeps it only beside a `FrameRegister` that is not zero.
fn frame_offset_at(memory: &dyn MemoryTrait, image_base: u64, info_rva: u32) -> Result<u8> {
    let address = image_base
        .checked_add(u64::from(info_rva))
        .and_then(|info| info.checked_add(3))
        .ok_or_else(|| anyhow::anyhow!("the UNWIND_INFO at RVA {info_rva:#x} is not an address"))?;
    let byte = memory
        .read_u8(address)
        .with_context(|| format!("reading FrameOffset at {address:#x}"))?;
    Ok(byte >> 4)
}

/// Undo the codes of `info` whose offset the pc has passed, in file order.
#[allow(clippy::too_many_arguments)]
fn replay_prologue(
    memory: &dyn MemoryTrait,
    image_base: u64,
    info_rva: u32,
    info: &UnwindInfo,
    prolog_offset: u32,
    frame_base_address: u64,
    context: &mut ThreadContext,
    trace: &mut Trace,
) -> Result<()> {
    let far_saves = if info
        .codes
        .iter()
        .any(|code| matches!(code, UnwindCode::SaveNonvol { .. }))
    {
        far_integer_save_codes(memory, image_base, info_rva)?
    } else {
        Vec::new()
    };
    let at = |address: u64, what: &str| -> Result<u64> {
        memory
            .read_u64(address)
            .with_context(|| format!("reading {what} at {address:#x}"))
    };
    for (index, code) in info.codes.iter().enumerate() {
        if u32::from(code.offset()) > prolog_offset {
            continue;
        }
        let rsp = context.gpr[GPR_RSP];
        match *code {
            UnwindCode::PushNonvol { reg, .. } => {
                let value = at(rsp, &format!("the pushed register {reg}"))?;
                *context.gpr.get_mut(usize::from(reg)).ok_or_else(|| {
                    anyhow::anyhow!("PUSH_NONVOL names register {reg}, not one of the sixteen")
                })? = value;
                trace.restored_integer(reg, rsp);
                context.gpr[GPR_RSP] = rsp.checked_add(8).ok_or_else(|| {
                    anyhow::anyhow!("popping register {reg} from {rsp:#x} wraps the stack pointer")
                })?;
            }
            UnwindCode::AllocLarge { size, .. } | UnwindCode::AllocSmall { size, .. } => {
                context.gpr[GPR_RSP] = rsp.checked_add(u64::from(size)).ok_or_else(|| {
                    anyhow::anyhow!(
                        "releasing {size:#x} bytes of frame above {rsp:#x} wraps the stack pointer"
                    )
                })?;
            }
            UnwindCode::SetFpreg { .. } => {
                // `FrameRegister` zero is `Rax` to this op, as it is not to
                // the establisher frame (module docs, step 3).
                let (register, offset) = match info.frame_register {
                    Some(frame) => frame,
                    None => (
                        FRAME_REGISTER_ZERO,
                        frame_offset_at(memory, image_base, info_rva)?,
                    ),
                };
                trace.read_frame_register(register);
                context.gpr[GPR_RSP] = frame_base(context, register, offset)?;
            }
            UnwindCode::SaveNonvol { reg, disp, .. } => {
                trace.read_establisher_frame();
                let address = frame_base_address.checked_add(u64::from(disp)).ok_or_else(|| {
                    anyhow::anyhow!("SAVE_NONVOL's slot at frame {frame_base_address:#x} + {disp:#x} is not an address")
                })?;
                let value = at(address, &format!("the saved register {reg}"))?;
                *context.gpr.get_mut(usize::from(reg)).ok_or_else(|| {
                    anyhow::anyhow!("SAVE_NONVOL names register {reg}, not one of the sixteen")
                })? = value;
                if far_saves.contains(&index) {
                    trace.restored_from.set_integer(reg, address);
                } else {
                    trace.restored_integer(reg, address);
                }
            }
            UnwindCode::SaveXmm128 { reg, disp, .. } => {
                trace.read_establisher_frame();
                let address = frame_base_address.checked_add(u64::from(disp)).ok_or_else(|| {
                    anyhow::anyhow!("SAVE_XMM128's slot at frame {frame_base_address:#x} + {disp:#x} is not an address")
                })?;
                let mut bytes = [0u8; 16];
                memory
                    .read(address, &mut bytes)
                    .with_context(|| format!("reading the saved xmm{reg} at {address:#x}"))?;
                *context.xmm.get_mut(usize::from(reg)).ok_or_else(|| {
                    anyhow::anyhow!("SAVE_XMM128 names xmm{reg}, not one of the sixteen")
                })? = u128::from_le_bytes(bytes);
                trace.restored_from.set_xmm(reg, address);
            }
            UnwindCode::PushMachframe { error_code, .. } => {
                trace.machine_frame = true;
                let skip = if error_code { 8 } else { 0 };
                let return_address = rsp.checked_add(skip).ok_or_else(|| {
                    anyhow::anyhow!(
                        "the machine frame's return address slot above {rsp:#x} is not an address"
                    )
                })?;
                let stack_slot = rsp.checked_add(skip + 24).ok_or_else(|| {
                    anyhow::anyhow!("the machine frame's RSP slot above {rsp:#x} is not an address")
                })?;
                context.rip = at(return_address, "the machine frame's RIP")?;
                context.gpr[GPR_RSP] = at(stack_slot, "the machine frame's RSP")?;
            }
            UnwindCode::Epilog { .. } => {}
        }
    }
    Ok(())
}

// ===========================================================================
// Epilogues: recognised by their bytes (version 1) or described (version 2)
// ===========================================================================

/// How an epilogue begins, before its pops — the form as well as the
/// value, because the form is what the oracle's per-form census counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackAdjust {
    /// No adjustment: the epilogue starts with its pops or its return.
    None,
    /// `add rsp, imm` (sign-extended); `wide` for the imm32 encoding.
    Add {
        /// The immediate.
        imm: i64,
        /// `48 81 c4 imm32` rather than `48 83 c4 imm8`.
        wide: bool,
    },
    /// `lea rsp, [frame_register + disp]` (sign-extended); `wide` for the
    /// disp32 encoding, `register` the frame register the `lea` named
    /// (8 and up carry REX.B).
    Lea {
        /// The frame register, in encoding order.
        register: u8,
        /// The displacement.
        disp: i64,
        /// `disp32` rather than `disp8`.
        wide: bool,
    },
}

impl StackAdjust {
    /// The form's name, as the oracle's census prints it.
    pub fn form(&self) -> &'static str {
        match self {
            StackAdjust::None => "no adjustment",
            StackAdjust::Add { wide: false, .. } => "add rsp, imm8",
            StackAdjust::Add { wide: true, .. } => "add rsp, imm32",
            StackAdjust::Lea {
                register,
                wide: false,
                ..
            } if *register >= 8 => "lea rsp, [r8-r15 + disp8] (REX.B)",
            StackAdjust::Lea {
                register,
                wide: true,
                ..
            } if *register >= 8 => "lea rsp, [r8-r15 + disp32] (REX.B)",
            StackAdjust::Lea { wide: false, .. } => "lea rsp, [fp + disp8]",
            StackAdjust::Lea { wide: true, .. } => "lea rsp, [fp + disp32]",
        }
    }
}

/// How a byte-recognised epilogue ends — one variant per branch of the
/// host's matcher, so the oracle can count which branches the shipped
/// sample reaches. A `bnd` (`f2`) before a jump or before `f3 c3` has no
/// variant: it answers as the form after it (`PREFIX_REPNE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Terminator {
    /// `c3`.
    Ret,
    /// `c2 imm16`.
    RetImm16,
    /// `f3` or `f2` before `c3` or `c2`: the prefix and whether it was `c2`.
    PrefixedRet {
        /// `0xf3` (`rep`) or `0xf2` (`repne`/`bnd`).
        prefix: u8,
        /// `c2 imm16` rather than `c3`.
        imm16: bool,
    },
    /// `eb rel8` to outside the function (or back to its beginning).
    JmpRel8,
    /// `e9 rel32`, likewise.
    JmpRel32,
    /// `ff 25 disp32`: `jmp [rip + disp32]`.
    JmpRipRelative,
    /// `rex.w ff /4`: an indirect jump through a register or memory. The
    /// prefix must carry REX.W (`48`–`4f`); `41 ff e3` is not an epilogue to
    /// the host (measured on the terminator fixtures).
    JmpIndirectRex,
}

impl Terminator {
    /// The form's name, as the oracle's census prints it.
    pub fn form(&self) -> &'static str {
        match self {
            Terminator::Ret => "ret",
            Terminator::RetImm16 => "ret imm16",
            Terminator::PrefixedRet {
                prefix: PREFIX_REP,
                imm16: false,
            } => "f3 ret",
            Terminator::PrefixedRet {
                prefix: PREFIX_REP,
                imm16: true,
            } => "f3 ret imm16",
            Terminator::PrefixedRet { imm16: false, .. } => "f2 ret",
            Terminator::PrefixedRet { imm16: true, .. } => "f2 ret imm16",
            Terminator::JmpRel8 => "jmp rel8 out of the function",
            Terminator::JmpRel32 => "jmp rel32 out of the function",
            Terminator::JmpRipRelative => "jmp [rip + disp32]",
            Terminator::JmpIndirectRex => "rex jmp r/m64",
        }
    }
}

/// An epilogue the host would recognise at a pc. Emulating it is
/// [`virtual_unwind`]'s step 2; [`epilogue_at`], [`StackAdjust`] and
/// [`Terminator`] are public because `tests/virtual_unwind_host_oracle.rs`
/// counts, over the shipped sample, which form of adjustment and which
/// terminator each recognised epilogue took — the matcher's coverage is
/// measured per branch rather than assumed from the fact that the sweep
/// agreed with the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Epilogue {
    /// Version 1: recognised by its bytes — what it does to `Rsp` before
    /// the pops, the registers it pops, in order, and how it ends.
    Bytes {
        /// The adjustment before the pops.
        adjust: StackAdjust,
        /// The popped registers, in encoding order, in the order popped.
        /// Any register: the host's matcher accepts a `pop` of a register
        /// the codes never named (measured on a fixture), and so does this.
        pops: Vec<u8>,
        /// How it ends.
        terminator: Terminator,
    },
    /// Version 2: the pc is inside the region the info's `UWOP_EPILOG` code
    /// describes, `offset` bytes into it. The bytes are not consulted.
    Described {
        /// `pc - (end - size)`.
        offset: u32,
    },
}

const REX_W: u8 = 0x48;
const OP_ADD_IMM8: u8 = 0x83;
const OP_ADD_IMM32: u8 = 0x81;
const OP_LEA: u8 = 0x8d;
const OP_POP: u8 = 0x58;
const OP_RET: u8 = 0xc3;
const OP_RET_IMM16: u8 = 0xc2;
/// `rep` (0xf3) and `repne`/`bnd` (0xf2) before a terminator. The two are
/// **not alike, and this is measured**: `f3` is part of one form, `f3 c3`
/// (`rep ret`), and `f3 c2` is **not** accepted; `f2` is a prefix the host
/// steps over, once, before reading the terminator, so it stands before
/// every form: `f2 c3`, `f2 c2`, `f2 f3 c3`, `f2 eb`, `f2 e9`, `f2 ff 25`
/// and `f2 48 ff /4` are all accepted, and a jump's target counts the prefix
/// in its length. `f2 c2` was first seen on `esent.dll`'s entry 812 at
/// `begin + 1` — one byte into a `call rel32` whose displacement happens
/// to start `f2 c2` — where the host answered with the return address
/// popped and nothing else; the other return cells were then pinned against
/// the host on fixture F1 at every byte
/// (`tests/virtual_unwind_host_oracle.rs`, the terminator fixtures), and
/// the first draft's inference that `f3 c2` would be accepted too was red
/// there: the host replayed the prologue at that pc. The jumps came on
/// 2026-11-06 from `Windows.Media.Protection.PlayReady.dll`'s entry 9087,
/// which begins `f2 e9`, and the rule was then read off every three-byte
/// start of a pc against the host (the matcher sweep, same file).
const PREFIX_REP: u8 = 0xf3;
const PREFIX_REPNE: u8 = 0xf2;
const OP_JMP_REL8: u8 = 0xeb;
const OP_JMP_REL32: u8 = 0xe9;
const OP_JMP_INDIRECT: u8 = 0xff;

/// The bytes at the pc, read one at a time out of guest memory as the scan
/// needs them — the host reads the same bytes, and a byte the guest does not
/// hold is an error naming its address rather than a guess.
struct CodeBytes<'a> {
    memory: &'a dyn MemoryTrait,
    pc: u64,
}

impl CodeBytes<'_> {
    fn at(&self, index: u64) -> Result<u8> {
        let address = self.pc.checked_add(index).ok_or_else(|| {
            anyhow::anyhow!(
                "the instruction byte {index} after the pc {:#x} is not an address",
                self.pc
            )
        })?;
        self.memory.read_u8(address).with_context(|| {
            format!(
                "reading the instruction bytes at {address:#x} (byte {index} after the pc {:#x}) to tell an epilogue from a body",
                self.pc
            )
        })
    }

    fn i8_at(&self, index: u64) -> Result<i64> {
        Ok(i64::from(self.at(index)? as i8))
    }

    fn i32_at(&self, index: u64) -> Result<i64> {
        let bytes = [
            self.at(index)?,
            self.at(index + 1)?,
            self.at(index + 2)?,
            self.at(index + 3)?,
        ];
        Ok(i64::from(i32::from_le_bytes(bytes)))
    }
}

fn is_rex(byte: u8) -> bool {
    byte & 0xf0 == 0x40
}

/// Is the pc in an epilogue, by the host's rules (module docs, step 2)?
/// `Some` describes it; `None` means the prologue codes are to be replayed.
///
/// A version-1 info is asked of the bytes at the pc; a version-2 info of its
/// `UWOP_EPILOG` code, and only of that — measured, a version-2 info with no
/// such code replays the prologue at a pc whose bytes are `pop; pop; ret`.
pub fn epilogue_at(
    memory: &dyn MemoryTrait,
    image_base: u64,
    control_pc: u64,
    function: &PeRuntimeFunction,
    info: &UnwindInfo,
) -> Result<Option<Epilogue>> {
    if info.version == 2 {
        return described_epilogue_at(image_base, control_pc, function, info);
    }
    let bytes = CodeBytes {
        memory,
        pc: control_pc,
    };
    let frame_register = info.frame_register.map_or(0, |(register, _)| register);

    // An optional `add rsp, imm` or `lea rsp, [fp + disp]`.
    let mut next = 0u64;
    let mut adjust = StackAdjust::None;
    let b0 = bytes.at(0)?;
    let b1 = bytes.at(1)?;
    if b0 == REX_W && b1 == OP_ADD_IMM8 && bytes.at(2)? == 0xc4 {
        adjust = StackAdjust::Add {
            imm: bytes.i8_at(3)?,
            wide: false,
        };
        next = 4;
    } else if b0 == REX_W && b1 == OP_ADD_IMM32 && bytes.at(2)? == 0xc4 {
        adjust = StackAdjust::Add {
            imm: bytes.i32_at(3)?,
            wide: true,
        };
        next = 7;
    } else if b0 & 0xfe == REX_W && b1 == OP_LEA {
        let modrm = bytes.at(2)?;
        let register = ((b0 & 1) << 3) | (modrm & 7);
        // Only a `lea` off the info's own frame register: `lea rsp, [rbx +
        // 8]` in a function whose frame register is rbp is not an epilogue
        // to the host (measured on a fixture, at every byte), and a matcher
        // that took any register was green against everything but that
        // fixture.
        if register != 0 && register == frame_register {
            if modrm & 0xf8 == 0x60 {
                adjust = StackAdjust::Lea {
                    register,
                    disp: bytes.i8_at(3)?,
                    wide: false,
                };
                next = 4;
            } else if modrm & 0xf8 == 0xa0 {
                adjust = StackAdjust::Lea {
                    register,
                    disp: bytes.i32_at(3)?,
                    wide: true,
                };
                next = 7;
            }
        }
    }

    // Any number of `pop reg`, to the ceiling: the host's scan has none, and
    // walks as far as the bytes do.
    let mut pops = Vec::new();
    loop {
        let b0 = bytes.at(next)?;
        let pop = if b0 & 0xf8 == OP_POP {
            (b0 & 7, 1)
        } else if is_rex(b0) && bytes.at(next + 1)? & 0xf8 == OP_POP {
            (((b0 & 1) << 3) | (bytes.at(next + 1)? & 7), 2)
        } else {
            break;
        };
        if pops.len() == MAX_EPILOGUE_POPS {
            bail!(
                "the bytes at {control_pc:#x} are more than MAX_EPILOGUE_POPS ({MAX_EPILOGUE_POPS}) `pop`s in a row, a ceiling on this scan's work: the host walks on to whatever ends them, and this refuses by name"
            );
        }
        pops.push(pop.0);
        next += pop.1;
    }

    // One `bnd` the host steps over, which a jump counts in its length.
    let bnd = bytes.at(next)? == PREFIX_REPNE;
    if bnd {
        next += 1;
    }

    // Then a return or a jump that leaves the function.
    let b0 = bytes.at(next)?;
    let terminator = if b0 == OP_RET || b0 == OP_RET_IMM16 {
        let imm16 = b0 == OP_RET_IMM16;
        Some(match (bnd, imm16) {
            (true, _) => Terminator::PrefixedRet {
                prefix: PREFIX_REPNE,
                imm16,
            },
            (false, false) => Terminator::Ret,
            (false, true) => Terminator::RetImm16,
        })
    } else if b0 == PREFIX_REP && bytes.at(next + 1)? == OP_RET {
        Some(Terminator::PrefixedRet {
            prefix: PREFIX_REP,
            imm16: false,
        })
    } else if b0 == OP_JMP_REL8 || b0 == OP_JMP_REL32 {
        let instruction = control_pc.checked_add(next).ok_or_else(|| {
            anyhow::anyhow!("the jump {next} bytes after {control_pc:#x} is not an address")
        })?;
        // The target as an RVA of this image, in signed arithmetic so a
        // backward jump out of the image's front is "outside" rather than
        // a wrapped RVA.
        let target = if b0 == OP_JMP_REL8 {
            instruction as i128 - image_base as i128 + 2 + bytes.i8_at(next + 1)? as i128
        } else {
            instruction as i128 - image_base as i128 + 5 + bytes.i32_at(next + 1)? as i128
        };
        jump_leaves_the_function(memory, image_base, function, info, target)?.then_some(
            if b0 == OP_JMP_REL8 {
                Terminator::JmpRel8
            } else {
                Terminator::JmpRel32
            },
        )
    } else if b0 == OP_JMP_INDIRECT && bytes.at(next + 1)? == 0x25 {
        // `jmp [rip + disp32]`: an import thunk.
        Some(Terminator::JmpRipRelative)
    } else if b0 & 0xf8 == REX_W
        && bytes.at(next + 1)? == OP_JMP_INDIRECT
        && bytes.at(next + 2)? & 0x38 == 0x20
    {
        // A REX.W-prefixed indirect jump: `rex.w jmp r/m64` (`ff /4`); a bare
        // REX.B (`41`) is rejected, as the host rejects it.
        Some(Terminator::JmpIndirectRex)
    } else {
        None
    };

    Ok(terminator.map(|terminator| Epilogue::Bytes {
        adjust,
        pops,
        terminator,
    }))
}

/// The version-2 half of [`epilogue_at`]: the regions the `UWOP_EPILOG`
/// slots describe, by the host's reading of them (module docs, "Version
/// 2"). The first slot gives every region's size and, with its bit 0, one
/// region at `[end - size, end)`; each following slot whose op nibble is 6
/// gives one more at `[end - distance, end - distance + size)`, and the
/// first slot that is not op 6 ends the list. The regions are tried in that
/// order and the first that contains the pc answers. A distance past the
/// function's beginning, or zero (the pad MSVC writes), describes no
/// region.
///
/// The reader stores the slots two to a code, as the host's replay loop
/// consumes them; this walk flattens them back, because the host's region
/// walk does not pair them: a second code's first slot is a distance like
/// any other (measured, fixture E, "one distance then the at-end bit",
/// where the second code's at-end bit meant nothing and its size-and-flag
/// slot read as a distance of 259).
fn described_epilogue_at(
    image_base: u64,
    control_pc: u64,
    function: &PeRuntimeFunction,
    info: &UnwindInfo,
) -> Result<Option<Epilogue>> {
    let Some(regions) = described_epilogues(function, info).map_err(anyhow::Error::msg)? else {
        return Ok(None);
    };
    // Inside the entry by `virtual_unwind`'s check, so this fits a u32.
    let offset_in_function = image_base
        .checked_add(u64::from(function.begin))
        .and_then(|function_start| control_pc.checked_sub(function_start))
        .and_then(|delta| u32::try_from(delta).ok());
    let Some(offset_in_function) = offset_in_function else {
        return Ok(None);
    };
    for start in regions.starts {
        if offset_in_function >= start && offset_in_function - start < regions.size {
            return Ok(Some(Epilogue::Described {
                offset: offset_in_function - start,
            }));
        }
    }
    Ok(None)
}

/// The epilogue regions a version-2 info's `UWOP_EPILOG` slots describe, by
/// the host's reading of them ([`described_epilogue_at`]'s rule, the one
/// walk of those slots): every region's size, and the regions' starts as
/// offsets into `function`, in the order the host tries them — the at-end
/// region first when the first slot's bit 0 is set, then one per distance
/// slot that describes something. `Ok(None)` when the info's first code is
/// not `UWOP_EPILOG` (or it has no codes); `Err` names a function that ends
/// before it begins, or an at-end epilogue larger than the function.
///
/// Shared with [`crate::frame_facts`] (task FACADE4), so the facts a
/// consumer is told and the regions the unwinder honours are one walk.
pub(crate) fn described_epilogues(
    function: &PeRuntimeFunction,
    info: &UnwindInfo,
) -> std::result::Result<Option<DescribedEpilogues>, String> {
    let mut codes = info.codes.iter().map_while(|code| match *code {
        UnwindCode::Epilog {
            offset,
            info,
            operand,
        } => Some((offset, info, operand)),
        _ => None,
    });
    let Some((size, bits, first_operand)) = codes.next() else {
        return Ok(None);
    };
    let size = u32::from(size);
    let length = function
        .end
        .checked_sub(function.begin)
        .ok_or_else(|| format!("RUNTIME_FUNCTION {function:?} ends before it begins"))?;

    let mut starts = Vec::new();
    if bits & 1 != 0 {
        starts.push(length.checked_sub(size).ok_or_else(|| {
            format!(
                "RUNTIME_FUNCTION {function:?}: its UWOP_EPILOG code declares an epilogue of {size} bytes at the end of a {length}-byte function"
            )
        })?);
    }
    let mut slots = vec![first_operand];
    for (offset, info, operand) in codes {
        slots.push(u16::from(offset) | (u16::from(UWOP_EPILOG_OP | (info << 4)) << 8));
        slots.push(operand);
    }
    for slot in slots {
        if (slot >> 8) & 0xf != u16::from(UWOP_EPILOG_OP) {
            break;
        }
        let distance = (u32::from(slot >> 12) << 8) | u32::from(slot & 0xff);
        if let Some(start) = length.checked_sub(distance) {
            starts.push(start);
        }
    }
    Ok(Some(DescribedEpilogues { size, starts }))
}

/// What [`described_epilogues`] reads: one size, and the starts.
pub(crate) struct DescribedEpilogues {
    /// Every region's size in bytes: the first slot's `CodeOffset`.
    pub(crate) size: u32,
    /// The regions' starts, offsets into the function, in the host's order.
    pub(crate) starts: Vec<u32>,
}

/// The op nibble of an `UWOP_EPILOG` slot.
const UWOP_EPILOG_OP: u8 = 6;

/// The host's rule for a `jmp rel` ending a pop sequence: it is an epilogue
/// when the target is outside this entry and inside no entry that chains to
/// the same primary (or is that primary's very beginning), or when it is
/// this entry's own beginning and the entry is not chained.
fn jump_leaves_the_function(
    memory: &dyn MemoryTrait,
    image_base: u64,
    function: &PeRuntimeFunction,
    info: &UnwindInfo,
    target: i128,
) -> Result<bool> {
    let inside = i128::from(function.begin) <= target && target < i128::from(function.end);
    if inside {
        return Ok(target == i128::from(function.begin) && info.flags & UNW_FLAG_CHAININFO == 0);
    }
    let Ok(target_rva) = u32::try_from(target) else {
        // Below the image or 4 GiB past it: no entry of this image holds it.
        return Ok(true);
    };
    match same_function(memory, image_base, function, target_rva)? {
        None => Ok(true),
        Some(primary) => Ok(target_rva == primary.begin),
    }
}

/// `RtlpSameFunction`: the primary entry both `function` and the entry
/// containing `target_rva` chain to, if it is one and the same.
///
/// This reads the module's `.pdata` through the PE headers at `image_base`
/// in guest memory. **On a dump that did not capture the headers (or the
/// table), this is an error, not a decision**: the host would have decided
/// from its loader's inverted function table, and an unwinder that guessed
/// "outside" would hand back a frame that is wrong by every register the
/// prologue saved. So a `jmp rel` at the end of a pop sequence can surface
/// a named `Err` from the middle of a stack walk on a headerless dump — a
/// dispatcher walking frames must expect it there, not only at the reads
/// of the stack itself.
fn same_function(
    memory: &dyn MemoryTrait,
    image_base: u64,
    function: &PeRuntimeFunction,
    target_rva: u32,
) -> Result<Option<PeRuntimeFunction>> {
    let table = read_pe_exception_directory_from_memory(memory, image_base).with_context(|| {
        format!(
            "deciding whether the jump to RVA {target_rva:#x} leaves RUNTIME_FUNCTION {function:?} needs the module's .pdata, read at {image_base:#x}"
        )
    })?;
    let Some(target) = lookup_runtime_function(&table, target_rva) else {
        return Ok(None);
    };
    let target = resolve_indirect(memory, image_base, *target)?;
    let ours = primary_of(memory, image_base, *function)?;
    let theirs = primary_of(memory, image_base, target)?;
    Ok((ours == theirs).then_some(ours))
}

/// `RtlpLookupPrimaryFunctionEntry`: follow the chain to its end. The entry
/// handed in is already resolved (the caller went through
/// `pe_exception::resolve_indirect`); a chained parent that carries
/// `RUNTIME_FUNCTION_INDIRECT` surfaces `read_unwind_info`'s refusal, the
/// same unmeasured shape `virtual_unwind`'s chain loop refuses by name.
fn primary_of(
    memory: &dyn MemoryTrait,
    image_base: u64,
    mut entry: PeRuntimeFunction,
) -> Result<PeRuntimeFunction> {
    let mut depth = 0usize;
    loop {
        let info = read_unwind_info(memory, image_base, entry.unwind_info)?;
        let Some(parent) = info.chained else {
            return Ok(entry);
        };
        if depth == MAX_CHAIN_DEPTH {
            bail!(
                "the UNWIND_INFO chain from {entry:?} is more than {MAX_CHAIN_DEPTH} deep, which is a loop, not a function"
            );
        }
        entry = parent;
        depth += 1;
    }
}

/// Step 2's emulation, in either form, then the return address is popped.
/// Returns the establisher frame the host reports on this path: the stack
/// pointer at the `ret` — the return address's slot — when the info has a
/// frame register, and the incoming `Rsp` when it has none. Measured on both
/// forms (2026-09-18): the canonical fixture (frame register `rbp`) reports
/// the slot at every epilogue offset, and fixture C (no frame register)
/// reports the incoming `Rsp` at every one. Whether the host keys that on
/// the frame register's presence or on the frame having been established is
/// not distinguishable on those fixtures — the two differ only for a
/// prologue whose bytes look like an epilogue before `SET_FPREG`, which no
/// compiler emits — and the presence is what is written here.
///
/// Each emulated `pop` records the register's slot in `restored_from`, as the
/// host does on this path (measured; see [`ContextPointers`]).
fn emulate_epilogue(
    memory: &dyn MemoryTrait,
    epilogue: &Epilogue,
    info: &UnwindInfo,
    context: &mut ThreadContext,
    trace: &mut Trace,
) -> Result<u64> {
    let incoming_rsp = context.gpr[GPR_RSP];
    // Record the dependency before arithmetic or a pop can fail. A stack
    // walk past the captured context must name this stale volatile value
    // even when emulating the epilogue never reaches its return.
    if matches!(
        epilogue,
        Epilogue::Bytes {
            adjust: StackAdjust::Lea { .. },
            ..
        }
    ) {
        trace.read_frame_register(info.frame_register.map_or(0, |(register, _)| register));
    }
    let restored_from = &mut trace.restored_from;
    let mut pop = |context: &mut ThreadContext, register: u8| -> Result<()> {
        let rsp = context.gpr[GPR_RSP];
        let value = memory.read_u64(rsp).with_context(|| {
            format!("reading the epilogue's popped register {register} at {rsp:#x}")
        })?;
        *context.gpr.get_mut(usize::from(register)).ok_or_else(|| {
            anyhow::anyhow!("the epilogue pops register {register}, not one of {GPR_COUNT}")
        })? = value;
        restored_from.set_integer(register, rsp);
        context.gpr[GPR_RSP] = rsp.checked_add(8).ok_or_else(|| {
            anyhow::anyhow!("popping register {register} from {rsp:#x} wraps the stack pointer")
        })?;
        Ok(())
    };
    match epilogue {
        Epilogue::Bytes { adjust, pops, .. } => {
            match *adjust {
                StackAdjust::None => {}
                StackAdjust::Add { imm, .. } => {
                    let rsp = context.gpr[GPR_RSP];
                    context.gpr[GPR_RSP] = rsp.checked_add_signed(imm).ok_or_else(|| {
                        anyhow::anyhow!("the epilogue's `add rsp, {imm:#x}` from {rsp:#x} wraps the stack pointer")
                    })?;
                }
                StackAdjust::Lea { disp, .. } => {
                    // The register is the info's frame register: the scan
                    // accepted the `lea` only because it named that one.
                    let register = info.frame_register.map_or(0, |(register, _)| register);
                    let value = gpr(context, register)?;
                    context.gpr[GPR_RSP] = value.checked_add_signed(disp).ok_or_else(|| {
                        anyhow::anyhow!("the epilogue's `lea rsp, [register {register} + {disp:#x}]` from {value:#x} wraps the stack pointer")
                    })?;
                }
            }
            for &register in pops {
                pop(context, register)?;
            }
        }
        Epilogue::Described { offset } => {
            // Measured 2026-09-18 on three fixtures at every offset (module
            // docs, "Version 2"): the PUSH_NONVOL codes in file order are the
            // pops, each one performed iff the pc is at or before its first
            // byte — a REX pop (register 8 and up) is two bytes, the rest
            // one — and nothing else in the info replays: not an
            // allocation, not SET_FPREG, not a save.
            let mut popped_bytes = 0u32;
            for code in &info.codes {
                let UnwindCode::PushNonvol { reg, .. } = *code else {
                    continue;
                };
                if *offset <= popped_bytes {
                    pop(context, reg)?;
                }
                popped_bytes += if reg >= 8 { 2 } else { 1 };
            }
        }
    }
    let rsp = context.gpr[GPR_RSP];
    context.rip = memory.read_u64(rsp).with_context(|| {
        format!("reading the return address the epilogue returns to at {rsp:#x}")
    })?;
    context.gpr[GPR_RSP] = rsp.checked_add(8).ok_or_else(|| {
        anyhow::anyhow!("popping the return address from {rsp:#x} wraps the stack pointer")
    })?;
    Ok(if info.frame_register.is_some() {
        rsp
    } else {
        incoming_rsp
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_types_map_to_the_unwind_info_flags() {
        assert_eq!(HandlerType::None.flag(), 0);
        assert_eq!(HandlerType::Exception.flag(), UNW_FLAG_EHANDLER);
        assert_eq!(HandlerType::Unwind.flag(), UNW_FLAG_UHANDLER);
    }

    #[test]
    fn a_32_bit_context_is_refused_by_name() {
        let memory = remu64::memory::OwnedMemory::new();
        let context = ThreadContext::from_minidump_context(
            1,
            0,
            &minidump::MinidumpContext::from_raw(minidump::MinidumpRawContext::X86(
                minidump::format::CONTEXT_X86 {
                    context_flags: 0,
                    ..Default::default()
                },
            )),
        )
        .unwrap();
        let function = PeRuntimeFunction {
            begin: 0x1000,
            end: 0x1010,
            unwind_info: 0x2000,
        };
        let error = virtual_unwind(
            &memory,
            0x1_0000_0000,
            0x1_0000_1000,
            &function,
            &context,
            HandlerType::None,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("x86 has no .pdata"), "{error}");
    }

    /// Which volatile register each half of [`Traced`] names, on every way a
    /// frame can touch its frame register: the two differ on a frame that names
    /// one and replays nothing off it, and neither names an ordinary register or
    /// a frame register the unwind never came to.
    #[test]
    fn the_two_dependencies_of_a_traced_unwind_are_kept_apart() {
        use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

        const BASE: u64 = 0x1_0000_0000;
        const FUNCTION: u32 = 0x1000;
        const INFO: u32 = 0x2000;
        const PRIMARY_INFO: u32 = 0x2100;
        const STACK: u64 = 0x2_0000_0000;
        const RCX: u8 = 1;
        const RBX: u8 = 3;
        let alloc = [4u8, 0x42];
        let set_fpreg = [7u8, 0x03];
        let framed = |register: u8| {
            let mut info = vec![1, 7, 2, register];
            info.extend_from_slice(&set_fpreg);
            info.extend_from_slice(&alloc);
            info
        };
        let chained = |register: u8| {
            let mut info = vec![0x21, 0, 0, register];
            for word in [0x0f00u32, 0x0f10, PRIMARY_INFO] {
                info.extend_from_slice(&word.to_le_bytes());
            }
            info
        };
        let nops = [0x90u8; 16];
        // Past the prologue, where the frame is established: an epilogue there
        // still does not read the register unless it says so.
        let add_rsp_ret = [
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        let lea_rsp_ret = [
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x48, 0x8d, 0x61, 0x20, 0xc3,
        ];
        // What it is, the info, the bytes at the function, the pc's offset, and
        // the answer: `volatile_read`, `establisher_read`.
        type Case<'a> = (&'a str, Vec<u8>, &'a [u8], u64, Option<u8>, Option<u8>);
        let cases: [Case<'_>; 7] = [
            ("no save, rcx", chained(RCX), &nops, 8, None, Some(RCX)),
            ("no save, rbx", chained(RBX), &nops, 8, None, None),
            (
                "set_fpreg, rcx",
                framed(RCX),
                &nops,
                8,
                Some(RCX),
                Some(RCX),
            ),
            ("set_fpreg, rbx", framed(RBX), &nops, 8, None, None),
            ("before set_fpreg", framed(RCX), &nops, 0, None, None),
            ("add rsp epilogue", framed(RCX), &add_rsp_ret, 8, None, None),
            (
                "lea rsp epilogue",
                framed(RCX),
                &lea_rsp_ret,
                8,
                Some(RCX),
                Some(RCX),
            ),
        ];
        for (what, info, code, offset, volatile_read, establisher_read) in cases {
            let mut memory = OwnedMemory::new();
            memory.map(BASE, 0x3000, Permission::ALL).unwrap();
            memory.map(STACK, 0x1000, Permission::ALL).unwrap();
            memory.write(BASE + u64::from(FUNCTION), code).unwrap();
            memory.write(BASE + u64::from(INFO), &info).unwrap();
            memory
                .write(BASE + u64::from(PRIMARY_INFO), &[1, 4, 1, 0, 4, 0x42, 0, 0])
                .unwrap();
            let mut context = ThreadContext::new_x64(1, 0);
            context.rip = BASE + u64::from(FUNCTION) + offset;
            context.gpr[GPR_RSP] = STACK + 0x100;
            context.gpr[usize::from(RCX)] = STACK + 0x200;
            context.gpr[usize::from(RBX)] = STACK + 0x300;
            let function = PeRuntimeFunction {
                begin: FUNCTION,
                end: FUNCTION + 0x10,
                unwind_info: INFO,
            };
            let traced = virtual_unwind_traced(
                &memory,
                BASE,
                context.rip,
                &function,
                &context,
                HandlerType::None,
            )
            .unwrap_or_else(|error| panic!("{what}: {error:#}"));
            assert_eq!(traced.volatile_read, volatile_read, "{what}");
            assert_eq!(traced.establisher_read, establisher_read, "{what}");
        }
    }
}
