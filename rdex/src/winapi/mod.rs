//! A minimal Windows API layer for code lifted out of a minidump.
//!
//! # The emulated-import trampoline
//!
//! Dumped user-mode code does not call `NtAllocateVirtualMemory`; it calls
//! `HeapAlloc`. The interesting boundary is therefore not the `SYSCALL`
//! instruction but the *import*, and this module's centre is the trampoline
//! mechanism in [`trampoline`]: a reserved page of guest address space where
//! every registered API owns a 16-byte slot whose first byte is `INT3`. Calling
//! one traps into [`WindowsEnvironment::on_interrupt`], which reads the
//! arguments per the Microsoft x64 ABI, runs a Rust handler, puts the result in
//! RAX, and returns to `[RSP]` exactly as a `ret` would.
//!
//! Guest code reaches a trampoline the same three ways it reaches a real import:
//! by having its address written into an import thunk, by getting it back from
//! [`GetProcAddress`](loader), or by being handed it directly.
//!
//! # Silence is the bug
//!
//! Every path out of here either does the right thing or fails with an error
//! naming what was missing. There is no "return zero and hope": an unregistered
//! trampoline names the API, an unbound syscall names the number, a heap handle
//! from nowhere is refused. A dumped function that quietly returns a wrong
//! answer is worse than one that stops, because nothing downstream can tell.
//!
//! # What this is not
//!
//! It is not Windows. Handlers preserve the volatile registers the ABI says they
//! may destroy, the heap keeps its bookkeeping outside the guest, and an import
//! resolves to a page containing no code. Each divergence is documented where it
//! is made. The goal is that a dumped function which allocates, resolves an
//! import or touches TLS produces the *right answer*, not that a hostile program
//! cannot tell it is being emulated.
//!
//! # What the depth ranking asked for next, and what is refused
//!
//! `docs/plans/production.md`'s X10 item ranks the missing surface by how many
//! of 43,371 shipped entry points *reach* a function within three calls. Each
//! wave takes the next slice by that rank, and each wave meets names it should
//! not implement. Refusing them here, by name and with the reason, is the point:
//! the next reader should not have to re-derive the argument, and a run that
//! stops at an unregistered import naming itself is a better outcome than a
//! plausible answer. What this wave declined, in depth order:
//!
//! * **`CloseHandle` (2,299) and `NtClose` (1,413).** There is no kernel-object
//!   table here, so every handle a guest could close came from somewhere this
//!   layer does not model. `TRUE` would be a lie; `FALSE` with
//!   `ERROR_INVALID_HANDLE` would be *honest and useless*, because the only
//!   guests that reach a `CloseHandle` are ones that got the handle from a
//!   `CreateFile`/`CreateEvent` that already halted. It enters the tree with the
//!   object table, not before. **The object table was built two waves later
//!   and both names are implemented — see [`object`].** The entry condition
//!   held exactly: `CloseHandle` alone was worth 43 entry points and the
//!   objects it can now close carry it to 333.
//! * **`TerminateProcess` (1,547) and `NtTerminateProcess` (713).** These do not
//!   return, and "the guest asked to exit" is a *run outcome* rather than a
//!   return value — it belongs to the executor's stop conditions, next to the
//!   trap handling, not to a handler that has to answer in RAX. **Such an
//!   outcome exists since, for a run with a simulated world — see `world.rs`.**
//! * **`MultiByteToWideChar` (1,271) and `WideCharToMultiByte` (1,083).** Their
//!   answer depends on the code page, and `CP_ACP` is a property of the *host's*
//!   locale, which no shim reads. **Implemented since: the emulated machine has
//!   a locale of its own — see `text.rs`.**
//! * **`InitOnceExecuteOnce` (608).** Its whole contract is that it *calls the
//!   callback*, and a `TRUE` without the call leaves the guest's singleton
//!   uninitialised while telling it the opposite. **Implemented since — see
//!   `waits.rs`.**
//! * **The ETW four** (`EtwEventRegister` 558, `EventWriteTransfer` 525,
//!   `EtwEventWriteTransfer` 485, `EtwTraceMessage` 887). Deferred rather than
//!   refused on principle: with no session enabled the host really does return
//!   `ERROR_SUCCESS` and discard every write, so there is a correct answer here.
//!   What stopped it is that `EtwTraceMessage` is variadic and the write pair
//!   take a descriptor array, so the oracle costs more than the 0.3 coverage
//!   points, and this wave spent that budget on the CRT block instead.
//!   **Taken up and implemented in the wave after — see [`etw`].** Both worries
//!   turned out to be cheap: a variadic Win32 entry point is `__cdecl`, so its
//!   pop is zero and there is no count to get wrong, and an unenabled provider
//!   **does not read the descriptor array either**, so the cost that was being
//!   avoided was the cost of emulating work Windows does not do.
//!
//! # What the wave after that declined, with the measured price of each
//!
//! That wave's rule was that **depth rank is a ceiling, not a value**: every
//! candidate cluster was given its own
//! `remu64-coverage --imports --have <shims + candidate>` run before anything
//! was written, and the number taken was the *marginal* one. The rejections are
//! where that shows, because several of them rank far above what they buy.
//! Gains below are entry points out of 43,371, over a 16,846 baseline.
//!
//! * **`SetUnhandledExceptionFilter` — rank 27 by depth (1,717 entry points),
//!   marginal gain 2.** It is trivially honest — store the pointer, hand back
//!   the previous one — and it is *still* not worth a shim, because the entry
//!   points that reach it are blocked on `UnhandledExceptionFilter` as well.
//!   The pair together buy 162, and the second one cannot be written: its
//!   contract is to **call** the filter, and a plausible
//!   `EXCEPTION_CONTINUE_SEARCH` without the call tells a guest its handler
//!   declined when it was never asked. Same shape as `InitOnceExecuteOnce`
//!   above, and it needs the same mechanism — re-entering the emulator from
//!   inside a handler — before either can be honest. **That mechanism exists
//!   since hardening wave 5 task 3** ([`exceptions`]'s guest calls), and
//!   both names are implemented: the filter is called, and the exception
//!   dispatcher calls it as the last resort for a fault nothing else took.
//! * **The `Rtl*UnicodeString` family — `RtlInitUnicodeString` ranks 26 by
//!   depth (1,732), marginal gain 4; the eleven-name family together, 14.**
//!   This reproduces the finding the previous wave made, on a different
//!   baseline, to within one entry point.
//! * **`GetModuleFileNameW`/`A` — 572 and 342 by depth, marginal gain 11 for
//!   the pair.** Also a reproduction.
//! * **The whole CRT tail — 37 names (`wcsncpy_s`, `wcscpy_s`, `strnlen`,
//!   `qsort`, `lstrlenW`, `MulDiv`, …), marginal gain 23.** Six-tenths of an
//!   entry point per shim. The CRT cluster the earlier waves took was the
//!   valuable part of it, and what is left is exhausted.
//! * **The kernel-object clusters — files 20 names for 148, events and waits
//!   13 for 226, `CloseHandle`+`NtClose` for 40.** They rank well and they are
//!   not refused on principle; they are the object table `CloseHandle`'s
//!   refusal above already names as their entry condition, and building it is a
//!   project rather than a shim. **Built — see the next section.**
//! * **The registry — 15 names for 153.** Unchanged from the plan's answer:
//!   three functions backed by a caller-supplied key/value map, when a target
//!   needs them.
//! * **`GetStringTypeW`/`A` — 375 entry points by depth, marginal gain 153 for
//!   two names.** Seventy-six per name, behind only `EtwTraceMessage`'s 126 and
//!   the unwinder trio's 99. Refused all the
//!   same: `CT_CTYPE1` is a per-code-point classification table for the whole
//!   of Unicode, and a partial one answers "not a letter" for everything it
//!   does not carry — a silent wrong answer in the direction that makes a
//!   parser skip input. It is a table to be generated, not a shim to be
//!   written, and it is the strongest candidate the next wave has.
//!   **The table was generated and `GetStringTypeW` is implemented — see
//!   `text/letters.rs`.**
//! * **The x64 unwinder trio plus `_CxxThrowException` — marginal gain 795,
//!   the largest number in the sweep by a factor of three.** The plan's refusal
//!   stands and the measurement is why it is worth restating: this is the most
//!   expensive correct refusal in the tree.
//! * **`EtwEventSetInformation` and `EtwEventActivityIdControl`**, which are
//!   the two ETW names this wave did *not* take; see [`etw`] for why neither
//!   has a single honest answer, and note that neither is reached by any entry
//!   point in the sample.
//!
//! # The wave that built the object table, and what it still refuses
//!
//! The three clusters above were one design rather than fifty shims: every
//! name in them was blocked on a `HANDLE` that names an object with state.
//! [`object`] is that table, and the measurement it was built from is worth
//! keeping because it reproduces the previous wave's to within seven entry
//! points on a baseline fifteen shims larger. All figures are marginal over
//! the 141-shim, 17,104-entry-point baseline, out of 43,371:
//!
//! | cluster | names | marginal gain |
//! |---|---|---|
//! | events and waits (the previous wave's thirteen) | 13 | **+215** (it measured +226) |
//! | files | 20 | **+131** (it measured +148) |
//! | `CloseHandle` + `NtClose` | 2 | **+43** (it measured +40) |
//! | all three together | 35 | **+421** (it measured +414) |
//!
//! So the +414 was real and it is *not* the sum of its parts — the three
//! overlap, and the union is worth more than any two of them, because an entry
//! point blocked on both an event and a file is unlocked only by both.
//!
//! What was **taken** is the object table's own cluster: events, mutexes,
//! semaphores, the waits over them, the two spellings of a close,
//! `DuplicateHandle` and the handle-flag pair. Twenty-four names, **+333
//! measured**, 39.4 % to 40.2 % of the sample's entry points.
//!
//! What was refused, with the price:
//!
//! * **Files — a further +148, the most expensive refusal in this tree after
//!   the unwinder trio.** An event's state is a closed system: nothing outside
//!   this machine can change it, so every answer about one is the answer
//!   Windows would give. A file's *contents* are not knowable at all — there is
//!   no filesystem here and no dump captured one — so a `CreateFileW` that
//!   answered would owe a `ReadFile` bytes nobody wrote. See [`object`] for
//!   the full argument and for what a file cluster would need first.
//! * **The `Nt*` event and wait forms — +3 for six names.** Refused on price,
//!   not on principle: they are the same objects under `ntdll`'s names and
//!   this table could serve them, but each carries a different marshalling to
//!   get wrong (`OBJECT_ATTRIBUTES`, a `PLARGE_INTEGER` timeout with a sign
//!   convention) for a fiftieth of what the Win32 spelling buys. `NtClose` is
//!   the exception and is implemented: one `HANDLE` argument, 1,413 entry
//!   points, and `CloseHandle`'s body exactly.
//!
//! //! The refusals the tree already carries stand: the x64 unwinder trio and
//! `_CxxThrowException` (see the plan), and the SList interlocked operations (see
//! [`sync`]).
//!
//! # The wave that took the unwinder
//!
//! The "unwinder trio" refusal above was a refusal to *stub*: a
//! `RtlCaptureContext` that wrote zeroes or an `RtlUnwindEx` that returned
//! would hand a guest a frame that was never unwound. Hardening wave 5
//! built the unwinder itself first — `rdex::unwind::virtual_unwind`, compared
//! with the host's `RtlVirtualUnwind` frame for frame on 6,417 shipped
//! functions — and then, in task 2, made it guest-visible: [`unwind`] now
//! carries `RtlVirtualUnwind`, `RtlCaptureContext`, `RtlRestoreContext` and
//! `RtlUnwindEx`, each compared with the host's own in
//! `tests/unwind_host_oracle.rs`. Two of those four are the first shims that
//! do **not return to their caller** — a restore or an unwind continues the
//! run at the context it loaded — and [`ApiCall::resume_at`] is the one door
//! for that; `Invoked` is how `WindowsEnvironment::service_trampoline` learns
//! not to perform the `ret` the guest never executed.
//!
//! # The wave that delivered a fault to the guest
//!
//! Task 3 of the same wave built the exception dispatcher, [`exceptions`]:
//! a fault the engine raises is translated to the `EXCEPTION_RECORD` the
//! host builds for the same instruction and offered to the guest's vectored
//! handlers, the language handler of every frame the unwinder walks
//! (`__C_specific_handler` is this crate's own shim, implementing the
//! `SCOPE_TABLE_AMD64` search), and the unhandled-exception filter — with
//! every handler run as a **nested emulation on the same engine**, under the
//! same hooks as the code that faulted. That nested run is the mechanism
//! `InitOnceExecuteOnce` and `UnhandledExceptionFilter` were refused for
//! want of, above; the second is implemented now, and `RtlUnwindEx` calls
//! the unwind handlers of the frames it passes. The four shims that call
//! guest code — `__C_specific_handler`, `RtlUnwindEx`, `RaiseException`,
//! `UnhandledExceptionFilter` — cannot run as boxed handlers, because a
//! nested run needs the whole environment; [`WindowsEnvironment`]'s `invoke`
//! routes them to methods by name. The oracle is Windows itself,
//! `tests/seh_host_oracle.rs`: the same hand-assembled bytes, registered
//! with `RtlAddFunctionTable`, dispatched natively and under the emulator.
//! `_CxxThrowException` stays refused: C++ EH's `FuncInfo` tables are a
//! different language handler.

mod back_trace;
pub mod clock;
mod codes;
pub mod context;
mod counted;
pub mod crt;
mod dates;
pub mod environment;
pub mod etw;
pub mod exceptions;
pub mod fls;
mod formatted;
mod guids;
pub mod heap;
mod heaps;
pub mod last_error;
pub mod loader;
pub mod local_heap;
pub mod memory;
pub(crate) mod movable;
mod native;
mod native_objects;
pub mod ntstatus;
pub mod object;
mod own_memory;
mod paths;
mod plain;
mod record;
pub mod resources;
mod searches;
pub mod shim_abi;
mod strings;
pub mod sync;
pub mod task_memory;
pub mod teb;
mod text;
pub(crate) mod thread_data;
mod threads;
mod timers;
pub mod tls;
pub mod trampoline;
mod units;
pub mod unwind;
mod variants;
pub mod virtual_memory;
mod waits;
mod winrt;
pub(crate) mod world;

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::Context;
use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Register, Result};

use crate::address_space::{AddressSpaceLayout, Band};
use crate::pe_resources::{EMULATED_RESOURCE_LANGUAGES, ResourceLanguages};
use crate::process_trait::{
    DynamicFunctionTable, HandleEntry, ModuleInfo, ProcessArchitecture, ProcessTrait,
};
use crate::syscall::{CallAbi, GuestEngine, SyscallDispatcher, integer_argument};

// The guest backing is CowMemory. For aligned, representable ranges its map
// reports an occupied span as InvalidArgument. Only that case can improve
// by trying another address. Keep admission and range errors intact.
fn map_install_candidate(
    engine: &mut GuestEngine,
    base: u64,
    size: usize,
    permissions: remu64::Permission,
) -> Result<bool> {
    match engine.memory.map(base, size, permissions) {
        Ok(()) => Ok(true),
        Err(EmulatorError::InvalidArgument(_)) if base.checked_add(size as u64).is_some() => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub use clock::{EMULATED_EPOCH_FILETIME, TICKS_PER_SECOND};
pub use environment::{
    CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE, FEATURES, NUMBER_OF_PROCESSORS, SYSTEM_INFO_SIZE,
};
pub use etw::{ERROR_WMI_INSTANCE_NOT_FOUND, EtwProviders, FIRST_REGISTRATION_HANDLE};
pub use exceptions::{
    DetailedDispatch, DetailedUnhandledException, Dispatch, ExceptionRecord, ExceptionState, Frame,
    GuestHooks, Landing, MAX_GUEST_CALL_DEPTH, ReportedFrame, UnhandledException,
};
use exceptions::{Invoked, NoRest, REENTRANT_NAMES, Reentrant};
pub(crate) mod probe_assist;
pub(crate) mod probe_contract;
pub(crate) mod probe_pop;
pub(crate) mod probe_trail;
pub(crate) mod probe_work;
pub use fls::{FLS_OUT_OF_INDEXES, FlsSlots};
pub use heap::{
    DEFAULT_HEAP_BASE, DEFAULT_HEAP_SIZE, HEAP_REALLOC_IN_PLACE_ONLY, HEAP_ZERO_MEMORY,
    HeapAllocator,
};
pub use object::{
    AdoptError, CREATE_EVENT_INITIAL_SET, CREATE_EVENT_MANUAL_RESET, CREATE_MUTEX_INITIAL_OWNER,
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, FIRST_OBJECT_HANDLE, HANDLE_FLAG_INHERIT,
    HANDLE_FLAG_PROTECT_FROM_CLOSE, HandleStatus, HandleTable, INFINITE, INVALID_HANDLE_VALUE,
    MAXIMUM_WAIT_OBJECTS, OBJECT_HANDLE_STRIDE, ObjectKind, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
pub use probe_assist::{
    HandlerEnd, HandlerRegistration, HandlerRole, NoModel, ProbeHandlerRun, ShimRefusalReason,
    UnsupportedInstructionKind,
};
pub use shim_abi::ShimAbi;
pub use sync::{CRITICAL_SECTION_SIZE, DEBUG_INFO_NOT_PRESENT, LOCK_COUNT_HELD, LOCK_COUNT_UNHELD};
pub use teb::TebLayout;
pub use tls::{TLS_MINIMUM_AVAILABLE, TlsSlots};
pub use trampoline::{
    DEFAULT_TRAMPOLINE_BASE, DEFAULT_TRAMPOLINE_REGION_SIZE, DEFAULT_TRAMPOLINE_SLOTS,
    TRAMPOLINE_STRIDE, Trampolines,
};
pub use unwind::{UnwindTable, UnwindTables};
pub use virtual_memory::{
    ALLOCATION_GRANULARITY, DEFAULT_VIRTUAL_BASE, MEM_COMMIT, MEM_DECOMMIT, MEM_FREE, MEM_PRIVATE,
    MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION_SIZE, VirtualRegions,
};

/// The interrupt number remu64 reports for `SYSCALL`.
///
/// remu64 routes `SYSCALL` through `on_interrupt` with `0x80` — a Linux-ism
/// baked into the engine rather than a Windows fact. A literal `INT 0x80` in
/// dumped Windows code would land here too; that is vanishingly rare and, if it
/// happens, being told the RAX value was not a syscall number is a better
/// outcome than the instruction doing nothing.
const SYSCALL_INTERRUPT: u64 = 0x80;

/// `INT 0x29` — `__fastfail`, the x64 fail-fast path.
///
/// The compiler emits `mov ecx, <code>; int 0x29` for `__fastfail(code)`, and
/// the CRT and every `/GS` and CFG check reach it. It is not a service request:
/// the kernel raises `STATUS_STACK_BUFFER_OVERRUN` and the process is gone. See
/// [`FATAL_INTERRUPTS`] for why that has to end the run.
const FAST_FAIL_INTERRUPT: u64 = 0x29;

/// `INT 0x2D` — the kernel debug-service interrupt (`DebugService`).
///
/// `DbgBreakPoint`-adjacent code, `DbgUiRemoteBreakin`, and a great deal of
/// anti-debug uses it. With no debugger attached — and there is none here —
/// it raises an unhandled `STATUS_BREAKPOINT` and the process dies.
const DEBUG_SERVICE_INTERRUPT: u64 = 0x2D;

/// `INT3` — the breakpoint trap, `STATUS_BREAKPOINT` to a guest with no
/// debugger attached. See [`exceptions`].
const BREAKPOINT_INTERRUPT: u64 = 3;

/// Interrupts that mean the process deliberately ended, with what to call each.
///
/// An `INT` this layer does not recognise stays the no-op it has always been,
/// because a stray `INT3` in dumped code is a debugger breakpoint rather than a
/// kernel transition. These two are not that: on Windows the instruction is the
/// last one the thread executes. Stepping over it and carrying on produces a
/// return value from a function that, on the real machine, never returned —
/// precisely the quiet wrong answer this layer exists to remove.
///
/// Each row also carries the register holding that vector's argument, because
/// it is not the same register twice: `__fastfail(code)` compiles to
/// `mov ecx, <code>; int 0x29`, so its fail-fast code is in ECX, while
/// `INT 0x2D` takes its debug-service index in EAX. Printing RCX for both
/// would put an unrelated value in half the diagnostics.
const FATAL_INTERRUPTS: [(u64, &str, Register, &str); 2] = [
    (FAST_FAIL_INTERRUPT, "__fastfail", Register::RCX, "RCX"),
    (
        DEBUG_SERVICE_INTERRUPT,
        "the kernel debug service",
        Register::RAX,
        "RAX",
    ),
];

/// Where a guest's call trapped, as `invoke` hands it to a handler: the
/// stack pointer on entry, the trampoline slot (zero for a `SYSCALL`, which
/// has none), and the bytes the callee's `ret imm16` would pop (zero on x64
/// and for a `__cdecl` row).
#[derive(Debug, Clone, Copy)]
struct Trap {
    entry_rsp: u64,
    site: u64,
    callee_pop: u64,
}

/// What is needed to answer a call of an import, now or after a wait.
#[derive(Debug, Clone)]
struct Answer {
    name: String,
    abi: CallAbi,
    trap: Trap,
    return_address: u64,
    /// Its place among the run's recorded calls.
    index: Option<u64>,
}

// The longest string an API will read out of guest memory before deciding the
// pointer is not a string at all. See the ceilings registry.
use crate::limits::MAX_GUEST_STRING_BYTES;

/// The mutable world an API handler acts on, minus the handlers themselves.
///
/// Split out from [`WindowsEnvironment`] so a handler can hold `&mut` to the
/// state and the environment can hold `&mut` to the handler at the same time —
/// they are disjoint fields, and the borrow checker only sees that if they are
/// separate types.
#[non_exhaustive]
pub struct WinEnvState {
    pub(crate) run_records: probe_assist::RunRecords,
    /// The reserved page and the name registered in each slot.
    pub trampolines: Trampolines,
    /// The process heap `GetProcessHeap` hands out.
    pub heap: HeapAllocator,
    /// The blocks of it that have to be locked before use, by their handles.
    pub(crate) movable: BTreeMap<u64, movable::Movable>,
    /// Which `TlsAlloc` indices are taken. The values live in the TEB.
    pub tls: TlsSlots,
    /// Fibre-local storage. Unlike TLS, the *values* live here rather than in
    /// guest memory — see [`fls`] for the argument.
    pub fls: FlsSlots,
    /// The ETW provider registrations a guest currently holds.
    ///
    /// Outside guest memory, like the heap's bookkeeping: `REGHANDLE` is opaque
    /// on Windows too, so there is no field a guest could read and nothing an
    /// invented layout would be faithful to. See [`etw`].
    pub etw: EtwProviders,
    /// Base of the thread environment block. `VMContext::new` has already
    /// pointed GS at it — FS, in a 32-bit guest — so `gs:[0x68]` and
    /// `&teb[0x68]` are the same byte.
    pub teb: u64,
    /// Where the fields this layer reads sit inside that TEB.
    ///
    /// Carried next to the base rather than derived at each use, because the
    /// two are one fact: a TEB address and the wrong idea of its shape produce
    /// reads that succeed and return the wrong field. Set from the layout's
    /// architecture by [`WindowsEnvironment::for_layout`], which is the only
    /// way a 32-bit environment is built.
    pub teb_layout: TebLayout,
    /// The dump's module list, snapshotted at construction so a handler does
    /// not have to borrow the process.
    pub modules: Vec<ModuleInfo>,
    /// The kernel objects the guest holds handles to, and the handles that
    /// name them.
    ///
    /// Outside guest memory for the reason the heap's bookkeeping is: a
    /// `HANDLE` is opaque on Windows too, so there is nothing an invented
    /// layout would be faithful to. See [`object`].
    pub objects: HandleTable,
    /// Which address ranges `VirtualAlloc` has reserved. The engine's memory
    /// knows what is *mapped*; only this knows what is *reserved*, which is the
    /// difference between a page that faults and a page that does not exist.
    pub virtual_memory: VirtualRegions,
    /// Each module's `.pdata`, read out of guest memory the first time
    /// `RtlLookupFunctionEntry` is asked about an address in it and kept for
    /// the life of the environment, keyed by module base.
    ///
    /// Nothing invalidates it: a module in a dump does not move, and the
    /// table is a function of the bytes at a base in [`modules`](Self::modules),
    /// which is itself a snapshot. See [`unwind`] for the argument.
    pub unwind_tables: UnwindTables,
    /// The thread's and the user's UI languages, which a `FindResource` that
    /// names no language asks for. [`EMULATED_RESOURCE_LANGUAGES`] unless a
    /// caller sets another pair — the host's own, in the oracle that compares
    /// the fallback order with the host's loader. See [`resources`].
    pub resource_languages: ResourceLanguages,
    /// The function tables the process registered at run time
    /// (`RtlAddFunctionTable` and kin), snapshotted at construction from
    /// [`ProcessTrait::dynamic_function_tables`] the way
    /// [`modules`](Self::modules) is. `RtlLookupFunctionEntry` consults them
    /// for a `ControlPc` in no module, after the module list misses — the
    /// host's order. Empty for a PE process, which has no such tables; a
    /// dump's come out of its `FunctionTableStream` (13).
    pub dynamic_function_tables: Vec<DynamicFunctionTable>,
    /// The exception dispatcher's state: the vectored handlers, the
    /// unhandled-exception filter, a landing for the loop of the run it
    /// belongs to, the last unhandled record, and the guest-call depth. See
    /// [`exceptions`].
    pub exceptions: ExceptionState,
}

impl WinEnvState {
    /// The module whose name matches `name`, by the rule Windows' own loader
    /// uses — see [`module_name_matches`].
    pub fn find_module(&self, name: &str) -> Option<&ModuleInfo> {
        self.modules
            .iter()
            .find(|module| module_name_matches(name, &module.name))
    }
}

/// Whether a guest asking for `requested` means the module the dump recorded as
/// `recorded`.
///
/// Two independent halves, and the second one exists because the host said so.
///
/// **The leaf** is compared case-insensitively with a missing `.dll` tolerated,
/// which is Windows' rule: `GetModuleHandleW(L"kernel32")`,
/// `L"KERNEL32.DLL"` and `L"Kernel32.Dll"` all find the same module, while
/// `L"kernel32."` — a trailing dot, the documented way to say "this name has no
/// extension" — and `L"kernel32.dll.dll"` find nothing. All five verdicts were
/// measured on a live Windows host by `rdex/tests/winapi_host_oracle.rs`, which
/// asks the real `GetModuleHandleW` and requires this function to agree.
///
/// **The directory**, when the request has one and the dump recorded one, must
/// be the module's. This half was missing, and its absence was the exact shape
/// of bug this crate's oracles exist to catch: `GetModuleHandleW` reduced
/// `C:\Nonexistent\kernel32.dll` to `kernel32` and answered with the real
/// kernel32's base address, where Windows answers `NULL` /
/// `ERROR_MOD_NOT_FOUND`. Succeeding where Windows fails is the dangerous
/// direction — the guest then computes every offset from a base address the
/// process never had, and nothing downstream can tell.
///
/// ## Where this is stricter than Windows, deliberately
///
/// Windows resolves a *relative* path (`..\System32\kernel32.dll`, or plain
/// `System32\kernel32.dll`) against the DLL search order, and finds the loaded
/// module. Nothing here has a search order — there is a module list out of a
/// dump and nothing else — so a relative path with a directory part in it does
/// not match. That is the failing direction: it costs a run and says so, rather
/// than resolving to a module the request did not name.
///
/// A dump that records bare leaf names rather than full paths (some writers do)
/// keeps the old behaviour, because there is no recorded directory to compare
/// against and refusing every path lookup would be worse than accepting one.
///
/// **Public because a second process source now needs the same rule.**
/// [`PeProcess::get_module_by_name`](crate::PeProcess) answers for a module
/// that came off disk rather than out of a dump, and if it matched names its
/// own way the two sources would disagree about whether
/// `GetModuleHandleW(L"foo")` finds `foo.dll` — which is the shape of bug the
/// dual-architecture plan's 2×2 exists to prevent. There is one rule, it is the
/// one measured against the host in `rdex/tests/winapi_host_oracle.rs`, and it
/// lives here.
pub fn module_name_matches(requested: &str, recorded: &str) -> bool {
    if module_leaf(requested) != module_leaf(recorded) {
        return false;
    }
    match (directory_of(requested), directory_of(recorded)) {
        (Some(asked), Some(known)) => canonical_directory(asked) == canonical_directory(known),
        // One side or the other names no directory, so there is nothing to
        // disagree about and the leaf match stands.
        _ => true,
    }
}

/// Reduce a module name or path to its final component, lower-cased, with a
/// `.dll` suffix removed so that a name given without one still matches.
fn module_leaf(name: &str) -> String {
    let leaf = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    match leaf.strip_suffix(".dll") {
        Some(stem) => stem.to_string(),
        None => leaf,
    }
}

/// The directory part of `name`, or `None` when it names no directory at all.
fn directory_of(name: &str) -> Option<&str> {
    name.rfind(['\\', '/']).map(|at| &name[..at])
}

/// Reduce a directory to the form two spellings of the same directory share:
/// lower-cased, one separator style, no empty or `.` components, and `..`
/// resolved against what precedes it.
///
/// `..` that has nothing to pop is kept, so a relative path stays distinct from
/// the absolute one it would resolve to under a search order this layer does
/// not have.
fn canonical_directory(directory: &str) -> String {
    let directory = directory
        .strip_prefix("\\\\?\\")
        .or_else(|| directory.strip_prefix("//?/"))
        .unwrap_or(directory);

    let mut components: Vec<&str> = Vec::new();
    for component in directory.split(['\\', '/']) {
        match component {
            "" | "." => {}
            ".." => {
                if matches!(components.last(), Some(&last) if last != "..") {
                    components.pop();
                } else {
                    components.push("..");
                }
            }
            other => components.push(other),
        }
    }
    components.join("\\").to_ascii_lowercase()
}

/// The layout with a net move adopted, or why it is refused: the layout's
/// own mover refused it (it overlaps another band, or leaves the guest's
/// width), or the moved band — `band` picks it out of the result — ends
/// inside the guard the placement search keeps under any band above it.
fn adopt_net_move(
    adopted: anyhow::Result<AddressSpaceLayout>,
    band: impl Fn(&AddressSpaceLayout) -> crate::address_space::Band,
) -> std::result::Result<AddressSpaceLayout, String> {
    let layout = adopted.map_err(|error| format!("{error:#}"))?;
    let moved = band(&layout);
    if let Some(above) = layout.band_inside_the_guard_above(moved) {
        return Err(format!(
            "the {} band would end at {:#x}, {:#x} bytes under the {} band at {:#x} — inside the {:#x}-byte guard a moved band keeps under any band above it",
            moved.name,
            moved.end(),
            above.base - moved.end(),
            above.name,
            above.base,
            crate::address_space::PLACEMENT_GUARD
        ));
    }
    Ok(layout)
}

/// Reject a value [`MemoryTrait::map`] would assert on rather than reject.
fn check_page_aligned(what: &str, value: u64) -> Result<()> {
    if value.is_multiple_of(remu64::DEFAULT_PAGE_SIZE) {
        Ok(())
    } else {
        Err(EmulatorError::InvalidArgument(format!(
            "{} {:#x} is not a multiple of the {:#x}-byte page size",
            what,
            value,
            remu64::DEFAULT_PAGE_SIZE
        )))
    }
}

/// One emulated Windows API.
///
/// Returns the value to place in RAX. Returning `Err` ends the run with that
/// error, which is what an API does when it cannot honestly answer — see the
/// module docs.
pub type ApiHandler = Box<dyn FnMut(&mut ApiCall<'_>) -> Result<u64>>;

/// Everything a handler needs about the call it is servicing.
pub struct ApiCall<'a> {
    /// The API's registered name, for error messages.
    pub name: &'a str,
    /// Which register table the arguments arrived in.
    pub abi: CallAbi,
    /// RSP as the callee saw it on entry: `[entry_rsp]` is the return address
    /// and `[entry_rsp + 0x28]` the fifth argument.
    pub entry_rsp: u64,
    engine: &'a mut GuestEngine,
    state: &'a mut WinEnvState,
    /// Set by [`resume_at`](Self::resume_at): the handler loaded a whole
    /// context and the run continues there, so the trampoline must not
    /// perform the return the guest never executed.
    resumed: bool,
}

impl<'a> ApiCall<'a> {
    /// Continue the run at `context` instead of returning to the caller.
    ///
    /// Loads the record into the engine (what its `ContextFlags` select; see
    /// [`context::apply`]) and marks the call resumed, so
    /// `WindowsEnvironment::service_trampoline` leaves RAX, RSP and RIP as
    /// the record set them. The value the handler then returns is ignored. A
    /// 64-bit door only: the record is the AMD64 `CONTEXT`, and the two
    /// shims that use it refuse a 32-bit caller before reaching here.
    pub fn resume_at(&mut self, context: &context::GuestContext) -> Result<()> {
        context::apply(self.engine, context)?;
        self.resumed = true;
        Ok(())
    }

    /// Integer or pointer argument `index`, counting from zero.
    ///
    /// Follows the same rule `CallingConvention::setup_fastcall` builds to: the
    /// first four arguments come from the register at that *position*, the rest
    /// from 8-byte stack slots starting at `[RSP+0x28]`.
    pub fn arg(&mut self, index: usize) -> Result<u64> {
        integer_argument(self.engine, self.abi, self.entry_rsp, index)
    }

    /// Argument `index` truncated to a `DWORD`, which is what most of the Win32
    /// surface actually declares.
    pub fn arg_u32(&mut self, index: usize) -> Result<u32> {
        Ok(self.arg(index)? as u32)
    }

    /// Argument `index`, a `HANDLE`.
    pub fn arg_handle(&mut self, index: usize) -> Result<u64> {
        let handle = self.arg(index)?;
        Ok(self.handle(handle))
    }

    /// The `HANDLE` a guest stored as `value`. A 32-bit guest's is sign-extended,
    /// as Windows does it, so the pseudo-handles have one value at both widths.
    pub fn handle(&self, value: u64) -> u64 {
        match self.abi {
            CallAbi::Stdcall32 => value as u32 as i32 as u64,
            CallAbi::Fastcall | CallAbi::Syscall => value,
        }
    }

    /// How many argument slots one `ULONGLONG` parameter occupies in this call.
    ///
    /// One at 64 bits, where it fits in a register or an 8-byte stack slot, and
    /// **two** in a 32-bit `__stdcall` frame, where a slot is four bytes. A
    /// handler that takes such a parameter needs this to find the *next* one:
    /// `EventWriteTransfer`'s descriptor is argument index 1 at 64 bits and
    /// index 2 at 32.
    pub fn wide_slots(&self) -> usize {
        match self.abi {
            CallAbi::Stdcall32 => 2,
            CallAbi::Fastcall | CallAbi::Syscall => 1,
        }
    }

    /// A parameter declared `ULONGLONG` — `REGHANDLE`, `TRACEHANDLE`, a
    /// `ULARGE_INTEGER` by value — beginning at argument slot `index`.
    ///
    /// # Why this is not [`arg`](Self::arg)
    ///
    /// Every other parameter this crate's shims take is pointer-shaped, so it
    /// is one slot at both widths and `arg` is exactly right. A `ULONGLONG` is
    /// eight bytes *at both widths*, which makes it two four-byte slots in a
    /// 32-bit guest — and `arg` reads one slot. Using `arg` on a `REGHANDLE`
    /// would hand the handler the low half of the handle **and read every
    /// later argument one slot early**, silently, and only at 32 bits: the
    /// 64-bit path and the whole hand-written 64-bit suite would agree with
    /// themselves.
    ///
    /// This is the same fact [`ShimAbi`] carries at the other end. The
    /// registered count is a *slot* count — which is why `EventUnregister`,
    /// with one parameter, is `ShimAbi::stdcall(2)` and why the host decorates
    /// it `_EventUnregister@8` — so the pop and the read are two halves of one
    /// number, and `rdex/tests/win32_abi_oracle.rs` checks the half that can be
    /// checked against Microsoft's own compiler.
    ///
    /// The halves are joined little-endian, which is the order a 32-bit caller
    /// pushes them in: the low half occupies the lower address, i.e. the
    /// earlier slot.
    pub fn arg_u64(&mut self, index: usize) -> Result<u64> {
        match self.abi {
            CallAbi::Stdcall32 => {
                let low = self.arg(index)?;
                let high = self.arg(index + 1)?;
                Ok((low & 0xffff_ffff) | (high << 32))
            }
            CallAbi::Fastcall | CallAbi::Syscall => self.arg(index),
        }
    }

    /// The engine this call is happening on.
    pub fn engine(&mut self) -> &mut GuestEngine {
        self.engine
    }

    /// The engine, for a handler that only reads guest memory. Separate from
    /// [`engine`](Self::engine) so a read can share an expression with
    /// [`fail`](Self::fail) or [`state`](Self::state).
    pub fn engine_ref(&self) -> &GuestEngine {
        self.engine
    }

    /// The environment's state.
    pub fn state(&self) -> &WinEnvState {
        self.state
    }

    /// The environment's state, mutably — for the heap and the TLS index
    /// bookkeeping.
    pub fn state_mut(&mut self) -> &mut WinEnvState {
        self.state
    }

    /// Both at once, for a handler that needs guest memory and the heap in the
    /// same expression.
    pub fn split(&mut self) -> (&mut GuestEngine, &mut WinEnvState) {
        (self.engine, self.state)
    }

    /// Base of the thread environment block.
    pub fn teb(&self) -> u64 {
        self.state.teb
    }

    /// Where the fields this handler may read sit inside that TEB.
    ///
    /// A handler that reaches into the TEB takes this rather than an offset
    /// constant: the same field is at a different byte in a 32-bit TEB, and
    /// reading the 64-bit offset out of one does not fail — it returns a
    /// neighbouring live field.
    pub fn teb_layout(&self) -> TebLayout {
        self.state.teb_layout
    }

    /// Read a pointer-shaped value out of guest memory at the guest's own
    /// width, zero-extended.
    ///
    /// This is what an in/out `PVOID*` or `PSIZE_T` parameter needs. Reading
    /// eight bytes where the guest wrote four returns the next four bytes of
    /// the guest's own stack in the high half — a plausible enormous size, not
    /// an error.
    pub fn read_pointer(&self, address: u64) -> Result<u64> {
        teb::read_pointer(self.engine, &self.state.teb_layout, address)
    }

    /// Write a pointer-shaped value into guest memory at the guest's own width.
    ///
    /// Writing eight bytes where the guest reserved four overwrites the four
    /// bytes after it — on a stack frame, the next local or the return address.
    pub fn write_pointer(&mut self, address: u64, value: u64) -> Result<()> {
        teb::write_pointer(self.engine, &self.state.teb_layout, address, value)
    }

    /// A `DWORD`, counted as work of the run.
    pub(super) fn read_u32(&self, address: u64) -> Result<u32> {
        let mut bytes = [0; 4];
        probe_work::read(self.engine, address, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    /// Write a `DWORD`, counted as work of the run.
    pub(super) fn write_u32(&mut self, address: u64, value: u32) -> Result<()> {
        probe_work::write(self.engine, address, &value.to_le_bytes())
    }

    /// Write `TEB.LastErrorValue`, which is what a handler taking a documented
    /// failure path has to do before it returns.
    ///
    /// It is a method rather than each handler reaching for
    /// [`last_error::set`] because the failure *code* is half of what a shim
    /// gets wrong: a guest that reads `GetLastError` after a `NULL` branches
    /// on `ERROR_MOD_NOT_FOUND` differently from `ERROR_INVALID_PARAMETER`,
    /// and differently again from whatever the previous call left there.
    pub fn set_last_error(&mut self, code: u32) -> Result<()> {
        let teb = self.state.teb;
        let layout = self.state.teb_layout;
        last_error::set(self.engine, &layout, teb, code)
    }

    /// Record a structured model refusal while preserving the caller's error text.
    pub(crate) fn refuse(
        &mut self,
        reason: ShimRefusalReason,
        detail: impl std::fmt::Display,
    ) -> EmulatorError {
        let error = self.fail(detail);
        let (error, id) = self.state.run_records.tag_error(error);
        self.state.run_records.shim_refusal = Some(probe_assist::ShimRefusal {
            api: self.name.to_owned(),
            at: self.state.run_records.work.as_ref().map(|w| w.site.get()),
            error: id,
            reason,
        });
        error
    }

    /// A failure that names this API, for a handler that cannot answer.
    pub fn fail(&self, detail: impl std::fmt::Display) -> EmulatorError {
        EmulatorError::HookError(format!("{}: {}", self.name, detail))
    }

    /// Read a NUL-terminated ANSI string out of guest memory.
    ///
    /// The bytes are taken as Latin-1 rather than as the process's real ANSI
    /// code page: everything an import name or a DLL path can contain is ASCII,
    /// and guessing a code page would be a fiction with no upside.
    pub fn read_c_string(&self, pointer: u64) -> Result<String> {
        if pointer == 0 {
            return Err(self.fail("null string pointer"));
        }

        let mut out = String::new();
        for offset in 0..MAX_GUEST_STRING_BYTES as u64 {
            let byte = probe_work::read_u8(self.engine, pointer + offset)?;
            if byte == 0 {
                return Ok(out);
            }
            out.push(byte as char);
        }

        Err(self.fail(format!(
            "no NUL within {} bytes of the string at {:#x}",
            MAX_GUEST_STRING_BYTES, pointer
        )))
    }

    /// Read a NUL-terminated UTF-16 string out of guest memory.
    pub fn read_wide_string(&self, pointer: u64) -> Result<String> {
        if pointer == 0 {
            return Err(self.fail("null string pointer"));
        }

        let mut units = Vec::new();
        for offset in (0..MAX_GUEST_STRING_BYTES as u64).step_by(2) {
            let unit = probe_work::read_u16(self.engine, pointer + offset)?;
            if unit == 0 {
                return Ok(String::from_utf16_lossy(&units));
            }
            units.push(unit);
        }

        Err(self.fail(format!(
            "no NUL within {} bytes of the wide string at {:#x}",
            MAX_GUEST_STRING_BYTES, pointer
        )))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Installation {
    Configured,
    Incomplete,
    Ready,
}

/// The emulated Windows a dumped function runs against.
///
/// Build one, [`install`](Self::install) it into an engine (which reserves the
/// trampoline page, maps the heap, and registers the default API set), then let
/// [`ExecutionHooks`](crate::ExecutionHooks) route `on_interrupt` to it.
/// [`FunctionExecutor::install_windows_environment`](crate::FunctionExecutor::install_windows_environment)
/// does all of that in one call.
pub struct WindowsEnvironment {
    state: WinEnvState,
    /// Upper-cased API name to its implementation. A name can have a
    /// trampoline slot with no entry here — that is a *declared* import, and
    /// calling it is the loud failure in [`Self::declare`].
    /// The bands this environment's regions live in, chosen by the guest's
    /// architecture. Defaults to the x64 layout, which is the one the
    /// module-level `DEFAULT_*` constants describe.
    layout: AddressSpaceLayout,
    handlers: HashMap<String, ApiHandler>,
    /// The names in `handlers` that only a simulated world answers.
    of_world: HashSet<String>,
    /// Syscall number to the API name bound to it. Empty by default; see
    /// [`crate::syscall`] for why no numbers are guessed.
    syscalls: HashMap<u64, String>,
    /// The PEB the process invented, when it invented one — kept so that
    /// [`install`](Self::install) can republish `PEB.ProcessHeap` as the
    /// heap it really installed. `None` for a dump (its PEB is real) and for
    /// an environment built by hand.
    synthetic_peb: Option<crate::peb::SyntheticPeb>,
    /// How the TEB this environment reads `GetLastError` and TLS through was
    /// proven, when its process source proves one
    /// ([`ProcessTrait::teb_proof`]); `None` for a TEB the process built or an
    /// environment built by hand (task PEB-TEB64 fix round 1).
    teb_proof: Option<crate::teb_worlds::ProvenTeb>,
    /// `PE0180` when [`teb_proof`](Self::teb_proof) is the
    /// [`Unverified`](crate::teb_worlds::TebProof::Unverified) tier: this
    /// environment's TEB is the one `GetLastError`, TLS, FLS and the SEH
    /// dispatcher's stack bounds read, so it is recorded once, here.
    teb_notes: crate::diagnostics::Diagnostics,
    installation: Installation,
}

impl WindowsEnvironment {
    /// An environment for a thread whose TEB is at `teb`, with no modules.
    pub fn new(teb: u64) -> Self {
        Self {
            state: WinEnvState {
                trampolines: Trampolines::new(DEFAULT_TRAMPOLINE_BASE),
                heap: HeapAllocator::default(),
                movable: BTreeMap::new(),
                tls: TlsSlots::new(),
                fls: FlsSlots::new(),
                etw: EtwProviders::new(),
                objects: HandleTable::new(),
                teb,
                teb_layout: TebLayout::for_architecture(ProcessArchitecture::X64)
                    .expect("x64 is an architecture rdex has a TEB layout for"),
                modules: Vec::new(),
                virtual_memory: VirtualRegions::new(),
                unwind_tables: UnwindTables::new(),
                resource_languages: EMULATED_RESOURCE_LANGUAGES,
                dynamic_function_tables: Vec::new(),
                exceptions: ExceptionState::default(),
                run_records: probe_assist::RunRecords::default(),
            },
            layout: AddressSpaceLayout::for_architecture(ProcessArchitecture::X64)
                .expect("the x64 layout is validated by rdex's own tests"),
            handlers: HashMap::new(),
            of_world: HashSet::new(),
            syscalls: HashMap::new(),
            synthetic_peb: None,
            teb_proof: None,
            teb_notes: crate::diagnostics::Diagnostics::new(),
            installation: Installation::Configured,
        }
    }

    /// An environment whose heap, trampolines and `VirtualAlloc` band come from
    /// `layout` rather than from this module's 64-bit defaults.
    ///
    /// [`new`](Self::new) keeps the defaults, which are the x64 layout's own
    /// values, so nothing that already built an environment by hand changes
    /// behaviour. What this adds is the only way to get a **32-bit**
    /// environment: every default in this crate is above 4 GiB, and a
    /// trampoline address that a 32-bit import thunk cannot hold is not a wrong
    /// answer but a truncated pointer.
    pub fn for_layout(teb: u64, layout: &AddressSpaceLayout) -> Self {
        let mut environment = Self::new(teb);
        environment.state.trampolines =
            Trampolines::with_slots(layout.trampolines().base, layout.trampoline_slots());
        environment.state.heap = HeapAllocator::new(layout.heap().base, layout.heap().size);
        environment.state.virtual_memory = VirtualRegions::searching(layout.virtual_alloc());
        // The TEB's *shape* comes from the same architecture that chose the
        // band it is mapped in. Taking it from anywhere else would be a second
        // statement of which guest this is, free to disagree with the first.
        environment.state.teb_layout = layout.teb_fields();
        environment.layout = *layout;
        environment
    }

    /// An environment matching `process`: its TEB, its module list, and the
    /// address-space bands its **architecture** calls for.
    ///
    /// The layout is derived from `process.get_architecture()`, which before
    /// Stage 6.1 had no callers at all. That is the whole of what makes a
    /// 32-bit environment possible: nothing here is a constant that happens to
    /// work at one width any more.
    ///
    /// # The stack, heap and trampoline bands are placed, not defaulted
    ///
    /// The layout's stack, heap and trampoline bands are placed exactly as
    /// `VMContext::new` places them —
    /// [`AddressSpaceLayout::with_stack_placed`], then
    /// [`with_heap_placed`](AddressSpaceLayout::with_heap_placed) and
    /// [`with_trampolines_placed`](AddressSpaceLayout::with_trampolines_placed),
    /// over the process's captured ranges, its modules and the memory
    /// [`create_memory`](ProcessTrait::create_memory) hands back — so an
    /// environment built here for a process names the stack a
    /// [`FunctionExecutor`](crate::FunctionExecutor) over the same process
    /// maps, and installs its heap and trampolines where that executor's
    /// would go. That matters because this is the public way in for a caller
    /// who needs to move the heap or the trampolines by hand
    /// (`from_process(p)?.with_heap_region(..)`, then
    /// `ExecutionController::with_environment`), and the environment's stack
    /// band is what the `FS:[0]` chain is bounded by. Before wave 6 task BAND's
    /// fix round 1 it took the architecture's default band, which is not where
    /// the stack is when the process holds that band; before H10 the heap and
    /// the trampolines were the defaults, and only `install`'s retry moved
    /// them.
    ///
    /// The cost is one `create_memory` — a handle onto a dump's mapping, or a
    /// build of a `PeProcess`'s image — and, when the process's account of its
    /// ranges is complete, `is_mapped` questions for one stack, one heap and
    /// one trampoline region at most.
    ///
    /// If you install this environment into a `VMContext` of your own, read
    /// the bands from [`layout`](Self::layout) after
    /// [`install`](Self::install), not from the context's `layout`: see
    /// `install` for the one case (memory mapped over a band after placement)
    /// in which they differ.
    pub fn from_process(process: &dyn ProcessTrait) -> anyhow::Result<Self> {
        let memory = process
            .create_memory()
            .context("building the process memory the stack is placed against")?;
        let layout = AddressSpaceLayout::for_architecture(process.get_architecture())?
            .with_bands_placed(process, |address| memory.is_mapped(address))?;
        Self::from_process_in_layout(process, &layout)
    }

    /// [`from_process`](Self::from_process) with the bands of a layout the
    /// caller already holds — the executor's, whose stack band
    /// `VMContext::new` has placed clear of the process's own memory (wave 6
    /// task BAND). Taking the architecture's default instead would leave the
    /// environment's stack band — the one the `FS:[0]` chain is bounded by —
    /// naming a place the stack is not.
    pub(crate) fn from_process_in_layout(
        process: &dyn ProcessTrait,
        layout: &AddressSpaceLayout,
    ) -> anyhow::Result<Self> {
        let teb_proof = process
            .teb_proof()
            .context("the Windows API layer needs a TEB for GetLastError and TLS")?;
        let teb = match teb_proof {
            Some(proven) => proven.address,
            None => process
                .get_teb_address()
                .context("the Windows API layer needs a TEB for GetLastError and TLS")?,
        };
        let mut environment = Self::for_layout(teb, layout);
        environment.teb_proof = teb_proof;
        if let Some(note) = teb_proof.and_then(|proven| proven.unverified_note()) {
            environment.teb_notes.push(note);
        }
        environment.state.modules = process.list_modules();
        environment.state.dynamic_function_tables = process.dynamic_function_tables();
        environment.synthetic_peb = process.synthetic_peb();
        Ok(environment)
    }

    /// How this environment's TEB was proven, when its process source proved
    /// one (a dump's TEB: its own self-pointer, its WOW64 sibling's, or an
    /// uncaptured listed TEB whose width the other threads prove); `None`
    /// for a TEB the process built.
    pub fn teb_proof(&self) -> Option<crate::teb_worlds::ProvenTeb> {
        self.teb_proof
    }

    /// What this environment noted about its TEB: `PE0180` (`teb-unverified`,
    /// a note) when the TEB that `GetLastError`, TLS, FLS and the SEH stack
    /// bounds read is the thread list's address by convention, nothing in
    /// the dump checked ([`TebProof::Unverified`](crate::teb_worlds::TebProof::Unverified));
    /// empty otherwise.
    pub fn teb_notes(&self) -> &crate::diagnostics::Diagnostics {
        &self.teb_notes
    }

    /// The address-space bands this environment lays its regions out in.
    pub fn layout(&self) -> &AddressSpaceLayout {
        &self.layout
    }

    /// Put the trampoline page somewhere other than
    /// [`DEFAULT_TRAMPOLINE_BASE`]. Once mapped, only the same band is accepted.
    /// If mapping moved the band, finish [`install`](Self::install) first:
    /// it checks the new placement before publishing it in the layout.
    ///
    /// `base` must be page-aligned. This is the escape hatch for a dump that
    /// already owns the default range, so it is used by hand with an address
    /// read off a memory map — and [`MemoryTrait::map`] *asserts* alignment
    /// rather than returning an error, so an unaligned value would abort the
    /// process inside `install` instead of being reported here.
    pub fn with_trampoline_base(self, base: u64) -> Result<Self> {
        check_page_aligned("trampoline base", base)?;
        // Moved in the layout too, so there is one statement of where the band
        // is rather than two — and so the move is checked against the other
        // bands and against the guest's pointer width.
        let table = &self.state.trampolines;
        let slots = if self.layout.trampolines().size == table.region_size() as u64 {
            self.layout.trampoline_slots()
        } else {
            table.capacity()
        };
        self.configure_trampolines(base, slots)
    }

    /// Size the trampoline region for at least `slots` emulated imports,
    /// instead of [`DEFAULT_TRAMPOLINE_SLOTS`]. Once mapped, only requests
    /// that round to the same band are accepted; registered slots are retained.
    /// As with [`with_trampoline_base`](Self::with_trampoline_base), the layout
    /// must already describe the live mapping.
    ///
    /// A PE loaded from disk needs one slot per distinct import — see
    /// [`DEFAULT_TRAMPOLINE_SLOTS`] for what real binaries ask for — and the
    /// default is sized from that measurement, so this is for an image that
    /// exceeds even it. The region is rounded up to a whole page, so the
    /// capacity may be larger than the request; nothing is ever rounded down.
    pub fn with_trampoline_slots(self, slots: usize) -> Result<Self> {
        // The sizing and the band are one decision, not two: on a 32-bit layout
        // a region that outgrows its band puts trampoline addresses somewhere a
        // 4-byte import thunk cannot name. `AddressSpaceLayout` refuses that
        // here, where the number is chosen, instead of leaving it to the first
        // thunk that cannot hold its own address.
        let base = self.state.trampolines.base();
        self.configure_trampolines(base, slots)
    }

    fn configure_trampolines(mut self, base: u64, slots: usize) -> Result<Self> {
        let layout = self
            .layout
            .with_trampoline_region(base, slots)
            .map_err(|error| EmulatorError::InvalidArgument(error.to_string()))?;
        let table = &self.state.trampolines;
        let mapped = table
            .is_installed()
            .then(|| (table.base(), table.region_size() as u64));
        let proposed = layout.trampolines();
        if !self.keep_live_band(self.layout.trampolines(), proposed, mapped)? {
            self.state.trampolines =
                Trampolines::with_slots(proposed.base, layout.trampoline_slots());
        }
        self.layout = layout;
        Ok(self)
    }

    // Installation may have mapped one component before failing on the other.
    // Its live state belongs to the engine: a builder has no engine to migrate it in.
    fn keep_live_band(
        &self,
        current: Band,
        proposed: Band,
        mapped: Option<(u64, u64)>,
    ) -> Result<bool> {
        if mapped.is_none() && !self.is_installed() {
            return Ok(false);
        }
        if current == proposed && mapped == Some((proposed.base, proposed.size)) {
            return Ok(true);
        }
        Err(EmulatorError::InvalidArgument(format!(
            "cannot reconfigure the installed {} band; configure a fresh environment before installation",
            current.name
        )))
    }

    /// Put the heap somewhere other than [`DEFAULT_HEAP_BASE`], or give it a
    /// different size. Once mapped, only the same band is accepted; live
    /// allocations are retained. Finish [`install`](Self::install) before
    /// reapplying a band that moved during mapping.
    ///
    /// `base` and `size` must both be page-aligned and `size` non-zero, for the
    /// reason given on [`with_trampoline_base`](Self::with_trampoline_base).
    pub fn with_heap_region(mut self, base: u64, size: u64) -> Result<Self> {
        check_page_aligned("heap base", base)?;
        check_page_aligned("heap size", size)?;
        if size == 0 {
            return Err(EmulatorError::InvalidArgument(
                "heap size must not be zero".to_string(),
            ));
        }
        let layout = self
            .layout
            .with_heap_region(base, size)
            .map_err(|error| EmulatorError::InvalidArgument(error.to_string()))?;
        if !self.keep_live_band(
            self.layout.heap(),
            layout.heap(),
            self.state.heap.installed_region(),
        )? {
            self.state.heap = HeapAllocator::new(base, size);
        }
        self.layout = layout;
        Ok(self)
    }

    /// Reserve the trampoline page, map the heap, and register the default API
    /// set into `engine`.
    ///
    /// Idempotent, so re-running a function through the same executor does not
    /// double-map anything.
    ///
    /// Also republishes `PEB.ProcessHeap` as the installed heap's handle when
    /// the process invented its PEB (so it equals `GetProcessHeap` on every
    /// path that installs the heap).
    ///
    /// # After `install`, [`layout`](Self::layout) is the authority
    ///
    /// If memory was mapped over the heap's or the trampolines' band after the
    /// layout was placed, `install`'s retry moves the region and this
    /// environment's layout adopts the move — or `install` refuses, naming the
    /// band or the guard the move broke, and unmaps what the retry mapped. A
    /// `VMContext` the caller built separately keeps the layout it placed:
    /// its `layout.heap()` / `layout.trampolines()` do **not** follow such a
    /// move, and `environment.layout()` is the one that names what is mapped.
    /// [`FunctionExecutor::install_windows_environment`](crate::FunctionExecutor::install_windows_environment)
    /// copies it back into its own `vm_context.layout`; a caller on the
    /// `from_process` path has to read it from here.
    pub fn install(&mut self, engine: &mut GuestEngine) -> Result<()> {
        if self.is_installed() {
            return Ok(());
        }

        // Retain this object, including any successful substeps, for retry.
        // Set the state before even the first fallible mapping.
        self.installation = Installation::Incomplete;
        self.state.trampolines.install(engine)?;
        self.state.heap.install(engine)?;
        self.adopt_where_the_net_put_them(engine)?;

        // `PEB.ProcessHeap` and `GetProcessHeap` have to be one number. A
        // synthetic PEB was written from its process's own layout, whose heap
        // band is the default — but this environment's heap can be somewhere
        // else: placed off a process that holds the default band (H10), moved
        // by `with_heap_region`, or moved by `install`'s retry. A stale
        // `ProcessHeap` is worse than none: a guest that allocates through
        // `GetProcessHeap` and frees through its own inline PEB read hands the
        // block to an allocator that does not own it. So the real handle is
        // republished here, where every path that installs the heap passes —
        // `FunctionExecutor::install_windows_environment` and a caller that
        // builds the environment with `from_process` and installs it itself
        // (H10 fix round 1, I1; the republish used to live only in the
        // executor).
        if let Some(peb) = &self.synthetic_peb {
            peb.write_process_heap(&mut engine.memory, self.state.heap.handle())
                .map_err(|error| {
                    error.downcast::<EmulatorError>().unwrap_or_else(|error| {
                        EmulatorError::HookError(format!(
                            "republishing PEB.ProcessHeap as the installed heap's handle {:#x}: {error:#}",
                            self.state.heap.handle()
                        ))
                    })
                })?;
        }

        // Readiness is published last, after the default API set is in place. Set
        // before, a failure inside `register_defaults` would leave a
        // half-registered environment that reports `is_installed()` and whose
        // idempotence check then refuses to try again.
        self.register_defaults()?;
        self.installation = Installation::Ready;
        Ok(())
    }

    /// Make the layout name where `install`'s retry put the heap and the
    /// trampolines, or refuse, naming the band it walked into or the guard it
    /// broke, and take the rejected region back out of the engine.
    ///
    /// # Why the retry is made layout-aware rather than an error
    ///
    /// Since H10 the layout is placed against the process before anything is
    /// installed, so the retry in `HeapAllocator::install` /
    /// `Trampolines::install` (one region further up, 64 or 256 times) fires
    /// only for memory mapped *after* placement — a caller that built the
    /// environment with [`from_process`](Self::from_process) and mapped
    /// something over `layout().heap()` before installing. The spec keeps
    /// that retry as a net. Refusing every time it fires would turn the net
    /// into a second refusal and leave it untestable as a net; letting it
    /// fire silently leaves `layout().heap()` naming a band nothing is mapped
    /// in, and at 32 bits walks the heap from `0x7000_0000` into the synthetic
    /// TEB's band two steps up. So the address the retry chose is **adopted
    /// through the layout's own movers**, which re-validate it: a move into
    /// free space is kept and the layout says so, and a move into another band
    /// is refused here, naming the band and the escape hatch, instead of
    /// running with two bands on one page.
    ///
    /// # The guard is enforced on adoption too, by refusal
    ///
    /// `validate` checks overlap and not the 1 MiB guard the placement search
    /// keeps under any band above a moved one (H10 fix round 1, M1). Adopting
    /// a net move that ends inside that guard — a displaced 64-bit heap at
    /// `0x7FEF_FFE0_0000` whose band was mapped over, stepped to
    /// `0x7FEF_FFF0_0000`, flush against the first address `VirtualAlloc(NULL)`
    /// hands out — would reopen exactly the hazard the guard closed. The
    /// alternative, stepping further until the guard holds, is a second
    /// search inside the net, and the net is not a search: it is one fixed
    /// step pattern in `heap.rs` that H2-B owns. So such a move is **refused
    /// by name** (fix round 2, N3), like a move into a band: the case needs
    /// memory mapped after placement, the refusal says what to do, and the
    /// guard stays a property of every band a layout names.
    ///
    /// # A refused region does not stay behind
    ///
    /// The retry has already mapped the region it chose. On refusal it is
    /// unmapped and the allocator or trampoline table is rebuilt at the
    /// layout's band, uninstalled (fix round 2, N2), so a caller that recovers
    /// on the same engine — `with_heap_region` / `with_trampoline_base`, then
    /// `install` again — finds no live read/write megabyte or 64 KiB of `INT3`
    /// where a stray pointer ought to fault. Installing again without moving
    /// anything makes the same move and gets the same refusal. No trampoline
    /// slot can have been reserved yet: `reserve` refuses before `install`.
    fn adopt_where_the_net_put_them(&mut self, engine: &mut GuestEngine) -> Result<()> {
        let placed = self.layout.trampolines();
        let installed_at = self.state.trampolines.base();
        if installed_at != placed.base {
            match adopt_net_move(self.layout.with_trampoline_base(installed_at), |layout| {
                layout.trampolines()
            }) {
                Ok(adopted) => self.layout = adopted,
                Err(reason) => {
                    engine
                        .memory
                        .unmap(installed_at, self.state.trampolines.region_size())?;
                    self.state.trampolines =
                        Trampolines::with_slots(placed.base, self.state.trampolines.capacity());
                    return Err(EmulatorError::HookError(format!(
                        "the trampoline band at {:#x} was mapped over after the layout was placed, and install's retry moved the trampolines to {installed_at:#x}, where the layout refuses them: {reason}. Choose an unused range with WindowsEnvironment::with_trampoline_base.",
                        placed.base
                    )));
                }
            }
        }

        let placed = self.layout.heap();
        let installed_at = self.state.heap.handle();
        if installed_at != placed.base {
            match adopt_net_move(
                self.layout.with_heap_region(installed_at, placed.size),
                |layout| layout.heap(),
            ) {
                Ok(adopted) => self.layout = adopted,
                Err(reason) => {
                    engine.memory.unmap(installed_at, placed.size as usize)?;
                    self.state.heap = HeapAllocator::new(placed.base, placed.size);
                    return Err(EmulatorError::HookError(format!(
                        "the heap's band at {:#x} was mapped over after the layout was placed, and install's retry moved the heap to {installed_at:#x}, where the layout refuses it: {reason}. Choose an unused range with WindowsEnvironment::with_heap_region.",
                        placed.base
                    )));
                }
            }
        }
        Ok(())
    }

    /// Whether [`install`](Self::install) completed successfully.
    pub fn is_installed(&self) -> bool {
        self.installation == Installation::Ready
    }

    pub(crate) fn install_incomplete(&self) -> bool {
        self.installation == Installation::Incomplete
    }

    /// Read-only view of the heap, TLS bookkeeping, modules and trampolines.
    pub fn state(&self) -> &WinEnvState {
        &self.state
    }

    /// Mutable view, for a caller that wants to seed the module list or inspect
    /// the heap after a run.
    pub fn state_mut(&mut self) -> &mut WinEnvState {
        &mut self.state
    }

    /// Seed the object table from a process's own handle table, so that a
    /// `HANDLE` the dumped process held resolves here to an object of the
    /// kind and name the dump recorded — see [`HandleTable::adopt`] for what
    /// each type seeds as, which state is chosen where the dump has none, and
    /// what is refused.
    ///
    /// [`FunctionExecutor::install_windows_environment`](crate::FunctionExecutor::install_windows_environment)
    /// calls this once with
    /// [`ProcessTrait::handles`], which is empty
    /// for every source but a dump written with `MiniDumpWithHandleData`, so
    /// a caller building the environment by hand seeds nothing unless it
    /// asks. Returns how many entries were bound. A value the table cannot
    /// bind — a sentinel, one above [`FIRST_OBJECT_HANDLE`], or one already
    /// live — is an error naming it and, for a collision, what holds it;
    /// nothing before it is undone, because every entry before it was bound
    /// exactly as it would have been alone.
    pub fn seed_handles_from(&mut self, entries: &[HandleEntry]) -> anyhow::Result<usize> {
        for entry in entries {
            self.state.objects.adopt(entry).with_context(|| {
                format!(
                    "seeding the object table from the process's handle table, at its entry for handle {:#x} (type {:?}, name {:?})",
                    entry.handle, entry.type_name, entry.object_name
                )
            })?;
        }
        Ok(entries.len())
    }

    /// Give `name` a trampoline address and an implementation.
    ///
    /// Registering a name that already has one replaces the implementation and
    /// keeps the address, so a caller can override a default without
    /// invalidating a pointer the guest already holds.
    /// # `abi` is not optional, and that is the point
    ///
    /// A Win32 API is `__stdcall`: the callee pops its own arguments, and
    /// `service_trampoline` has to do that pop by
    /// hand because the trampoline page holds one `INT3` byte and not a
    /// `ret imm16` carrying the number. So the count is a **parameter of
    /// registration**, written down beside the handler whose signature it came
    /// from, with no default to fall back on. A registration that did not carry
    /// it would leave a 32-bit guest's ESP wrong by `4 * argc` from that call
    /// onwards, and nothing in the return value would show it.
    ///
    /// See [`shim_abi`] for where the numbers come from and how they are
    /// checked against the host's own import libraries.
    pub fn register(
        &mut self,
        name: &str,
        abi: ShimAbi,
        handler: impl FnMut(&mut ApiCall<'_>) -> Result<u64> + 'static,
    ) -> Result<u64> {
        let address = self.state.trampolines.reserve(name, Some(abi))?;
        let key = name.to_uppercase();
        self.of_world.remove(&key);
        self.handlers.insert(key, Box::new(handler));
        Ok(address)
    }

    /// Every implemented API and the callee stack discipline it was registered
    /// with, sorted by name.
    ///
    /// This exists so the argument counts can be *asked for* rather than
    /// transcribed: `rdex/tests/win32_abi_oracle.rs` generates its
    /// `i686-pc-windows-msvc` link probe from exactly this list, so what the
    /// host checks is what the crate registered and not a second copy of it
    /// that can drift. Same argument as
    /// [`implemented_names`](Self::implemented_names), one column wider.
    pub fn registered_abis(&self) -> Vec<(&str, ShimAbi)> {
        let mut rows: Vec<(&str, ShimAbi)> = self
            .state
            .trampolines
            .entries()
            .filter(|(name, _)| self.has_handler(name))
            .filter_map(|(name, abi)| abi.map(|abi| (name, abi)))
            .collect();
        rows.sort_unstable_by(|left, right| left.0.cmp(right.0));
        rows
    }

    /// Give `name` a trampoline address but no implementation.
    ///
    /// This is how an import that the guest resolves but this layer does not
    /// implement is made to behave correctly: `GetProcAddress` hands back a
    /// real, non-null pointer — a guest that checks for null carries on down the
    /// path it would take on Windows — and the failure arrives at the moment of
    /// the *call*, naming the API. Failing at resolve time instead would send
    /// the guest down its error path and hide what it actually wanted.
    /// No [`ShimAbi`] is recorded, and none is needed: the failure happens at
    /// the moment of the call, in `invoke`, before any stack
    /// arithmetic. An import this layer cannot service has no stack discipline
    /// to honour because it never returns to the guest at all.
    pub fn declare(&mut self, name: &str) -> Result<u64> {
        self.state.trampolines.reserve(name, None)
    }

    /// The trampoline address of `name`, if it has been registered or declared.
    pub fn trampoline(&self, name: &str) -> Option<u64> {
        self.state.trampolines.address_of(name)
    }

    /// Whether `name` has an implementation, as opposed to only a slot.
    ///
    /// The APIs that answer with a simulated world have one only during a run
    /// that was given a world.
    pub fn is_implemented(&self, name: &str) -> bool {
        self.has_handler(name)
            && (self.state.run_records.world.is_some()
                || !self.of_world.contains(&name.to_uppercase()))
    }

    fn has_handler(&self, name: &str) -> bool {
        self.handlers.contains_key(&name.to_uppercase())
    }

    /// Every API that has an implementation, sorted, as it was spelled when it
    /// was registered.
    ///
    /// This exists so the shim set can be *asked for* rather than transcribed.
    /// `remu64-coverage --imports --have <list>` reports what fraction of the
    /// sample's entry points never meet a missing API, and the one way that
    /// number goes quietly wrong is a hand-copied list — which is why the plan
    /// item that produced these shims says to re-run the tool rather than
    /// re-argue the ranking. `rdex/tests/winapi_test.rs` prints exactly this,
    /// comma-joined, so the command line can be pasted from a test run.
    ///
    /// [`declare`](Self::declare)d names are excluded: a slot with no handler
    /// is the opposite of coverage. The APIs only a simulated world answers are
    /// included; [`is_implemented`](Self::is_implemented) tells them apart.
    pub fn implemented_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .state
            .trampolines
            .names()
            .filter(|name| self.has_handler(name))
            .collect();
        names.sort_unstable();
        names
    }

    /// Route system-call number `number` to the API registered as `name`, whose
    /// handler will then read its arguments with the NT syscall register table
    /// (R10, RDX, R8, R9) instead of the Win64 one.
    ///
    /// There are no default bindings on purpose: syscall numbers change between
    /// Windows builds and nothing in a dump pins them down. See
    /// [`crate::syscall`].
    pub fn bind_syscall(&mut self, number: u64, name: &str) -> Result<()> {
        if !self.is_implemented(name) {
            return Err(EmulatorError::HookError(format!(
                "cannot bind syscall {:#x} to `{}`: no handler is registered under that name",
                number, name
            )));
        }
        self.syscalls.insert(number, name.to_string());
        Ok(())
    }

    /// Service an interrupt: an emulated import, a `SYSCALL`, or neither.
    ///
    /// `size` is the length of the trapping instruction, so `RIP - size` is the
    /// address it was at — RIP has already been advanced past it by the time a
    /// hook runs.
    ///
    /// An `INT3` outside the trampoline page is `STATUS_BREAKPOINT`, raised
    /// to the guest's own handlers by the exception dispatcher
    /// ([`exceptions`]) — with no debugger attached, that is what Windows
    /// does with it, and a guest that installs a vectored handler and
    /// executes `int3` to see whether one is attached gets the answer it
    /// would get there. Before the dispatcher existed a stray `INT3` was
    /// left alone as "a debugger breakpoint"; now one nothing handles ends
    /// the run naming itself, as the process would have ended. A caller
    /// that wants the old no-op — tracing a dump littered with a debugger's
    /// breakpoints — asks for it with [`keep_int3_as_no_op`](Self::keep_int3_as_no_op).
    /// `INT 0x29` (`__fastfail`) and `INT 0x2D` (the kernel debug service)
    /// are not requests for a service but the thread's last instruction,
    /// and end the run naming themselves. Any other `INT` is left alone.
    ///
    /// The guest calls the dispatcher makes run with no hooks besides this
    /// environment's; [`on_interrupt_with`](Self::on_interrupt_with) is the
    /// form that carries the run's own.
    pub fn on_interrupt(
        &mut self,
        engine: &mut GuestEngine,
        interrupt: u64,
        size: usize,
    ) -> Result<()> {
        self.on_interrupt_with(engine, interrupt, size, &mut NoRest)
    }

    /// [`on_interrupt`](Self::on_interrupt), with the run's other hooks
    /// (tracing, the zero-page filler, the PEB refusal) for the guest
    /// calls a handler-calling shim makes — `__C_specific_handler`'s
    /// filters, `RtlUnwindEx`'s unwind handlers, `UnhandledExceptionFilter`'s
    /// filter — so a handler runs under the same rules as the code that
    /// raised the exception.
    pub fn on_interrupt_with(
        &mut self,
        engine: &mut GuestEngine,
        interrupt: u64,
        size: usize,
        rest: &mut GuestHooks<'_>,
    ) -> Result<()> {
        self.on_interrupt_inner(engine, interrupt, size, rest)
            .map_err(probe_assist::public_error)
    }

    pub(crate) fn on_interrupt_inner(
        &mut self,
        engine: &mut GuestEngine,
        interrupt: u64,
        size: usize,
        rest: &mut GuestHooks<'_>,
    ) -> Result<()> {
        let rip = engine.try_reg_read(Register::RIP)?;
        let site = rip.wrapping_sub(size as u64);

        if self.state.trampolines.contains(site) {
            return self.service_trampoline(engine, site, rest);
        }

        if interrupt == BREAKPOINT_INTERRUPT {
            // `STATUS_BREAKPOINT`: `ExceptionAddress` on the `int3` **and
            // the context's `Rip` on it too** — the kernel takes the trap's
            // return address back by one, so a handler that advances `Rip`
            // by one lands on the byte after the `int3`. Measured against
            // the host's record 2026-09-18 (`tests/seh_host_oracle.rs`);
            // the controller's brief had `Rip` past the `int3`, and the
            // host overruled it. One parameter, `BREAKPOINT_BREAK` (0):
            // the kernel's `KiBreakpointTrap` sets `NumberParameters = 1`
            // (measured). Dispatched here, inside the hook — a run rdex owns
            // reports an unhandled one typed through `run_guest`, a plain
            // `execute_with_hooks` run as this hook's error — unless the
            // caller asked for the pre-dispatcher no-op.
            if self.state.exceptions.int3_is_no_op {
                return Ok(());
            }
            // The same on x86 (`tests/seh32_host_oracle.rs`, the same day):
            // address and `Eip` on the `int3`, one parameter, the context's
            // flags the architecture's hardware-exception set.
            let mut record = ExceptionRecord::new(exceptions::STATUS_BREAKPOINT, 0, site);
            record.information = vec![0];
            let mut context = self.capture(engine)?;
            context.rip = site;
            let flags = self.hardware_exception_context_flags();
            return self.dispatch_from_hook(engine, rest, record, context, flags);
        }

        if let Some(&(_, what, arg_register, arg_name)) = FATAL_INTERRUPTS
            .iter()
            .find(|&&(vector, ..)| vector == interrupt)
        {
            // Which register carries the argument depends on the vector —
            // `__fastfail`'s code is in RCX, the debug service's index in RAX
            // — so the table says which, rather than this naming one and being
            // wrong for the other half.
            let arg = engine.try_reg_read(arg_register)?;
            self.state.run_records.fatal = Some(probe_assist::FatalInterrupt {
                vector: interrupt,
                code: arg,
                site,
            });
            return Err(EmulatorError::HookError(format!(
                "INT {:#04x} ({}) at {:#x}, {} = {:#x}: the code under analysis deliberately \
                 ended the process here. On Windows this instruction does not return, so \
                 continuing past it would produce a result the real thread never reached.",
                interrupt, what, site, arg_name, arg
            )));
        }

        if interrupt == SYSCALL_INTERRUPT {
            let number = engine.try_reg_read(Register::RAX)?;
            #[cfg(feature = "emulate")]
            if !self.syscalls.contains_key(&number) && self.enters_service(engine, number)? {
                return Ok(());
            }
            let status = self.dispatch_syscall_at(engine, number, site)?;
            engine.try_reg_write(Register::RAX, status)?;
        }

        Ok(())
    }

    /// Run the API whose slot is at `site`, then return to the caller.
    ///
    /// The `ret` is done by hand because nothing executed one: the return
    /// address comes out of `[RSP]`, RSP moves up by the 8 bytes it occupied,
    /// and RIP goes to the target. A RIP write from `on_interrupt` survives —
    /// see [`trampoline`] for why that is the hook this has to be serviced from.
    ///
    /// ## Divergence from Windows
    ///
    /// A real API destroys the volatile registers (RCX, RDX, R8-R11, XMM0-XMM5).
    /// These handlers write only RAX and leave the rest as the caller set them.
    /// Scrambling them would model Windows more faithfully and catch guest code
    /// that wrongly relies on a volatile register surviving a call, but it would
    /// also make every run depend on the particular garbage chosen, and an
    /// analysis result that changes when the garbage changes is not worth
    /// having. Determinism wins.
    ///
    /// ## Three things here are the guest's architecture, not this file's
    ///
    /// The return address is **pointer-width**, the stack pointer moves by that
    /// same width, and the arguments are read with the register table the
    /// guest's own convention uses. All three used to be the 64-bit answer
    /// unconditionally, and all three are wrong for a 32-bit guest:
    ///
    /// - An 8-byte read at `[ESP]` takes the return address **and the first
    ///   argument**, and returns to the two glued together.
    /// - `ESP + 8` leaves the stack four bytes past where it belongs.
    /// - [`CallAbi::Fastcall`] reads RCX/RDX/R8/R9, which a 32-bit caller never
    ///   wrote — every argument would be whatever those registers happened to
    ///   hold.
    ///
    /// ## And the fourth: the callee pops
    ///
    /// A Win32 API is `__stdcall`, so the *callee* pops its own arguments, and
    /// there is no `ret imm16` here to do it — the trampoline page is one
    /// `INT3` byte. The count comes from the slot's [`ShimAbi`], which
    /// [`register`](Self::register) required at registration time. A trampoline
    /// that pops nothing leaves the guest's ESP wrong by `4 * argc` with the
    /// corruption surfacing far from its cause, and **no return value can show
    /// it** — which is why the check that this is right is an ESP comparison
    /// (`rdex/tests/win32_abi_test.rs`) and not a returned number.
    ///
    /// A slot with no [`ShimAbi`] is a *declared* import, and `invoke` below
    /// fails naming it before this function reaches the pop.
    fn service_trampoline(
        &mut self,
        engine: &mut GuestEngine,
        site: u64,
        rest: &mut GuestHooks<'_>,
    ) -> Result<()> {
        let name = self.state.trampolines.name_at(site)?.to_string();
        if name == world::back_calls::RETURN {
            if let Some(work) = &self.state.run_records.work {
                let mut steps = work.back_returns.lock().unwrap_or_else(|p| p.into_inner());
                steps.push(work.step.get());
            }
            let call = self.end_call_back(engine)?;
            return self.answer(engine, call, rest);
        }
        let shim_abi = self.state.trampolines.abi_at(site)?;
        // Registered services are admitted before reading guest arguments or
        // the return address. A merely declared import has no handler.
        if shim_abi.is_some() {
            engine.charge_call()?;
        }

        // **One `match` for all four**, not four matches on the same value: a
        // 32-bit return address read beside a 64-bit stack adjustment is a
        // combination that runs to completion and returns to the wrong place,
        // and separate branches are how the two get to disagree.
        let (pointer_bytes, call_abi, callee_pops) = match self.layout.architecture() {
            ProcessArchitecture::X86 => (4u64, CallAbi::Stdcall32, true),
            // ARM64 cannot reach here: `AddressSpaceLayout::for_architecture`
            // refuses it, so no environment can hold such a layout.
            ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => {
                (8u64, CallAbi::Fastcall, false)
            }
        };

        let entry_sp = engine.try_reg_read(Register::RSP)?;
        let return_address = match pointer_bytes {
            4 => u64::from(engine.memory.read_u32(entry_sp)?),
            _ => engine.memory.read_u64(entry_sp)?,
        };

        // The callee's pop, which only a callee-pop convention has. Win64 has
        // none, so this is zero for a 64-bit guest however many arguments the
        // API takes. A slot with no `ShimAbi` is a *declared* import, and
        // `invoke` below fails naming it. Handed to the reentrant shims too:
        // one that continues the caller (`RaiseException`, `RtlUnwind`)
        // continues it with the stack the `ret imm16` would have left.
        let callee_pop = match shim_abi {
            Some(abi) if callee_pops => abi.callee_pop_bytes(),
            _ => 0,
        };

        let trap = Trap {
            entry_rsp: entry_sp,
            site,
            callee_pop,
        };
        let index = if self.state.run_records.assist.is_some() {
            let depth = self.state.exceptions.depth();
            let dispatcher = depth > 0
                && return_address
                    == if pointer_bytes == 4 {
                        exceptions::nested_sentinel_32(depth)
                    } else {
                        exceptions::nested_sentinel(depth)
                    };
            let exception_address = dispatcher
                .then_some(self.state.run_records.dispatch_site)
                .flatten();
            let modelled = self.is_implemented(&name);
            let index = self
                .state
                .run_records
                .assist
                .as_mut()
                .expect("installed")
                .begin(site, dispatcher, exception_address, modelled);
            let unbound = self
                .state
                .run_records
                .assist
                .as_ref()
                .and_then(|a| a.unbound.get(&site).copied());
            if unbound.is_none() && !modelled {
                let contract = self
                    .state
                    .run_records
                    .assist
                    .as_ref()
                    .expect("installed")
                    .contracts
                    .get(&site)
                    .cloned();
                if let Some(contract) = contract {
                    let hit_site = self.state.run_records.work.as_ref().map(|w| w.site.get());
                    let alignment = self
                        .state
                        .run_records
                        .assist
                        .as_ref()
                        .expect("installed")
                        .alignment_at(hit_site);
                    let contract = if alignment.is_err() {
                        Err(())
                    } else {
                        contract
                    };
                    let alignment = alignment.ok().flatten();
                    let stopped = match contract {
                        Ok(contract) => {
                            let stack = self.state.stack(&self.layout);
                            // An explicit substitute for an unimplemented import is a host service too.
                            engine.charge_call()?;
                            self.state
                                .run_records
                                .assist
                                .as_mut()
                                .expect("installed")
                                .contract(engine, index, &contract, entry_sp, stack, alignment)?
                        }
                        Err(()) => Some(probe_contract::ContractStop::Refused),
                    };
                    if let Some(stop) = stopped {
                        let assist = self.state.run_records.assist.as_mut().expect("installed");
                        assist.contract_stop = Some((index, stop));
                        assist.stop = Some(probe_assist::AssistStop {
                            index,
                            by_dispatcher: depth > 0,
                            exception_address,
                            unbound: None,
                            refused: None,
                        });
                        return Err(self.state.run_records.missing(&name, entry_sp, site));
                    }
                    engine.try_reg_write(Register::RIP, return_address)?;
                    crate::api_census::record(&name);
                    return Ok(());
                }
            }
            if unbound.is_none()
                && !modelled
                && depth == 0
                && self
                    .state
                    .run_records
                    .assist
                    .as_ref()
                    .expect("installed")
                    .continue_unchecked
            {
                let decision = self
                    .state
                    .run_records
                    .assist
                    .as_mut()
                    .expect("installed")
                    .fallback(site, &name);
                match decision {
                    Ok(pop) => {
                        let after = entry_sp
                            .checked_add(pointer_bytes)
                            .and_then(|sp| sp.checked_add(u64::from(pop.bytes)));
                        if let Some(sp) =
                            after.filter(|sp| pointer_bytes == 8 || *sp <= u64::from(u32::MAX))
                        {
                            engine.charge_call()?;
                            self.state
                                .run_records
                                .assist
                                .as_mut()
                                .expect("installed")
                                .unchecked(engine, index, pop)?;
                            if let Some(work) = &self.state.run_records.work
                                && work.unchecked_step.get() == 0
                            {
                                work.unchecked_step.set(work.step.get());
                            }
                            engine.try_reg_write(Register::RSP, sp)?;
                            engine.try_reg_write(Register::RIP, return_address)?;
                            crate::api_census::record(&name);
                            return Ok(());
                        }
                        self.state
                            .run_records
                            .assist
                            .as_mut()
                            .expect("installed")
                            .stop = Some(probe_assist::AssistStop {
                            index,
                            by_dispatcher: false,
                            exception_address: None,
                            unbound: None,
                            refused: Some(probe_pop::Refused::Unknown),
                        });
                    }
                    Err(why) => {
                        if why == probe_pop::Refused::Cancelled
                            && let Some(work) = &self.state.run_records.work
                        {
                            work.stop.set(Some(probe_work::Stop::Cancelled));
                        }
                        self.state
                            .run_records
                            .assist
                            .as_mut()
                            .expect("installed")
                            .stop = Some(probe_assist::AssistStop {
                            index,
                            by_dispatcher: false,
                            exception_address: None,
                            unbound: None,
                            refused: Some(why),
                        });
                    }
                }
                return Err(self.state.run_records.missing(&name, entry_sp, site));
            }
            if unbound.is_some() || !modelled {
                self.state.run_records.paused = self.state.exceptions.is_outermost();
                let exception_address = dispatcher
                    .then_some(self.state.run_records.dispatch_site)
                    .flatten();
                self.state
                    .run_records
                    .assist
                    .as_mut()
                    .expect("installed")
                    .stop = Some(probe_assist::AssistStop {
                    index,
                    by_dispatcher: depth > 0,
                    exception_address,
                    unbound,
                    refused: None,
                });
                if unbound.is_none() {
                    crate::api_census::record(&name);
                }
                return Err(self.state.run_records.missing(
                    if unbound.is_some() { "" } else { &name },
                    entry_sp,
                    site,
                ));
            }
            Some(index)
        } else {
            None
        };
        let call = Answer {
            name,
            abi: call_abi,
            trap,
            return_address,
            index,
        };
        self.answer(engine, call, rest)
    }

    /// Run the function that was called, and return to its caller.
    fn answer(
        &mut self,
        engine: &mut GuestEngine,
        call: Answer,
        rest: &mut GuestHooks<'_>,
    ) -> Result<()> {
        let Trap {
            entry_rsp,
            site,
            callee_pop,
        } = call.trap;
        let index = call.index;
        if let Some(assist) = &mut self.state.run_records.assist {
            assist.answers = index;
        }
        let value = match self.invoke(engine, &call.name, call.abi, call.trap, rest)? {
            Invoked::Returned(value) => value,
            Invoked::Waits => {
                self.state.keep_call(call);
                return Ok(());
            }
            Invoked::CallsBack => return self.begin_call_back(engine, call),
            // The handler loaded a context and the run continues there —
            // or stopped the engine with a landing for the loop of the run
            // it belongs to: RAX, RSP and RIP are the record's, and the
            // `ret` below would pop a slot of the *restored* stack into
            // RIP.
            Invoked::Resumed => {
                if let Some(index) = index {
                    self.state
                        .run_records
                        .assist
                        .as_mut()
                        .expect("installed")
                        .log[index as usize]
                        .resumed = true;
                }
                return Ok(());
            }
        };

        if let Some(work) = &self.state.run_records.work {
            work.access(0)?;
        }
        let (pointer_bytes, return_register) = match call.abi {
            CallAbi::Stdcall32 => (4, Register::EAX),
            CallAbi::Fastcall | CallAbi::Syscall => (8, Register::RAX),
        };
        engine.try_reg_write(return_register, value)?;
        let wide = pointer_bytes == 4 && self.state.trampolines.returns_edx_eax_at(site)?;
        if wide {
            engine.try_reg_write(Register::EDX, value >> 32)?;
        }
        if let Some(index) = index {
            self.state
                .run_records
                .assist
                .as_mut()
                .expect("installed")
                .returned(engine, index, value, wide)?;
        }
        engine.try_reg_write(Register::RSP, entry_rsp + pointer_bytes + callee_pop)?;
        engine.try_reg_write(Register::RIP, call.return_address)?;
        Ok(())
    }

    /// Look up and run a handler. The name is taken by reference and the
    /// handler map and the state are borrowed separately, which is the whole
    /// reason [`WinEnvState`] is its own type.
    fn invoke(
        &mut self,
        engine: &mut GuestEngine,
        name: &str,
        abi: CallAbi,
        trap: Trap,
        rest: &mut GuestHooks<'_>,
    ) -> Result<Invoked> {
        let _work_scope = self.state.run_records.work.clone().map(|work| {
            work.api_step.set(work.step.get());
            probe_work::Scope::enter(work)
        });
        let Trap {
            entry_rsp,
            site,
            callee_pop,
        } = trap;
        // The one choke point every guest call to an emulated import passes
        // through, and therefore the only place `rdex` can answer "which of the
        // APIs this crate claims to implement does nothing call?" from
        // executions rather than from a guess. Off by default at the cost of
        // one already-initialised `OnceLock` load; see `crate::api_census`.
        crate::api_census::record(name);

        let key = name.to_uppercase();

        // The shims that call guest code cannot run as a boxed handler: the
        // handler table and the state are borrowed for the call, and a
        // nested run needs the whole environment to service the
        // trampolines the callee reaches. They are methods, dispatched by
        // name here, with the same three facts an `ApiCall` carries. See
        // `exceptions`.
        if REENTRANT_NAMES.contains(&key.as_str()) {
            if !self.handlers.contains_key(&key) {
                return Err(self.state.run_records.missing(name, entry_rsp, site));
            }
            let call = Reentrant {
                name: name.to_string(),
                abi,
                entry_rsp,
                site,
                callee_pop,
            };
            let result = match key.as_str() {
                "__C_SPECIFIC_HANDLER" => self.c_specific_handler(engine, rest, &call),
                "RTLUNWINDEX" => self.rtl_unwind_ex(engine, rest, &call),
                "RTLUNWIND" => self.rtl_unwind(engine, rest, &call),
                "INITONCEEXECUTEONCE" => self.execute_once(engine, rest, &call, false),
                "RTLRUNONCEEXECUTEONCE" => self.execute_once(engine, rest, &call, true),
                "ENUMSYSTEMLOCALESEX" => self.tell_languages(engine, rest, &call, true),
                "ENUMSYSTEMLOCALESW" => self.tell_languages(engine, rest, &call, false),
                "RAISEEXCEPTION" => self.raise_exception(engine, rest, &call),
                "DBGBREAKPOINT" | "DEBUGBREAK" => self.debug_break(engine, rest, &call),
                "UNHANDLEDEXCEPTIONFILTER" => self.unhandled_exception_filter(engine, rest, &call),
                other => Err(EmulatorError::HookError(format!(
                    "`{other}` is listed as a reentrant shim but has no reentrant path"
                ))),
            };
            if result.is_ok() {
                self.state.run_records.shim_refusal = None;
            }
            return result;
        }
        if key == "FLSFREE" {
            let call = Reentrant {
                name: name.to_string(),
                abi,
                entry_rsp,
                site,
                callee_pop,
            };
            self.end_fls_value(engine, rest, &call)?;
        }

        let WindowsEnvironment {
            state,
            handlers,
            of_world,
            ..
        } = self;

        let handler = handlers
            .get_mut(&key)
            .filter(|_| state.run_records.world.is_some() || !of_world.contains(&key))
            .ok_or_else(|| state.run_records.missing(name, entry_rsp, site))?;

        let mut call = ApiCall {
            name,
            abi,
            entry_rsp,
            engine,
            state,
            resumed: false,
        };
        let value = handler(&mut call)?;
        if let Some(work) = &call.state.run_records.work {
            work.settle(call.engine)?;
        }
        call.state.run_records.shim_refusal = None;
        if call.state.waits() {
            return Ok(Invoked::Waits);
        }
        let world = call.state.run_records.world.as_ref();
        if world.is_some_and(|world| world.back_calls.has_asked()) {
            return Ok(Invoked::CallsBack);
        }
        call.state.settle(call.engine);
        Ok(if call.resumed {
            Invoked::Resumed
        } else {
            Invoked::Returned(value)
        })
    }

    /// Register everything [`install`](Self::install) provides out of the box.
    ///
    /// # The second argument is the callee's stack discipline
    ///
    /// Every row below carries a [`ShimAbi`], and it is a **number a 32-bit
    /// guest's ESP depends on**, not documentation: `ShimAbi::stdcall(3)` means
    /// the trampoline pops twelve bytes on the way out, because a Win32 API is
    /// `__stdcall` and there is no `ret imm16` in a page of `INT3` to do it.
    ///
    /// Each count is the API's declared argument count, read from the same
    /// signature the handler beside it was written from — and **every one of
    /// them is checked against the host**. A 32-bit `__stdcall` symbol is
    /// decorated `_Name@N` with `N` the argument area in bytes, and
    /// `rdex/tests/win32_abi_oracle.rs` compares all of these against the
    /// decoration in the Windows SDK's own x86 import libraries, asking this
    /// environment for the list rather than keeping a copy of it.
    ///
    /// The `__cdecl` rows carry no count on purpose; see [`shim_abi`].
    fn register_defaults(&mut self) -> Result<()> {
        for (name, abi, handler) in dates::HANDLERS
            .iter()
            .chain(waits::HANDLERS)
            .chain(timers::HANDLERS)
            .chain(heaps::HANDLERS)
            .chain(movable::HANDLERS)
            .chain(plain::HANDLERS)
            .chain(counted::HANDLERS)
            .chain(own_memory::HANDLERS)
            .chain(native::HANDLERS)
            .chain(native_objects::HANDLERS)
            .chain(codes::HANDLERS)
            .chain(winrt::HANDLERS)
            .chain(guids::HANDLERS)
            .chain(world::file_versions::QUERY)
            .chain(world::desktop::STRING)
            .chain(variants::HANDLERS)
            .chain(world::shell::HANDLERS)
            .chain(paths::PAIRS)
            .chain(searches::PAIRS)
            .chain(searches::HANDLERS)
            .chain(units::PAIRS)
            .chain(formatted::HANDLERS)
            .chain(back_trace::HANDLERS)
            .chain(threads::itself::HANDLERS)
            .chain(threads::native::HANDLERS)
            .chain(object::HANDLERS)
            .chain(world::languages::HANDLERS)
            .chain(world::sids::HANDLERS)
            .chain(world::descriptors::HANDLERS)
            .chain(world::network::HANDLERS)
            .chain(world::crypto::HANDLERS)
        {
            self.register(name, *abi, *handler)?;
        }
        for (name, abi, handler) in world::handlers() {
            self.register(name, *abi, *handler)?;
            self.of_world.insert(name.to_uppercase());
        }
        self.register(
            "GetProcessHeap",
            ShimAbi::stdcall(0),
            heap_api::get_process_heap,
        )?;
        self.register("RtlAllocateHeap", ShimAbi::stdcall(3), heap_api::allocate)?;
        self.register("HeapAlloc", ShimAbi::stdcall(3), heap_api::allocate)?;
        self.register("RtlFreeHeap", ShimAbi::stdcall(3), heap_api::free)?;
        self.register("HeapFree", ShimAbi::stdcall(3), heap_api::free)?;
        self.register("HeapSize", ShimAbi::stdcall(3), heap_api::size)?;
        self.register(
            "RtlReAllocateHeap",
            ShimAbi::stdcall(4),
            heap_api::reallocate,
        )?;
        self.register("HeapReAlloc", ShimAbi::stdcall(4), heap_api::reallocate)?;

        self.register("LoadLibraryA", ShimAbi::stdcall(1), loader::load_library_a)?;
        self.register("LoadLibraryW", ShimAbi::stdcall(1), loader::load_library_w)?;
        self.register(
            "LoadLibraryExA",
            ShimAbi::stdcall(3),
            loader::load_library_ex_a,
        )?;
        self.register(
            "LoadLibraryExW",
            ShimAbi::stdcall(3),
            loader::load_library_ex_w,
        )?;
        self.register("FreeLibrary", ShimAbi::stdcall(1), loader::free_library)?;
        self.register(
            "RtlPcToFileHeader",
            ShimAbi::stdcall(2),
            loader::rtl_pc_to_file_header,
        )?;
        self.register(
            "GetModuleFileNameA",
            ShimAbi::stdcall(3),
            loader::get_module_file_name_a,
        )?;
        self.register(
            "GetModuleFileNameW",
            ShimAbi::stdcall(3),
            loader::get_module_file_name_w,
        )?;
        self.register(
            "GetModuleHandleA",
            ShimAbi::stdcall(1),
            loader::get_module_handle_a,
        )?;
        self.register(
            "GetModuleHandleW",
            ShimAbi::stdcall(1),
            loader::get_module_handle_w,
        )?;
        self.register(
            "GetModuleHandleExA",
            ShimAbi::stdcall(3),
            loader::get_module_handle_ex_a,
        )?;
        self.register(
            "GetModuleHandleExW",
            ShimAbi::stdcall(3),
            loader::get_module_handle_ex_w,
        )?;
        self.register(
            "GetProcAddress",
            ShimAbi::stdcall(2),
            loader::get_proc_address,
        )?;

        // `HRSRC FindResourceA(HMODULE, LPCSTR lpName, LPCSTR lpType)` and
        // the `W` form; `FindResourceEx` takes `lpType` **before** `lpName`
        // and a `WORD wLanguage` after both — four slots, the `WORD` widened
        // to one.
        self.register(
            "FindResourceA",
            ShimAbi::stdcall(3),
            resources::find_resource_a,
        )?;
        self.register(
            "FindResourceW",
            ShimAbi::stdcall(3),
            resources::find_resource_w,
        )?;
        self.register(
            "FindResourceExA",
            ShimAbi::stdcall(4),
            resources::find_resource_ex_a,
        )?;
        self.register(
            "FindResourceExW",
            ShimAbi::stdcall(4),
            resources::find_resource_ex_w,
        )?;
        // `HGLOBAL LoadResource(HMODULE, HRSRC)`,
        // `DWORD SizeofResource(HMODULE, HRSRC)`, `LPVOID LockResource(HGLOBAL)`,
        // `BOOL FreeResource(HGLOBAL)`.
        self.register(
            "LoadResource",
            ShimAbi::stdcall(2),
            resources::load_resource,
        )?;
        self.register(
            "SizeofResource",
            ShimAbi::stdcall(2),
            resources::sizeof_resource,
        )?;
        self.register(
            "LockResource",
            ShimAbi::stdcall(1),
            resources::lock_resource,
        )?;
        self.register(
            "FreeResource",
            ShimAbi::stdcall(1),
            resources::free_resource,
        )?;

        self.register(
            "NtProtectVirtualMemory",
            ShimAbi::stdcall(5),
            memory::nt_protect_virtual_memory,
        )?;
        self.register(
            "VirtualProtect",
            ShimAbi::stdcall(4),
            memory::virtual_protect,
        )?;
        self.register(
            "VirtualAlloc",
            ShimAbi::stdcall(4),
            virtual_memory::virtual_alloc,
        )?;
        self.register(
            "VirtualFree",
            ShimAbi::stdcall(3),
            virtual_memory::virtual_free,
        )?;
        self.register(
            "VirtualQuery",
            ShimAbi::stdcall(3),
            virtual_memory::virtual_query,
        )?;

        self.register("TlsAlloc", ShimAbi::stdcall(0), tls_api::alloc)?;
        self.register("TlsFree", ShimAbi::stdcall(1), tls_api::free)?;
        self.register("TlsGetValue", ShimAbi::stdcall(1), tls_api::get_value)?;
        self.register("TlsSetValue", ShimAbi::stdcall(2), tls_api::set_value)?;

        self.register("FlsAlloc", ShimAbi::stdcall(1), fls::alloc)?;
        self.register("FlsFree", ShimAbi::stdcall(1), fls::free)?;
        self.register("FlsGetValue", ShimAbi::stdcall(1), fls::get_value)?;
        self.register("FlsGetValue2", ShimAbi::stdcall(1), fls::get_value2)?;
        self.register("FlsSetValue", ShimAbi::stdcall(2), fls::set_value)?;

        self.register("GetLastError", ShimAbi::stdcall(0), last_error_api::get)?;
        self.register("SetLastError", ShimAbi::stdcall(1), last_error_api::set)?;
        // `ntdll`'s own pair, and the same TEB field. `RtlSetLastWin32Error`
        // is the highest-value single missing name in the depth ranking after
        // `SetLastError` itself: **1,114 entry points reach it at depth 0**,
        // second only to `SetLastError`, from twelve binaries.
        self.register(
            "RtlSetLastWin32Error",
            ShimAbi::stdcall(1),
            last_error_api::set,
        )?;
        self.register(
            "RtlGetLastWin32Error",
            ShimAbi::stdcall(0),
            last_error_api::get,
        )?;
        self.register(
            "RtlNtStatusToDosError",
            ShimAbi::stdcall(1),
            ntstatus::rtl_nt_status_to_dos_error,
        )?;
        // `PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase, PUNWIND_HISTORY_TABLE HistoryTable)`
        // — an ntdll export that kernel32 forwards, and the first row with no
        // 32-bit callee: x86 has no `.pdata`, and no 32-bit system DLL or x86
        // import library carries the name (measured; see [`shim_abi`]). The
        // handler refuses a 32-bit call by name, so the row carries no count.
        self.register(
            "RtlLookupFunctionEntry",
            ShimAbi::X64Only,
            unwind::rtl_lookup_function_entry,
        )?;
        // The unwinder, guest-visible (hardening wave 5, task 2). The rows'
        // conventions are what the SDK's x86 import libraries say, measured
        // 2026-09-18 (`10.0.28000.0\um\x86\ntdll.lib` and `kernel32.lib`),
        // and two of the four disagree with the brief's "all four 64-bit
        // only":
        //
        // | declaration | x86 decoration | row |
        // |---|---|---|
        // | `PEXCEPTION_ROUTINE RtlVirtualUnwind(DWORD, DWORD64, DWORD64, PRUNTIME_FUNCTION, PCONTEXT, PVOID*, PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS)` | absent | `X64Only` |
        // | `VOID RtlUnwindEx(PVOID, PVOID, PEXCEPTION_RECORD, PVOID, PCONTEXT, PUNWIND_HISTORY_TABLE)` | absent | `X64Only` |
        // | `VOID RtlCaptureContext(PCONTEXT)` | `_RtlCaptureContext@4` | `stdcall(1)` |
        // | `VOID __cdecl RtlRestoreContext(PCONTEXT, PEXCEPTION_RECORD)` | `_RtlRestoreContext`, undecorated | `Cdecl` |
        //
        // x86 has both of the last two — a 32-bit `CONTEXT` is a different
        // record — and the count and the convention are the x86 callee's,
        // checked by `tests/win32_abi_oracle.rs`; the handlers refuse a
        // 32-bit call by name because the x86 record is not modelled here.
        self.register(
            "RtlVirtualUnwind",
            ShimAbi::X64Only,
            unwind::rtl_virtual_unwind,
        )?;
        // `RtlUnwindEx` calls the unwind handlers of the frames it passes, so
        // it is a reentrant shim (`exceptions`), routed by name in `invoke`;
        // the table entry gives it its slot, its ABI and its census row.
        self.register(
            "RtlUnwindEx",
            ShimAbi::X64Only,
            exceptions::reentrant_placeholder,
        )?;
        self.register(
            "RtlCaptureContext",
            ShimAbi::stdcall(1),
            unwind::rtl_capture_context,
        )?;
        self.register(
            "RtlRestoreContext",
            ShimAbi::Cdecl,
            unwind::rtl_restore_context,
        )?;

        // The exception dispatcher's surface (hardening wave 5, task 3). The
        // x86 decorations, measured 2026-09-18 in the SDK's
        // `10.0.28000.0\um\x86` import libraries by `tests/win32_abi_oracle.rs`:
        //
        // | declaration | x86 decoration | row |
        // |---|---|---|
        // | `PVOID AddVectoredExceptionHandler(ULONG, PVECTORED_EXCEPTION_HANDLER)` | `_AddVectoredExceptionHandler@8` | `stdcall(2)` |
        // | `ULONG RemoveVectoredExceptionHandler(PVOID)` | `_RemoveVectoredExceptionHandler@4` | `stdcall(1)` |
        // | `VOID RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR*)` | `_RaiseException@16` | `stdcall(4)` |
        // | `LPTOP_LEVEL_EXCEPTION_FILTER SetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER)` | `_SetUnhandledExceptionFilter@4` | `stdcall(1)` |
        // | `LONG UnhandledExceptionFilter(PEXCEPTION_POINTERS)` | `_UnhandledExceptionFilter@4` | `stdcall(1)` |
        // | `EXCEPTION_DISPOSITION __C_specific_handler(PEXCEPTION_RECORD, PVOID, PCONTEXT, PDISPATCHER_CONTEXT)` | absent (x86 has `_except_handler3/4`) | `X64Only` |
        //
        // `RaiseException`, `UnhandledExceptionFilter` and `__C_specific_handler`
        // call guest code (or stop the run for its owner to) and are
        // reentrant shims routed by name in `invoke`; the other three are
        // bookkeeping. The 32-bit rows exist on x86 and are registered with
        // the x86 callee's count; a 32-bit guest's `RaiseException` reaches
        // the dispatcher's `FS:[0]` chain walk (task 6; the x86 record's
        // flags are `0`, measured, where the x64 host's carry `0x80`).
        // `__C_specific_handler` is registered under both module
        // names a guest imports it by — `ntdll` and `vcruntime140` export
        // it — and the name is what the trampoline keys on, so the second
        // spelling shares the first's slot.
        self.register(
            "AddVectoredExceptionHandler",
            ShimAbi::stdcall(2),
            exceptions::add_vectored_exception_handler,
        )?;
        self.register(
            "RemoveVectoredExceptionHandler",
            ShimAbi::stdcall(1),
            exceptions::remove_vectored_exception_handler,
        )?;
        self.register(
            "RaiseException",
            ShimAbi::stdcall(4),
            exceptions::reentrant_placeholder,
        )?;
        for name in ["DebugBreak", "DbgBreakPoint"] {
            self.register(name, ShimAbi::stdcall(0), exceptions::reentrant_placeholder)?;
        }
        self.register(
            "SetUnhandledExceptionFilter",
            ShimAbi::stdcall(1),
            exceptions::set_unhandled_exception_filter,
        )?;
        self.register(
            "UnhandledExceptionFilter",
            ShimAbi::stdcall(1),
            exceptions::reentrant_placeholder,
        )?;
        self.register(
            "__C_specific_handler",
            ShimAbi::X64Only,
            exceptions::reentrant_placeholder,
        )?;
        // `VOID RtlUnwind(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD, PVOID ReturnValue)`
        // — `_RtlUnwind@16` in the x86 `kernel32.lib` and `ntdll.lib`
        // (2026-09-18, `tests/win32_abi_oracle.rs`): the 32-bit unwind pass
        // over the `FS:[0]` chain, what `_except_handler3/4`'s global unwind
        // calls (hardening wave 5, task 6). Reentrant — it calls the unwind
        // handlers of the records it passes — and routed by name in
        // `invoke`. The x64 export of the same name is a wrapper over
        // `RtlUnwindEx`; a 64-bit guest's call is refused by name until
        // measured.
        self.register(
            "RtlUnwind",
            ShimAbi::stdcall(4),
            exceptions::reentrant_placeholder,
        )?;

        self.register(
            "InitializeCriticalSection",
            ShimAbi::stdcall(1),
            sync::initialize_critical_section,
        )?;
        self.register(
            "InitializeCriticalSectionEx",
            ShimAbi::stdcall(3),
            sync::initialize_critical_section_ex,
        )?;
        self.register(
            "InitializeCriticalSectionAndSpinCount",
            ShimAbi::stdcall(2),
            sync::initialize_critical_section_and_spin_count,
        )?;
        self.register(
            "SetCriticalSectionSpinCount",
            ShimAbi::stdcall(2),
            sync::set_critical_section_spin_count,
        )?;
        self.register(
            "EnterCriticalSection",
            ShimAbi::stdcall(1),
            sync::enter_critical_section,
        )?;
        self.register(
            "LeaveCriticalSection",
            ShimAbi::stdcall(1),
            sync::leave_critical_section,
        )?;
        self.register(
            "TryEnterCriticalSection",
            ShimAbi::stdcall(1),
            sync::try_enter_critical_section,
        )?;
        self.register(
            "DeleteCriticalSection",
            ShimAbi::stdcall(1),
            sync::delete_critical_section,
        )?;
        self.register(
            "RtlInitializeCriticalSection",
            ShimAbi::stdcall(1),
            sync::rtl_initialize_critical_section,
        )?;
        self.register(
            "RtlInitializeCriticalSectionEx",
            ShimAbi::stdcall(3),
            sync::rtl_initialize_critical_section_ex,
        )?;
        self.register(
            "RtlInitializeCriticalSectionAndSpinCount",
            ShimAbi::stdcall(2),
            sync::rtl_initialize_critical_section_and_spin_count,
        )?;
        self.register(
            "RtlEnterCriticalSection",
            ShimAbi::stdcall(1),
            sync::rtl_enter_critical_section,
        )?;
        self.register(
            "RtlLeaveCriticalSection",
            ShimAbi::stdcall(1),
            sync::rtl_leave_critical_section,
        )?;
        self.register(
            "RtlTryEnterCriticalSection",
            ShimAbi::stdcall(1),
            sync::rtl_try_enter_critical_section,
        )?;
        self.register(
            "RtlDeleteCriticalSection",
            ShimAbi::stdcall(1),
            sync::rtl_delete_critical_section,
        )?;

        self.register(
            "InitializeSRWLock",
            ShimAbi::stdcall(1),
            sync::initialize_srw_lock,
        )?;
        self.register(
            "AcquireSRWLockExclusive",
            ShimAbi::stdcall(1),
            sync::acquire_srw_lock_exclusive,
        )?;
        self.register(
            "ReleaseSRWLockExclusive",
            ShimAbi::stdcall(1),
            sync::release_srw_lock_exclusive,
        )?;
        self.register(
            "TryAcquireSRWLockExclusive",
            ShimAbi::stdcall(1),
            sync::try_acquire_srw_lock_exclusive,
        )?;
        self.register(
            "AcquireSRWLockShared",
            ShimAbi::stdcall(1),
            sync::acquire_srw_lock_shared,
        )?;
        self.register(
            "ReleaseSRWLockShared",
            ShimAbi::stdcall(1),
            sync::release_srw_lock_shared,
        )?;
        self.register(
            "TryAcquireSRWLockShared",
            ShimAbi::stdcall(1),
            sync::try_acquire_srw_lock_shared,
        )?;
        self.register(
            "RtlInitializeSRWLock",
            ShimAbi::stdcall(1),
            sync::initialize_srw_lock,
        )?;
        self.register(
            "RtlAcquireSRWLockExclusive",
            ShimAbi::stdcall(1),
            sync::acquire_srw_lock_exclusive,
        )?;
        self.register(
            "RtlReleaseSRWLockExclusive",
            ShimAbi::stdcall(1),
            sync::release_srw_lock_exclusive,
        )?;
        self.register(
            "RtlTryAcquireSRWLockExclusive",
            ShimAbi::stdcall(1),
            sync::try_acquire_srw_lock_exclusive,
        )?;
        self.register(
            "RtlAcquireSRWLockShared",
            ShimAbi::stdcall(1),
            sync::acquire_srw_lock_shared,
        )?;
        self.register(
            "RtlReleaseSRWLockShared",
            ShimAbi::stdcall(1),
            sync::release_srw_lock_shared,
        )?;
        self.register(
            "RtlTryAcquireSRWLockShared",
            ShimAbi::stdcall(1),
            sync::try_acquire_srw_lock_shared,
        )?;
        self.register(
            "InitializeSListHead",
            ShimAbi::stdcall(1),
            sync::initialize_slist_head,
        )?;
        self.register(
            "RtlInitializeSListHead",
            ShimAbi::stdcall(1),
            sync::initialize_slist_head,
        )?;
        self.register(
            "InterlockedPushEntrySList",
            ShimAbi::stdcall(2),
            sync::push_entry_slist,
        )?;
        self.register(
            "InterlockedPopEntrySList",
            ShimAbi::stdcall(1),
            sync::pop_entry_slist,
        )?;
        self.register(
            "InterlockedFlushSList",
            ShimAbi::stdcall(1),
            sync::flush_slist,
        )?;
        self.register(
            "QueryDepthSList",
            ShimAbi::stdcall(1),
            sync::query_depth_slist,
        )?;

        self.register("memset", ShimAbi::Cdecl, crt::memset)?;
        self.register("memcpy", ShimAbi::Cdecl, crt::memcpy)?;
        self.register("memmove", ShimAbi::Cdecl, crt::memmove)?;
        self.register("memcmp", ShimAbi::Cdecl, crt::memcmp)?;
        self.register("memcpy_s", ShimAbi::Cdecl, crt::memcpy_s)?;
        self.register("wcscmp", ShimAbi::Cdecl, crt::wcscmp)?;
        self.register("memchr", ShimAbi::Cdecl, crt::memchr)?;

        // The CRT allocator, over the same heap `HeapAlloc` uses — which is
        // what the host does: `HeapSize(GetProcessHeap(), 0, malloc(24))`
        // answers 24 there.
        //
        // The `_o_` forms are the UCRT's second copy of each entry point.
        // They are *different addresses* on this host — checked, all five —
        // but the same function, and they rank as high as the plain names:
        // `_o_malloc` is reached by 989 entry points against `malloc`'s 868,
        // because a statically-linked CRT imports the `_o_` half.
        self.register("malloc", ShimAbi::Cdecl, crt::malloc)?;
        self.register("_o_malloc", ShimAbi::Cdecl, crt::malloc)?;
        self.register("calloc", ShimAbi::Cdecl, crt::calloc)?;
        self.register("_o_calloc", ShimAbi::Cdecl, crt::calloc)?;
        self.register("realloc", ShimAbi::Cdecl, crt::realloc)?;
        self.register("_o_realloc", ShimAbi::Cdecl, crt::realloc)?;
        self.register("free", ShimAbi::Cdecl, crt::free)?;
        self.register("_o_free", ShimAbi::Cdecl, crt::free)?;
        self.register("_callnewh", ShimAbi::Cdecl, crt::callnewh)?;
        self.register("_o__callnewh", ShimAbi::Cdecl, crt::callnewh)?;

        self.register("_lock_locales", ShimAbi::Cdecl, crt::lock_locales)?;
        self.register("_unlock_locales", ShimAbi::Cdecl, crt::lock_locales)?;

        self.register("strlen", ShimAbi::Cdecl, crt::strlen)?;
        self.register("wcslen", ShimAbi::Cdecl, crt::wcslen)?;
        self.register("lstrlenA", ShimAbi::stdcall(1), crt::lstrlen_a)?;
        self.register("lstrlenW", ShimAbi::stdcall(1), crt::lstrlen_w)?;
        let convert = text::multi_byte_to_wide_char;
        self.register("MultiByteToWideChar", ShimAbi::stdcall(6), convert)?;
        let convert = text::wide_char_to_multi_byte;
        self.register("WideCharToMultiByte", ShimAbi::stdcall(8), convert)?;
        let encode = environment::encode_pointer;
        self.register("EncodePointer", ShimAbi::stdcall(1), encode)?;
        let decode = environment::decode_pointer;
        self.register("DecodePointer", ShimAbi::stdcall(1), decode)?;
        self.register(
            "IsValidCodePage",
            ShimAbi::stdcall(1),
            text::is_valid_code_page,
        )?;
        self.register(
            "GetStringTypeW",
            ShimAbi::stdcall(4),
            text::letters::get_string_type_w,
        )?;
        self.register(
            "LCMapStringW",
            ShimAbi::stdcall(6),
            text::letters::lc_map_string_w,
        )?;
        self.register(
            "LCMapStringEx",
            ShimAbi::stdcall(9),
            text::letters::lc_map_string_ex,
        )?;
        self.register(
            "AreFileApisANSI",
            ShimAbi::stdcall(0),
            text::are_file_apis_ansi,
        )?;
        self.register("GetACP", ShimAbi::stdcall(0), text::get_acp)?;
        self.register("GetOEMCP", ShimAbi::stdcall(0), text::get_oemcp)?;
        self.register("GetCPInfo", ShimAbi::stdcall(2), text::get_cp_info)?;
        self.register("strcmp", ShimAbi::Cdecl, crt::strcmp)?;
        self.register("strncmp", ShimAbi::Cdecl, crt::strncmp)?;
        self.register("wcsncmp", ShimAbi::Cdecl, crt::wcsncmp)?;
        self.register("_stricmp", ShimAbi::Cdecl, crt::stricmp)?;
        self.register("_strnicmp", ShimAbi::Cdecl, crt::strnicmp)?;
        self.register("_wcsicmp", ShimAbi::Cdecl, crt::wcsicmp)?;
        self.register("_wcsnicmp", ShimAbi::Cdecl, crt::wcsnicmp)?;
        self.register("strchr", ShimAbi::Cdecl, crt::strchr)?;
        self.register("strrchr", ShimAbi::Cdecl, crt::strrchr)?;
        self.register("wcschr", ShimAbi::Cdecl, crt::wcschr)?;
        self.register("wcsrchr", ShimAbi::Cdecl, crt::wcsrchr)?;
        self.register("strstr", ShimAbi::Cdecl, crt::strstr)?;
        self.register("wcsstr", ShimAbi::Cdecl, crt::wcsstr)?;

        self.register("strcpy", ShimAbi::Cdecl, strings::strcpy)?;
        self.register("strcat", ShimAbi::Cdecl, strings::strcat)?;
        self.register("strncpy", ShimAbi::Cdecl, strings::strncpy)?;
        self.register("strncat", ShimAbi::Cdecl, strings::strncat)?;
        self.register("strcpy_s", ShimAbi::Cdecl, strings::strcpy_s)?;
        self.register("strcat_s", ShimAbi::Cdecl, strings::strcat_s)?;
        self.register("strncpy_s", ShimAbi::Cdecl, strings::strncpy_s)?;
        self.register("strncat_s", ShimAbi::Cdecl, strings::strncat_s)?;
        self.register("strnlen", ShimAbi::Cdecl, strings::strnlen)?;
        self.register("wcscpy", ShimAbi::Cdecl, strings::wcscpy)?;
        self.register("wcscat", ShimAbi::Cdecl, strings::wcscat)?;
        self.register("wcsncpy", ShimAbi::Cdecl, strings::wcsncpy)?;
        self.register("wcsncat", ShimAbi::Cdecl, strings::wcsncat)?;
        self.register("wcscpy_s", ShimAbi::Cdecl, strings::wcscpy_s)?;
        self.register("wcscat_s", ShimAbi::Cdecl, strings::wcscat_s)?;
        self.register("wcsncpy_s", ShimAbi::Cdecl, strings::wcsncpy_s)?;
        self.register("wcsncat_s", ShimAbi::Cdecl, strings::wcsncat_s)?;
        self.register("wcsnlen", ShimAbi::Cdecl, strings::wcsnlen)?;
        self.register("toupper", ShimAbi::Cdecl, strings::toupper)?;
        self.register("tolower", ShimAbi::Cdecl, strings::tolower)?;
        self.register("lstrcpyA", ShimAbi::stdcall(2), strings::lstrcpy_a)?;
        self.register("lstrcpyW", ShimAbi::stdcall(2), strings::lstrcpy_w)?;
        self.register("lstrcatA", ShimAbi::stdcall(2), strings::lstrcat_a)?;
        self.register("lstrcatW", ShimAbi::stdcall(2), strings::lstrcat_w)?;
        self.register("lstrcpynA", ShimAbi::stdcall(3), strings::lstrcpyn_a)?;
        self.register("lstrcpynW", ShimAbi::stdcall(3), strings::lstrcpyn_w)?;

        self.register("LocalAlloc", ShimAbi::stdcall(2), local_heap::local_alloc)?;
        self.register("LocalFree", ShimAbi::stdcall(1), local_heap::local_free)?;
        self.register("LocalSize", ShimAbi::stdcall(1), local_heap::local_size)?;
        self.register(
            "LocalReAlloc",
            ShimAbi::stdcall(3),
            local_heap::local_realloc,
        )?;
        self.register("GlobalAlloc", ShimAbi::stdcall(2), local_heap::global_alloc)?;
        self.register("GlobalFree", ShimAbi::stdcall(1), local_heap::global_free)?;
        self.register("GlobalSize", ShimAbi::stdcall(1), local_heap::global_size)?;
        self.register(
            "GlobalReAlloc",
            ShimAbi::stdcall(3),
            local_heap::global_realloc,
        )?;

        // The COM task allocator, over the same heap `HeapAlloc` uses — which
        // is what the host does: `HeapSize(GetProcessHeap(), 0,
        // CoTaskMemAlloc(n))` answers `n` there for every size probed, and
        // `HeapValidate` agrees. See [`task_memory`] for the measurement and
        // for the two rules that differ from `LocalReAlloc`.
        //
        // Counts from the declarations `LPVOID CoTaskMemAlloc(SIZE_T)`,
        // `void CoTaskMemFree(LPVOID)` and
        // `LPVOID CoTaskMemRealloc(LPVOID, SIZE_T)` — `@4`, `@4` and `@8` in
        // `ole32.lib`.
        self.register(
            "CoTaskMemAlloc",
            ShimAbi::stdcall(1),
            task_memory::co_task_mem_alloc,
        )?;
        self.register(
            "CoTaskMemFree",
            ShimAbi::stdcall(1),
            task_memory::co_task_mem_free,
        )?;
        self.register(
            "CoTaskMemRealloc",
            ShimAbi::stdcall(2),
            task_memory::co_task_mem_realloc,
        )?;

        // Event Tracing for Windows, provider side, on a machine with no
        // session listening — which is a fact about the emulated machine, not a
        // stub. See [`etw`] for the measured table every answer comes from.
        //
        // **The counts here are slot counts and several are not parameter
        // counts**, because `REGHANDLE` and `TRACEHANDLE` are `ULONGLONG`:
        // eight bytes in a 32-bit guest as well as a 64-bit one, so two
        // `__stdcall` slots. Read from the declarations and confirmed against
        // the host's own decorations, which carry *bytes*:
        //
        // | declaration | slots | decoration |
        // |---|---|---|
        // | `EventRegister(LPCGUID, PENABLECALLBACK, PVOID, PREGHANDLE)` | 4 | `@16` |
        // | `EventUnregister(REGHANDLE)` | 2 | `@8` |
        // | `EventEnabled(REGHANDLE, PCEVENT_DESCRIPTOR)` | 3 | `@12` |
        // | `EventProviderEnabled(REGHANDLE, UCHAR, ULONGLONG)` | 5 | `@20` |
        // | `EventWrite(REGHANDLE, PCEVENT_DESCRIPTOR, ULONG, PEVENT_DATA_DESCRIPTOR)` | 5 | `@20` |
        // | `EventWriteTransfer(REGHANDLE, PCEVENT_DESCRIPTOR, LPCGUID, LPCGUID, ULONG, PEVENT_DATA_DESCRIPTOR)` | 7 | `@28` |
        //
        // `EtwTraceMessage` is the one variadic name in this crate's shim set
        // and is therefore `__cdecl`: `ntdll.lib` carries `_EtwTraceMessage`
        // undecorated and no `_EtwTraceMessage@N` at all.
        //
        // The `Etw*` names are `ntdll`'s; the unprefixed ones are what
        // `advapi32` exports and forwards. Both are registered because the
        // sample imports both — `EtwEventRegister` from 24 binaries,
        // `EventWriteTransfer` from 60.
        self.register("EtwEventRegister", ShimAbi::stdcall(4), etw::event_register)?;
        self.register("EventRegister", ShimAbi::stdcall(4), etw::event_register)?;
        self.register(
            "EtwEventUnregister",
            ShimAbi::stdcall(2),
            etw::event_unregister,
        )?;
        self.register(
            "EventUnregister",
            ShimAbi::stdcall(2),
            etw::event_unregister,
        )?;
        self.register("EtwEventEnabled", ShimAbi::stdcall(3), etw::event_enabled)?;
        self.register("EventEnabled", ShimAbi::stdcall(3), etw::event_enabled)?;
        self.register(
            "EventProviderEnabled",
            ShimAbi::stdcall(5),
            etw::event_provider_enabled,
        )?;
        self.register("EtwEventWrite", ShimAbi::stdcall(5), etw::event_write)?;
        self.register("EventWrite", ShimAbi::stdcall(5), etw::event_write)?;
        self.register(
            "EtwEventWriteTransfer",
            ShimAbi::stdcall(7),
            etw::event_write_transfer,
        )?;
        self.register(
            "EventWriteTransfer",
            ShimAbi::stdcall(7),
            etw::event_write_transfer,
        )?;
        self.register("EtwTraceMessage", ShimAbi::Cdecl, etw::trace_message)?;

        // The kernel object table: events, mutexes, semaphores, the waits over
        // them, and the two spellings of a close. See [`object`] for the
        // numbering of a `HANDLE`, for what a wait can and cannot answer on a
        // machine with one thread, and for what is refused with the measured
        // price of each refusal.
        //
        // **Every count below is the API's declared parameter count**, read
        // from the declaration in the comment beside it and never from the
        // handler body, whose highest `arg(i)` is only a lower bound. Nothing
        // here is `ULONGLONG`-shaped — a `HANDLE` is pointer-sized and a
        // `DWORD`, `LONG` or `BOOL` is four bytes, so each is one slot at both
        // widths and the slot count and the parameter count coincide, which is
        // exactly what is *not* true of [`etw`]'s `REGHANDLE`.
        //
        // | declaration | slots | decoration |
        // |---|---|---|
        // | `CreateEventW(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR)` | 4 | `@16` |
        // | `CreateEventExW(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD)` | 4 | `@16` |
        // | `OpenEventW(DWORD, BOOL, LPCWSTR)` | 3 | `@12` |
        // | `SetEvent(HANDLE)` / `ResetEvent(HANDLE)` | 1 | `@4` |
        // | `CreateMutexW(LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR)` | 3 | `@12` |
        // | `CreateMutexExW(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD)` | 4 | `@16` |
        // | `ReleaseMutex(HANDLE)` | 1 | `@4` |
        // | `CreateSemaphoreW(LPSECURITY_ATTRIBUTES, LONG, LONG, LPCWSTR)` | 4 | `@16` |
        // | `CreateSemaphoreExW(LPSECURITY_ATTRIBUTES, LONG, LONG, LPCWSTR, DWORD, DWORD)` | 6 | `@24` |
        // | `ReleaseSemaphore(HANDLE, LONG, LPLONG)` | 3 | `@12` |
        // | `WaitForSingleObject(HANDLE, DWORD)` | 2 | `@8` |
        // | `WaitForSingleObjectEx(HANDLE, DWORD, BOOL)` | 3 | `@12` |
        // | `WaitForMultipleObjects(DWORD, const HANDLE*, BOOL, DWORD)` | 4 | `@16` |
        // | `WaitForMultipleObjectsEx(DWORD, const HANDLE*, BOOL, DWORD, BOOL)` | 5 | `@20` |
        // | `CloseHandle(HANDLE)` / `NtClose(HANDLE)` | 1 | `@4` |
        // | `DuplicateHandle(HANDLE, HANDLE, HANDLE, LPHANDLE, DWORD, BOOL, DWORD)` | 7 | `@28` |
        // | `GetHandleInformation(HANDLE, LPDWORD)` | 2 | `@8` |
        // | `SetHandleInformation(HANDLE, DWORD, DWORD)` | 3 | `@12` |
        //
        // The `Ex` forms are separate handlers rather than aliases because
        // three of them **move a parameter**: `CreateEventExW`'s second
        // argument is the name where `CreateEventW`'s is `bManualReset`. A
        // shared body would read a name pointer as a boolean.
        self.register("CreateEventA", ShimAbi::stdcall(4), object::create_event_a)?;
        self.register("CreateEventW", ShimAbi::stdcall(4), object::create_event_w)?;
        self.register(
            "CreateEventExW",
            ShimAbi::stdcall(4),
            object::create_event_ex_w,
        )?;
        self.register("OpenEventW", ShimAbi::stdcall(3), object::open_event_w)?;
        self.register("SetEvent", ShimAbi::stdcall(1), object::set_event)?;
        self.register("ResetEvent", ShimAbi::stdcall(1), object::reset_event)?;

        self.register("CreateMutexA", ShimAbi::stdcall(3), object::create_mutex_a)?;
        self.register("CreateMutexW", ShimAbi::stdcall(3), object::create_mutex_w)?;
        self.register(
            "CreateMutexExW",
            ShimAbi::stdcall(4),
            object::create_mutex_ex_w,
        )?;
        self.register("OpenMutexW", ShimAbi::stdcall(3), object::open_mutex_w)?;
        self.register("ReleaseMutex", ShimAbi::stdcall(1), object::release_mutex)?;

        self.register(
            "CreateSemaphoreW",
            ShimAbi::stdcall(4),
            object::create_semaphore_w,
        )?;
        self.register(
            "CreateSemaphoreExW",
            ShimAbi::stdcall(6),
            object::create_semaphore_ex_w,
        )?;
        self.register(
            "OpenSemaphoreW",
            ShimAbi::stdcall(3),
            object::open_semaphore_w,
        )?;
        self.register(
            "ReleaseSemaphore",
            ShimAbi::stdcall(3),
            object::release_semaphore,
        )?;

        self.register(
            "WaitForSingleObject",
            ShimAbi::stdcall(2),
            object::wait_for_single_object,
        )?;
        self.register(
            "WaitForSingleObjectEx",
            ShimAbi::stdcall(3),
            object::wait_for_single_object_ex,
        )?;
        self.register(
            "WaitForMultipleObjects",
            ShimAbi::stdcall(4),
            object::wait_for_multiple_objects,
        )?;
        self.register(
            "WaitForMultipleObjectsEx",
            ShimAbi::stdcall(5),
            object::wait_for_multiple_objects_ex,
        )?;

        self.register("CloseHandle", ShimAbi::stdcall(1), object::close_handle)?;
        self.register("NtClose", ShimAbi::stdcall(1), object::nt_close)?;
        self.register(
            "DuplicateHandle",
            ShimAbi::stdcall(7),
            object::duplicate_handle,
        )?;
        self.register(
            "GetHandleInformation",
            ShimAbi::stdcall(2),
            object::get_handle_information,
        )?;
        self.register(
            "SetHandleInformation",
            ShimAbi::stdcall(3),
            object::set_handle_information,
        )?;

        self.register(
            "OutputDebugStringA",
            ShimAbi::stdcall(1),
            environment::output_debug_string,
        )?;
        self.register(
            "OutputDebugStringW",
            ShimAbi::stdcall(1),
            environment::output_debug_string,
        )?;

        self.register(
            "GetCurrentProcess",
            ShimAbi::stdcall(0),
            environment::get_current_process,
        )?;
        self.register(
            "GetCurrentThread",
            ShimAbi::stdcall(0),
            environment::get_current_thread,
        )?;
        self.register(
            "GetCurrentProcessId",
            ShimAbi::stdcall(0),
            environment::get_current_process_id,
        )?;
        self.register(
            "GetCurrentThreadId",
            ShimAbi::stdcall(0),
            environment::get_current_thread_id,
        )?;
        self.register(
            "IsThreadAFiber",
            ShimAbi::stdcall(0),
            environment::is_thread_a_fiber,
        )?;
        self.register(
            "IsDebuggerPresent",
            ShimAbi::stdcall(0),
            environment::is_debugger_present,
        )?;
        self.register(
            "IsProcessorFeaturePresent",
            ShimAbi::stdcall(1),
            environment::is_processor_feature_present,
        )?;
        self.register(
            "GetSystemInfo",
            ShimAbi::stdcall(1),
            environment::get_system_info,
        )?;

        self.register(
            "QueryPerformanceCounter",
            ShimAbi::stdcall(1),
            clock::query_performance_counter,
        )?;
        self.register(
            "QueryPerformanceFrequency",
            ShimAbi::stdcall(1),
            clock::query_performance_frequency,
        )?;
        self.register(
            "GetSystemTimeAsFileTime",
            ShimAbi::stdcall(1),
            clock::get_system_time_as_file_time,
        )?;
        self.register("GetTickCount", ShimAbi::stdcall(0), clock::get_tick_count)?;
        self.register(
            "GetTickCount64",
            ShimAbi::stdcall(0),
            clock::get_tick_count_64,
        )?;
        self.register("Sleep", ShimAbi::stdcall(1), clock::sleep_api)?;
        self.register("SleepEx", ShimAbi::stdcall(2), clock::sleep_ex)?;

        Ok(())
    }
}

impl SyscallDispatcher for WindowsEnvironment {
    fn dispatch_syscall(&mut self, engine: &mut GuestEngine, number: u64) -> Result<u64> {
        let site = engine.try_reg_read(Register::RIP)?;
        self.dispatch_syscall_at(engine, number, site)
    }
}

impl WindowsEnvironment {
    /// Dispatch by number, or fail naming the number.
    ///
    /// The arguments are read with [`CallAbi::Syscall`], so a handler shared
    /// with the import trampoline reads R10 instead of RCX for its first
    /// argument without knowing which door it came in by.
    fn dispatch_syscall_at(
        &mut self,
        engine: &mut GuestEngine,
        number: u64,
        site: u64,
    ) -> Result<u64> {
        let name = (number <= u64::from(u32::MAX)).then(|| self.syscalls.get(&number).cloned()).flatten().ok_or_else(|| {
            self.state.run_records.unbound_syscall = Some(probe_assist::UnboundSyscall {
                number,
                site,
            });
            EmulatorError::HookError(format!(
                "unhandled Windows syscall {:#x}: no API is bound to that number. Syscall numbers \
                 are build-specific, so none are bound by default — use \
                 WindowsEnvironment::bind_syscall to bind the ones this target uses.",
                number
            ))
        })?;

        // Only a bound service gets here. No trampoline is involved in this route.
        engine.charge_call()?;
        let entry_rsp = engine.try_reg_read(Register::RSP)?;
        let trap = Trap {
            entry_rsp,
            site: 0,
            callee_pop: 0,
        };
        match self.invoke(engine, &name, CallAbi::Syscall, trap, &mut NoRest)? {
            Invoked::Returned(status) => Ok(status),
            // A system service returns a status in RAX and `SYSRET`s; none
            // of the four context-loading shims is a service, and binding
            // one to a number would be a mistake this names rather than
            // continues past.
            Invoked::Waits | Invoked::CallsBack | Invoked::Resumed => {
                Err(EmulatorError::HookError(format!(
                    "syscall {number:#x} is bound to `{name}`, which loaded a context instead of returning a status; a context-loading API cannot be a system service"
                )))
            }
        }
    }
}

/// `GetProcessHeap`, `RtlAllocateHeap`/`HeapAlloc`, `RtlFreeHeap`/`HeapFree`,
/// `HeapSize`.
mod heap_api {
    use super::{ApiCall, HEAP_REALLOC_IN_PLACE_ONLY, HEAP_ZERO_MEMORY, ShimRefusalReason};
    use remu64::Result;

    /// `HANDLE GetProcessHeap(void)` — the base of the mapped heap region.
    pub fn get_process_heap(call: &mut ApiCall<'_>) -> Result<u64> {
        Ok(call.state().heap.handle())
    }

    /// Reject an `hHeap` this environment did not hand out.
    fn check_handle(call: &mut ApiCall<'_>, handle: u64) -> Result<()> {
        if call.state().heap.owns_handle(handle) {
            Ok(())
        } else {
            Err(call.refuse(
                ShimRefusalReason::UnknownHeapHandle,
                format!(
                    "heap handle {:#x} was not produced by GetProcessHeap (expected {:#x})",
                    handle,
                    call.state().heap.handle()
                ),
            ))
        }
    }

    /// `PVOID RtlAllocateHeap(HANDLE HeapHandle, ULONG Flags, SIZE_T Size)`,
    /// which is also `HeapAlloc`'s signature.
    ///
    /// A failed allocation returns null, as the real function does. That is not
    /// the "plausible zero" this layer forbids: null *is* the documented answer
    /// for "out of memory", and the guest's own out-of-memory path is the
    /// correct thing to exercise. A bad *handle*, by contrast, is a programming
    /// error rather than a resource limit, so it fails loudly.
    pub fn allocate(call: &mut ApiCall<'_>) -> Result<u64> {
        let handle = call.arg(0)?;
        let flags = call.arg(1)?;
        let size = call.arg(2)?;

        check_handle(call, handle)?;

        let zero = flags & HEAP_ZERO_MEMORY != 0;
        let (engine, state) = call.split();
        let block = state.heap.allocate(engine, size, zero)?;
        state.heap.give(handle, block);
        Ok(block.unwrap_or(0))
    }

    /// `BOOLEAN RtlFreeHeap(HANDLE HeapHandle, ULONG Flags, PVOID BaseAddress)`,
    /// which is also `HeapFree`'s signature.
    ///
    /// Freeing null is a no-op that succeeds, matching `RtlFreeHeap`. Freeing an
    /// address this heap never handed out — or freeing twice — fails loudly
    /// rather than returning `FALSE`: on Windows that is heap corruption, and
    /// quietly reporting failure would let the run continue past a bug that has
    /// already invalidated everything after it.
    pub fn free(call: &mut ApiCall<'_>) -> Result<u64> {
        let handle = call.arg(0)?;
        let address = call.arg(2)?;

        check_handle(call, handle)?;

        if address == 0 {
            return Ok(1);
        }

        let heap = &mut call.state_mut().heap;
        if heap.has(handle, address) && heap.free(address) {
            Ok(1)
        } else {
            Err(call.refuse(
                ShimRefusalReason::NotALiveBlock,
                format!(
                    "{:#x} is not a live block of this heap — a double free, or a pointer from \
                 somewhere else",
                    address
                ),
            ))
        }
    }

    /// `LPVOID HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem,
    /// SIZE_T dwBytes)`, which is also `RtlReAllocateHeap`'s signature.
    ///
    /// A NULL `lpMem` answers NULL, which is what the host does — measured, and
    /// it is *not* the C `realloc` convention where NULL means "allocate". A
    /// shim that allocated there would hand a guest a block it never asked for
    /// and would never free.
    ///
    /// A pointer this heap never handed out fails loudly, for the same reason
    /// [`free`] does: on Windows it is heap corruption rather than a documented
    /// failure, so there is no answer to return. The probe that measured this
    /// family crashed the moment it tried it, which is the behaviour being
    /// diverged from.
    ///
    /// `GetLastError` is not maintained here, as nothing else in this heap
    /// maintains it; the host sets `ERROR_NOT_ENOUGH_MEMORY` on a failure and
    /// this does not. It is recorded in `rdex/tests/winapi_host_oracle.rs` as
    /// not compared rather than quietly diverged.
    pub fn reallocate(call: &mut ApiCall<'_>) -> Result<u64> {
        let handle = call.arg(0)?;
        let flags = call.arg(1)?;
        let address = call.arg(2)?;
        let size = call.arg(3)?;

        check_handle(call, handle)?;

        if address == 0 {
            return Ok(0);
        }
        let heap = &call.state().heap;
        if !heap.is_live(address) || !heap.has(handle, address) {
            return Err(call.refuse(
                ShimRefusalReason::NotALiveBlock,
                format!(
                    "{:#x} is not a live block of this heap, so there is nothing to reallocate — a \
                 pointer from somewhere else, an interior pointer, or one that has already \
                 been freed",
                    address
                ),
            ));
        }

        let zero = flags & HEAP_ZERO_MEMORY != 0;
        let in_place_only = flags & HEAP_REALLOC_IN_PLACE_ONLY != 0;
        let (engine, state) = call.split();
        let heap = &mut state.heap;
        let block = heap.reallocate(engine, address, size, zero, in_place_only)?;
        heap.give(handle, block);
        Ok(block.unwrap_or(0))
    }

    /// `SIZE_T HeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem)`.
    ///
    /// Reports the number of bytes the guest asked for, which is what
    /// `RtlSizeHeap` reports: measured on a live Windows host by
    /// `rdex/tests/winapi_host_oracle.rs` for every size from 0 to a megabyte,
    /// each time returning the request back to the byte.
    ///
    /// This used to report the *committed* size instead — the request rounded
    /// up to the heap's 16-byte granularity — and was documented as a harmless
    /// over-report. It is not harmless: a guest that sizes a copy, a loop or a
    /// realloc from `HeapSize` walks a different number of bytes than it would
    /// on Windows, and that is a difference in the answer the analysis
    /// produces. [`HeapAllocator`](super::heap::HeapAllocator) now records both
    /// numbers, exactly as `_HEAP_ENTRY.UnusedBytes` lets the real heap.
    pub fn size(call: &mut ApiCall<'_>) -> Result<u64> {
        let handle = call.arg(0)?;
        check_handle(call, handle)?;
        let address = call.arg(2)?;
        match call.state().heap.block_size(address) {
            Some(size) => Ok(size),
            None => Err(call.refuse(
                ShimRefusalReason::NotALiveBlock,
                format!("{:#x} is not a live block of this heap", address),
            )),
        }
    }
}

/// `TlsAlloc`, `TlsFree`, `TlsGetValue`, `TlsSetValue`.
mod tls_api {
    use super::{ApiCall, tls};
    use remu64::Result;

    /// `DWORD TlsAlloc(void)`.
    pub fn alloc(call: &mut ApiCall<'_>) -> Result<u64> {
        Ok(call
            .state_mut()
            .tls
            .alloc()
            .map_or(tls::TLS_OUT_OF_INDEXES, u64::from))
    }

    /// `BOOL TlsFree(DWORD dwTlsIndex)`.
    pub fn free(call: &mut ApiCall<'_>) -> Result<u64> {
        let index = call.arg_u32(0)?;
        if !call.state_mut().tls.free(index) {
            return Ok(0);
        }
        // Who gets it next finds it empty.
        let layout = call.teb_layout();
        for teb in call.state().blocks() {
            tls::set(call.engine(), &layout, teb, index, 0)?;
        }
        Ok(1)
    }

    /// `LPVOID TlsGetValue(DWORD dwTlsIndex)`.
    ///
    /// Reads the TEB slot whether or not `TlsAlloc` handed the index out.
    /// Windows does not check either, and dumped code frequently uses an index
    /// that was allocated long before the dump was taken — refusing it would
    /// break the common case. A never-written slot reads as the zero the TEB
    /// holds, which is what Windows guarantees.
    pub fn get_value(call: &mut ApiCall<'_>) -> Result<u64> {
        let index = call.arg_u32(0)?;
        let teb = call.teb();
        let layout = call.teb_layout();
        tls::get(call.engine(), &layout, teb, index)
    }

    /// `BOOL TlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue)`.
    pub fn set_value(call: &mut ApiCall<'_>) -> Result<u64> {
        let index = call.arg_u32(0)?;
        let value = call.arg(1)?;
        let teb = call.teb();
        let layout = call.teb_layout();
        tls::set(call.engine(), &layout, teb, index, value)?;
        Ok(1)
    }
}

/// `GetLastError`, `SetLastError`.
mod last_error_api {
    use super::{ApiCall, last_error};
    use remu64::Result;

    /// `DWORD GetLastError(void)`.
    pub fn get(call: &mut ApiCall<'_>) -> Result<u64> {
        let teb = call.teb();
        let layout = call.teb_layout();
        Ok(u64::from(last_error::get(call.engine(), &layout, teb)?))
    }

    /// `void SetLastError(DWORD dwErrCode)`. Returns 0 because the function
    /// returns `void`; nothing reads RAX after it.
    pub fn set(call: &mut ApiCall<'_>) -> Result<u64> {
        let value = call.arg_u32(0)?;
        let teb = call.teb();
        let layout = call.teb_layout();
        last_error::set(call.engine(), &layout, teb, value)?;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEB: u64 = 0x7fff_0000_0000;

    /// The address-space escape hatches are used by hand, with a base read off
    /// a memory map, and `MemoryTrait::map` *asserts* alignment rather than
    /// returning an error — so an unaligned value would abort the process from
    /// inside `install` rather than being reported to whoever chose it.
    #[test]
    fn an_unaligned_trampoline_base_is_refused_rather_than_reaching_the_map_assert() {
        let error = match WindowsEnvironment::new(TEB).with_trampoline_base(0x7ffe_0000_0001) {
            Ok(_) => panic!("an unaligned trampoline base must be refused"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("page size"),
            "the refusal must say why, but said: {}",
            error
        );
    }

    #[test]
    fn an_unaligned_heap_base_or_size_is_refused() {
        assert!(
            WindowsEnvironment::new(TEB)
                .with_heap_region(0x7ffc_0000_0800, 0x1000)
                .is_err(),
            "an unaligned base is refused"
        );
        assert!(
            WindowsEnvironment::new(TEB)
                .with_heap_region(0x7ffc_0000_0000, 0x800)
                .is_err(),
            "so is a size that is not a whole number of pages"
        );
        assert!(
            WindowsEnvironment::new(TEB)
                .with_heap_region(0x7ffc_0000_0000, 0)
                .is_err(),
            "and so is a zero-sized region, which `map` also asserts on"
        );
    }

    #[test]
    fn an_aligned_override_is_accepted() {
        let environment = WindowsEnvironment::new(TEB)
            .with_trampoline_base(0x7ffe_0001_0000)
            .unwrap()
            .with_heap_region(0x7ffc_0001_0000, 0x2000)
            .unwrap();
        assert!(!environment.is_installed());
    }

    /// A name that was never registered has no slot, and asking for one is
    /// `None` rather than an address that happens to be in range.
    #[test]
    fn an_unregistered_name_has_no_trampoline() {
        let environment = WindowsEnvironment::new(TEB);
        assert_eq!(environment.trampoline("HeapAlloc"), None);
        assert!(!environment.is_implemented("HeapAlloc"));
    }
}
