//! The exception dispatcher: a fault the engine raises is delivered to the
//! guest's own handlers — vectored handlers, `__try/__except` scope tables
//! through `__C_specific_handler`, `RaiseException`, the unhandled-exception
//! filter — the way `RtlDispatchException` delivers it on Windows.
//!
//! # Why
//!
//! Every anti-debug trick that provokes a fault and catches it — `int 3`
//! under a vectored handler, `cli` under `__try`, a guarded-page read,
//! `RaiseException` with a private code — stopped the emulator at an honest
//! error before this module existed. The engine reports the fault; nothing
//! delivered it. Now the engine's `Err` is translated into an
//! `EXCEPTION_RECORD` at the run's owner and offered to the guest exactly as
//! the kernel offers it, and **the oracle is Windows itself**:
//! `tests/seh_host_oracle.rs` hand-assembles functions with `RUNTIME_FUNCTION`,
//! `UNWIND_INFO` naming `__C_specific_handler` and a `SCOPE_TABLE_AMD64`,
//! registers them on the host with `RtlAddFunctionTable`, runs them natively
//! (the host does the real dispatch over the same table) and under the
//! emulator from the same bytes, and compares the record each handler was
//! handed, the order of filter, handler and `__finally` invocations, the
//! `GetExceptionCode()` values and the return value.
//!
//! # What is dispatched, in the host's order
//!
//! [`WindowsEnvironment::dispatch_exception`] takes a record and the
//! context at the fault and:
//!
//! 1. **Writes the guest's structures below the faulting stack pointer** —
//!    the `CONTEXT`, the `EXCEPTION_RECORD`, an `EXCEPTION_POINTERS` naming
//!    both, and one `DISPATCHER_CONTEXT` slot — where the kernel writes its
//!    own before `KiUserExceptionDispatcher` runs. A stack that cannot hold
//!    them is a stack overflow, refused by name.
//! 2. **Calls the vectored handlers**, in registration order with a
//!    `First = 1` registration at the head, each as a guest function with the
//!    `EXCEPTION_POINTERS`. `EXCEPTION_CONTINUE_EXECUTION` (`-1`) reloads the
//!    context — as the handler left it — and the run continues there; any
//!    other value goes on to the next handler, which is what
//!    `RtlCallVectoredHandlers` does with a value that is not `-1`.
//! 3. **Walks the frames** with [`crate::unwind::virtual_unwind`] from the
//!    fault's context, through the same table cache `RtlLookupFunctionEntry`
//!    keeps. A frame whose unwind reads a volatile register, which is
//!    `.setframe rax, 0` or a frame set on `Rcx`, `Rdx` or `R8`..`R11`, ends
//!    the walk by name, the unwind pass's too, at
//!    any depth and on any value: the host's dispatcher does not take that
//!    register from the context, and its outcome there changes from process to
//!    process and can be the process's death (measured; the table is in
//!    `tests/seh_host_oracle.rs`), so there is no host answer to reproduce.
//!    A frame that finds its caller without such a register can still take its
//!    establisher frame from one, which is the same value used another way: the
//!    search goes past it when it has no handler, ends at it when it has one,
//!    and the unwind pass, which compares every frame to its target, ends at it
//!    either way. A frame in no table is a leaf whose return address is at
//!    `[Rsp]`. A frame whose primary `UNWIND_INFO` carries `UNW_FLAG_EHANDLER`
//!    has its language handler called as a guest function with
//!    `(ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext)`
//!    — the record and the *original* context, the dispatcher context
//!    naming this frame's `ControlPc`, `ImageBase`, `FunctionEntry`,
//!    `EstablisherFrame`, `LanguageHandler` and `HandlerData`, with
//!    `ScopeIndex = 0`. `ExceptionContinueExecution` (0) reloads the context;
//!    `ExceptionContinueSearch` (1) walks on; `ExceptionNestedException`
//!    and `ExceptionCollidedUnwind` are not modelled and refuse by name, and
//!    so does any other value, which the host answers with
//!    `STATUS_INVALID_DISPOSITION`. The walk ends at the run's return
//!    sentinel — the executor's for the outermost run, the nested-call
//!    sentinel for a handler's — which is where the thread's stack ends
//!    here, at a frame the unwinder cannot read, or at
//!    [`MAX_UNWIND_FRAMES`].
//! 4. **Calls the unhandled-exception filter** `SetUnhandledExceptionFilter`
//!    installed, if any, with the `EXCEPTION_POINTERS`; `-1` continues, any
//!    other value is what the kernel32 top-level frame would have done with
//!    it — terminate the process — and is reported as such.
//! 5. **`Unhandled`** otherwise: the record and every frame walked become
//!    the run's error, [`UnhandledException`], the same failure the run had
//!    before this module existed with the walk written beside it.
//!
//! # `__C_specific_handler` is this crate's own shim
//!
//! The fixture's `UNWIND_INFO` names `__C_specific_handler` as its handler,
//! exactly as MSVC output does, and on the host that RVA reaches `ntdll`'s
//! real one through a thunk in the fixture module. Under the emulator the
//! same thunk reaches the trampoline of the shim registered here under both
//! `ntdll!__C_specific_handler` and `vcruntime140!__C_specific_handler`,
//! which implements the `SCOPE_TABLE_AMD64` search the CRT's `chandler.c`
//! implements: on the dispatch pass, every scope from `ScopeIndex` whose
//! `[BeginAddress, EndAddress)` holds `ControlPc` and whose `JumpTarget` is
//! not zero has its filter called with `(EXCEPTION_POINTERS*, EstablisherFrame)`
//! (a `HandlerAddress` of `1` is `EXCEPTION_EXECUTE_HANDLER` without a call);
//! a negative answer is `ExceptionContinueExecution`, a positive one unwinds
//! to `JumpTarget` with `Rsp = EstablisherFrame` and `Rax = ExceptionCode`
//! through the second pass, zero continues to the next scope. On the unwind
//! pass (`EXCEPTION_UNWINDING` set), every scope holding `ControlPc` whose
//! `JumpTarget` is zero is a `__finally` and its termination handler is
//! called with `(TRUE, EstablisherFrame)` — unless this is the target frame
//! (`EXCEPTION_TARGET_UNWIND`) and `TargetIp` lies inside the scope, which
//! ends the pass. **Measured against the host on 2026-09-18** in the oracle:
//! the inner scope's filter runs before the outer's (`b`), a `__finally`
//! runs exactly once with `AbnormalTermination` true, after the filter that
//! chose the handler and before the handler (`c`), and the landing pad sees
//! `Rax = ExceptionCode`.
//!
//! # Guest calls: a nested emulation on the same engine
//!
//! A filter, a handler, a vectored handler or the unhandled filter is called
//! through [`WindowsEnvironment::call_guest`]: the four register arguments
//! are loaded, a shadow space is reserved, a **sentinel return address the
//! engine cannot execute** is pushed — a non-canonical address per depth,
//! [`nested_sentinel`], distinct from the executor's own so a handler that
//! returns through the wrong one is named rather than mistaken for a normal
//! return — and the engine runs from the callee until that sentinel is
//! reached, with the same hooks the outer run has (tracing, the zero-page
//! filler, the PEB refusal, the trampolines). `Rax` is the answer.
//!
//! **A guest handler runs under the same rules as guest code.** A fault
//! inside one is a nested exception: it is dispatched again, one depth
//! deeper, to the handlers of the nested run — and a handler it does not
//! reach is reported loudly, naming both records and the depth, never
//! swallowed. The depth is limited to [`MAX_GUEST_CALL_DEPTH`]: a vectored
//! handler that faults is called again for its own fault, and again, sixteen
//! times, and the seventeenth call is the refusal that names the recursion.
//! That limit is held by a test that removes it and watches the recursion
//! run — into the host's own stack, which is the second thing the limit
//! protects.
//!
//! An unwind that lands (an `__except` chosen, or a guest's own
//! `RtlUnwindEx`) abandons the nested runs between the handler and the
//! frame it lands in: the shim records the landing context as the
//! dispatcher's pending landing
//! ([`ExceptionState::has_pending_landing`]), stops the engine, and each
//! run's owner on the way out hands the context up until the owner of the frame walk
//! applies it. That is [`Dispatch::Unwound`].
//!
//! # The records, measured against the host's
//!
//! The mapping from the engine's `Err` to an `EXCEPTION_RECORD` is
//! [`record_for_fault`], and every row of it is what the host's own record
//! said in a vectored handler on the same instruction (2026-09-18,
//! `tests/seh_host_oracle.rs`): `STATUS_ACCESS_VIOLATION` with
//! `ExceptionInformation[0]` 0 for a read, 1 for a write and 8 for an
//! instruction fetch, `[1]` the address; `STATUS_ILLEGAL_INSTRUCTION` for
//! `ud2` and for bytes that decode to nothing; `STATUS_PRIVILEGED_INSTRUCTION`
//! for `cli`, `sti`, `in`, `out` and their kin; `STATUS_INTEGER_DIVIDE_BY_ZERO`
//! for `#DE`; a `STATUS_FLOAT_*` for a pending x87 exception, at the waiting
//! instruction that met it; `STATUS_BREAKPOINT` for `int3` with one parameter
//! (`BREAKPOINT_BREAK`) and **`ExceptionAddress` and `Rip` both on the
//! `int3`** — the kernel takes the trap's return address back by one, so a
//! handler's `Rip += 1` lands on the byte after it (the brief had `Rip` past
//! the `int3`; the host overruled it); `RaiseException`'s record carries the
//! caller's code, `EXCEPTION_SOFTWARE_ORIGINATE` in the flags beside the
//! caller's `EXCEPTION_NONCONTINUABLE`, and up to fifteen parameters. The
//! context a hardware exception's handler sees carries `ContextFlags`
//! [`HARDWARE_EXCEPTION_CONTEXT_FLAGS`], a raised one's
//! [`SOFTWARE_EXCEPTION_CONTEXT_FLAGS`] — both measured, neither the
//! capture's. An engine error that is none of these — an unsupported
//! instruction, a failing shim, a `#GP` class the host was not measured on
//! — is not a guest exception and stays the run's error.
//!
//! # 32-bit guests: the `FS:[0]` chain
//!
//! A 32-bit guest's frames are not described by tables: each `__try`
//! prologue pushes an `EXCEPTION_REGISTRATION_RECORD { Next, Handler }` on
//! the stack and links it at `FS:[0]` (`NtTib.ExceptionList`), and
//! `RtlDispatchException` walks that chain. Since hardening wave 5 task 6
//! [`WindowsEnvironment::dispatch_exception`] does the same for a `Mode32`
//! guest, **compared with a real 32-bit process running the same handlers**
//! (`tests/seh32_host_oracle.rs`, an i686 child built from
//! `tests/win32_fixture/seh32.rs`):
//!
//! 1. The x86 `CONTEXT` (716 bytes, [`super::context`]'s x86 half), the
//!    x86 `EXCEPTION_RECORD` (80 bytes, four-byte parameters), an
//!    `EXCEPTION_POINTERS` and one `DISPATCHER_CONTEXT` word are written
//!    below the faulting `esp`.
//! 2. The vectored handlers are called with the `EXCEPTION_POINTERS`, as
//!    on x64.
//! 3. The chain is walked from `FS:[0]` to `0xffffffff`. Every record must
//!    lie inside the thread's stack — `NtTib.StackLimit..StackBase` from
//!    the TEB (a dumped thread's real range, where the chain head already
//!    points) **or** the layout's stack band (where every run of this
//!    executor pushes its records) — four-byte aligned, and be new to the
//!    walk; a record that is not is refused by name, and so is a chain
//!    longer than [`MAX_CHAIN_RECORDS`]. What the host does with such a
//!    record is inferred from `ntdll`'s source (`EXCEPTION_STACK_INVALID`
//!    on the record and the fault going second-chance on the dispatch
//!    pass; `STATUS_BAD_STACK` from `RtlUnwind`); what was measured (case
//!    (i) of the oracle) is that the host never calls the off-stack
//!    record's handler and the process ends with the fault's own code.
//!    `Next` and `Handler` are read **before** the handler is called and
//!    the walk advances with that `Next`; `ntdll` re-reads `Next` after the
//!    call, so a handler that relinks its own record (no CRT handler does)
//!    is walked differently here — a documented divergence.
//!    Each record's handler is
//!    called as a `__cdecl` guest function with `(ExceptionRecord,
//!    EstablisherFrame, ContextRecord, DispatcherContext)`, the establisher
//!    being the record's own address. `ExceptionContinueExecution` (0)
//!    reloads the context; `ExceptionContinueSearch` (1) follows `Next`;
//!    `ExceptionNestedException`, `ExceptionCollidedUnwind` and any other
//!    value are refused by name, as on x64. The `_except_handler3` and
//!    `_except_handler4` that MSVC names as handlers are **the guest's own
//!    CRT code** and run as guest code; what they reach is `WindowsEnvironment::rtl_unwind`.
//! 4. The unhandled-exception filter, then [`Dispatch::Unhandled`] with the
//!    records walked, as on x64.
//!
//! `WindowsEnvironment::rtl_unwind` is the x86 `RtlUnwind(TargetFrame,
//! TargetIp, ExceptionRecord, ReturnValue)`: the unwind pass. **Measured
//! 2026-09-18** — `TargetIp` is ignored on x86: the host captures its
//! caller's context (`ContextFlags 0x10007`, `Eax = ReturnValue`), calls the
//! handler of each record below `TargetFrame` with `EXCEPTION_UNWINDING` set
//! in the record (a `STATUS_UNWIND` one is built when the caller passes
//! none) and that context, unlinks the record from `FS:[0]`, and when the
//! target is reached continues **in the caller** with `eax = ReturnValue`
//! and `FS:[0] = TargetFrame`; the caller — `_except_handler4`'s
//! `_EH4_GlobalUnwind2`, or the fixture's own handler — then restores the
//! frame's `esp` and `ebp` and jumps to the `__except` block itself. The
//! target frame's handler is not called. Here the continuation is handed
//! up as a landing (the caller runs on in the run that called the
//! handler, so its jump to the landing pad lands in that run's frames);
//! a `NULL` target (an exit unwind), a walk that passes the target or
//! reaches the chain's end without it, and a handler answering anything
//! but `ExceptionContinueSearch` are refused by name.
//!
//! What the x86 host wrote that x64's did not: `RaiseException`'s flags
//! are **`0`** (no `EXCEPTION_SOFTWARE_ORIGINATE`), the context of a
//! hardware exception and of a raised one both carry `ContextFlags`
//! `0x1007f`, and `FS:[0]` inside a handler is a protector frame the
//! host's `RtlpExecuteHandlerForException` pushed. Its measured effect is
//! modelled without inserting a guest registration: nested dispatch repeats
//! the handler and sets `EXCEPTION_NESTED_CALL` (0x10) above the lowest
//! executing handler call ESP through the highest executing registration.
//! Previously searched registrations in that interval also see 0x10; new
//! registrations below the handler call ESP see zero. It is cleared above
//! the last executing registration (native cases l, o and o_above).
//! On x64 a scope filter's sentinel links back to the frame being searched;
//! a nested fault searches that frame again with 0x10. An outer scope may
//! land through abandoned handler runs via the pending-landing mechanism.

use super::{HandlerRegistration, HandlerRole};
use std::collections::BTreeMap;
use std::fmt;

use remu64::memory::{CowMemory, MemoryTrait};
use remu64::{AccessKind, EmulatorError, HookManager, Register, Result};

use crate::address_space::{RETURN_SENTINEL_32, RETURN_SENTINEL_64};
use crate::process_trait::{ProcessArchitecture, VmMemory};
use crate::syscall::{CallAbi, GuestEngine, integer_argument};
use crate::thread_context::ThreadContext;
use crate::unwind::{HandlerType, virtual_unwind_traced};

use super::context::{
    self, CAPTURED_CONTEXT_FLAGS, CAPTURED_CONTEXT32_FLAGS, CONTEXT_SIZE, CONTEXT32_SIZE,
    EXCEPTION_CONTEXT32_FLAGS, GuestContext,
};
use super::teb;
use super::threads::Turn;
use super::unwind::{
    Found, MAX_UNWIND_FRAMES, MISSING_ON_32_BIT, caller_rip_and_rsp_at, find_function_entry,
};
use super::{ApiCall, WindowsEnvironment};

/// The hooks a run carries besides the environment: tracing, the zero-page
/// filler, the PEB refusal. A nested guest call is run with the same ones.
pub type GuestHooks<'a> = dyn HookManager<CowMemory<VmMemory>> + 'a;

// ---------------------------------------------------------------------------
// NTSTATUS codes and EXCEPTION_RECORD flags
// ---------------------------------------------------------------------------

/// `STATUS_BREAKPOINT`: `int3`.
pub const STATUS_BREAKPOINT: u32 = 0x8000_0003;
/// `STATUS_LONGJUMP`: an `ExceptionRecord` `RtlRestoreContext` acts on by
/// restoring the jump buffer it carries.
pub const STATUS_LONGJUMP: u32 = 0x8000_0026;
/// `STATUS_UNWIND_CONSOLIDATE`: an `ExceptionRecord` `RtlRestoreContext`
/// acts on by calling the consolidation callback it carries.
pub const STATUS_UNWIND_CONSOLIDATE: u32 = 0x8000_0029;
/// `STATUS_ACCESS_VIOLATION`.
pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
/// `STATUS_ILLEGAL_INSTRUCTION`: `ud2`, or bytes that are no instruction.
pub const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
/// `STATUS_NONCONTINUABLE_EXCEPTION`: a handler continued an exception
/// raised with `EXCEPTION_NONCONTINUABLE`.
pub const STATUS_NONCONTINUABLE_EXCEPTION: u32 = 0xC000_0025;
/// `STATUS_INVALID_DISPOSITION`: a language handler answered with a value
/// that is no `EXCEPTION_DISPOSITION`.
pub const STATUS_INVALID_DISPOSITION: u32 = 0xC000_0026;
/// `STATUS_UNWIND`: the record `RtlUnwindEx` builds when handed none.
pub const STATUS_UNWIND: u32 = 0xC000_0027;
/// `STATUS_INVALID_UNWIND_TARGET`: `RtlUnwind`'s walk passed `TargetFrame`
/// without meeting it.
pub const STATUS_INVALID_UNWIND_TARGET: u32 = 0xC000_0029;
/// `STATUS_INTEGER_DIVIDE_BY_ZERO`: `#DE`.
pub const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xC000_0094;
/// `STATUS_BAD_STACK`: an `EXCEPTION_REGISTRATION_RECORD` outside the
/// thread's stack, or misaligned, met by the x86 dispatcher's chain walk.
pub const STATUS_BAD_STACK: u32 = 0xC000_028F;
/// `STATUS_ASSERTION_FAILURE`: `INT 0x2C` (`__int2c`), at both widths
/// (measured 2026-12-10).
pub const STATUS_ASSERTION_FAILURE: u32 = 0xC000_0420;
/// `STATUS_FLOAT_DIVIDE_BY_ZERO`: x87 `#Z`.
pub const STATUS_FLOAT_DIVIDE_BY_ZERO: u32 = 0xC000_008E;
/// `STATUS_FLOAT_INEXACT_RESULT`: x87 `#P`.
pub const STATUS_FLOAT_INEXACT_RESULT: u32 = 0xC000_008F;
/// `STATUS_FLOAT_INVALID_OPERATION`: x87 `#IA`, and `#D` too.
pub const STATUS_FLOAT_INVALID_OPERATION: u32 = 0xC000_0090;
/// `STATUS_FLOAT_OVERFLOW`: x87 `#O`.
pub const STATUS_FLOAT_OVERFLOW: u32 = 0xC000_0091;
/// `STATUS_FLOAT_STACK_CHECK`: x87 `#IS`.
pub const STATUS_FLOAT_STACK_CHECK: u32 = 0xC000_0092;
/// `STATUS_FLOAT_UNDERFLOW`: x87 `#U`.
pub const STATUS_FLOAT_UNDERFLOW: u32 = 0xC000_0093;
/// `STATUS_INTEGER_OVERFLOW`: `into` with `OF` set (32-bit mode only).
pub const STATUS_INTEGER_OVERFLOW: u32 = 0xC000_0095;
/// `STATUS_PRIVILEGED_INSTRUCTION`: `cli`, `sti`, `in`, `out`, `iret`, …
pub const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;
/// `STATUS_STACK_OVERFLOW`: what a fault reaches when the stack cannot hold
/// the dispatcher's own frame.
pub const STATUS_STACK_OVERFLOW: u32 = 0xC000_00FD;

/// `EXCEPTION_NONCONTINUABLE`.
pub const EXCEPTION_NONCONTINUABLE: u32 = 0x01;
/// `EXCEPTION_UNWINDING`: the record is on the unwind pass.
pub const EXCEPTION_UNWINDING: u32 = 0x02;
/// `EXCEPTION_EXIT_UNWIND`: an exit unwind (a `NULL` target frame).
pub const EXCEPTION_EXIT_UNWIND: u32 = 0x04;
/// `EXCEPTION_TARGET_UNWIND`: the handler being called is the target
/// frame's.
pub const EXCEPTION_TARGET_UNWIND: u32 = 0x20;
/// `EXCEPTION_COLLIDED_UNWIND`.
pub const EXCEPTION_COLLIDED_UNWIND: u32 = 0x40;
/// `EXCEPTION_SOFTWARE_ORIGINATE`: the host sets it on every record
/// `RaiseException` builds (measured 2026-09-18, twice: the minidump
/// exception oracle and this module's).
pub const EXCEPTION_SOFTWARE_ORIGINATE: u32 = 0x80;
/// The flags that say a record is on an unwind pass rather than being
/// dispatched: `IS_DISPATCHING` in `chandler.c` is their absence.
pub const EXCEPTION_UNWIND: u32 = EXCEPTION_UNWINDING
    | EXCEPTION_EXIT_UNWIND
    | EXCEPTION_TARGET_UNWIND
    | EXCEPTION_COLLIDED_UNWIND;

/// `EXCEPTION_MAXIMUM_PARAMETERS`: `ExceptionInformation` has fifteen slots.
pub const EXCEPTION_MAXIMUM_PARAMETERS: usize = 15;

/// `ContextFlags` of the context the kernel hands a handler for a hardware
/// exception — a fault or a trap: `CONTEXT_FULL | CONTEXT_SEGMENTS |
/// CONTEXT_DEBUG_REGISTERS | CONTEXT_XSTATE` (`0x10005f`). **Measured**
/// 2026-09-18 on every fault in `tests/seh_host_oracle.rs` and on `int3`;
/// the brief assumed the capture's `0x10000f`. The `CONTEXT_XSTATE` bit is
/// written as the host writes it, though no `CONTEXT_EX` follows the
/// record here — the extended state is not modelled.
pub const HARDWARE_EXCEPTION_CONTEXT_FLAGS: u32 = 0x0010_005f;
/// `ContextFlags` of the context `RaiseException` hands a handler:
/// `CONTEXT_FULL | CONTEXT_SEGMENTS | CONTEXT_XSTATE` (`0x10004f`) —
/// `RtlCaptureContext`'s set plus the xstate bit, no debug registers.
/// Measured the same day on the same host.
pub const SOFTWARE_EXCEPTION_CONTEXT_FLAGS: u32 = 0x0010_004f;

/// `ExceptionInformation[0]` of an access violation: a read.
pub const EXCEPTION_READ_FAULT: u64 = 0;
/// `ExceptionInformation[0]` of an access violation: a write.
pub const EXCEPTION_WRITE_FAULT: u64 = 1;
/// `ExceptionInformation[0]` of an access violation: an instruction fetch
/// (DEP, or an unmapped target).
pub const EXCEPTION_EXECUTE_FAULT: u64 = 8;

/// `EXCEPTION_EXECUTE_HANDLER`, a filter's or the unhandled filter's answer.
pub const EXCEPTION_EXECUTE_HANDLER: i32 = 1;
/// `EXCEPTION_CONTINUE_SEARCH`.
pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
/// `EXCEPTION_CONTINUE_EXECUTION`.
pub const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;

/// `ExceptionContinueExecution`, a language handler's disposition.
pub const DISPOSITION_CONTINUE_EXECUTION: u32 = 0;
/// `ExceptionContinueSearch`.
pub const DISPOSITION_CONTINUE_SEARCH: u32 = 1;
/// `ExceptionNestedException`.
pub const DISPOSITION_NESTED_EXCEPTION: u32 = 2;

/// A dispatch is within an executing exception handler frame.
pub const EXCEPTION_NESTED_CALL: u32 = 0x10;
/// `ExceptionCollidedUnwind`.
pub const DISPOSITION_COLLIDED_UNWIND: u32 = 3;

// ---------------------------------------------------------------------------
// Guest layouts
// ---------------------------------------------------------------------------

/// `sizeof(EXCEPTION_RECORD)` on AMD64: naturally aligned, 152 bytes.
pub const EXCEPTION_RECORD_SIZE: u64 = 0x98;
const RECORD_CODE: u64 = 0x00;
/// `EXCEPTION_RECORD.ExceptionFlags`; `super::unwind` reads it through this
/// name rather than restating the offset (final review, L1).
pub(super) const RECORD_FLAGS: u64 = 0x04;
const RECORD_RECORD: u64 = 0x08;
const RECORD_ADDRESS: u64 = 0x10;
const RECORD_NUMBER_PARAMETERS: u64 = 0x18;
const RECORD_INFORMATION: u64 = 0x20;

/// `sizeof(EXCEPTION_POINTERS)`: the record's address, then the context's.
pub const EXCEPTION_POINTERS_SIZE: u64 = 0x10;

/// `sizeof(DISPATCHER_CONTEXT)` on AMD64.
pub const DISPATCHER_CONTEXT_SIZE: u64 = 0x50;
const DC_CONTROL_PC: u64 = 0x00;
const DC_IMAGE_BASE: u64 = 0x08;
const DC_FUNCTION_ENTRY: u64 = 0x10;
const DC_ESTABLISHER_FRAME: u64 = 0x18;
const DC_TARGET_IP: u64 = 0x20;
const DC_CONTEXT_RECORD: u64 = 0x28;
const DC_LANGUAGE_HANDLER: u64 = 0x30;
const DC_HANDLER_DATA: u64 = 0x38;
const DC_HISTORY_TABLE: u64 = 0x40;
const DC_SCOPE_INDEX: u64 = 0x48;

// The layouts are `winnt.h`'s: the record is 152 bytes with the parameters at
// 32, the dispatcher context 80 with `ScopeIndex` at 72. This was a `#[test]`
// until wave 6 task HYG; every operand is a `const` above, so the compiler can
// check it and a test run is not needed to find a typo in one of them.
const _: () = assert!(RECORD_INFORMATION + 15 * 8 == EXCEPTION_RECORD_SIZE);
const _: () = assert!(DC_SCOPE_INDEX + 8 == DISPATCHER_CONTEXT_SIZE);
const _: () = assert!(EXCEPTION_UNWIND == 0x66);

/// `sizeof(EXCEPTION_RECORD)` on x86: 80 bytes, four-byte pointers and
/// parameters.
pub const EXCEPTION_RECORD32_SIZE: u64 = 0x50;
const RECORD32_CODE: u64 = 0x00;
const RECORD32_FLAGS: u64 = 0x04;
const RECORD32_RECORD: u64 = 0x08;
const RECORD32_ADDRESS: u64 = 0x0c;
const RECORD32_NUMBER_PARAMETERS: u64 = 0x10;
const RECORD32_INFORMATION: u64 = 0x14;

/// `sizeof(EXCEPTION_POINTERS)` on x86: two pointers.
pub const EXCEPTION_POINTERS32_SIZE: u64 = 0x08;

/// `sizeof(DISPATCHER_CONTEXT)` on x86: one pointer, the registration
/// record a nested or collided handler would name. Written with the frame
/// being dispatched; nothing this dispatcher models reads it back.
pub const DISPATCHER_CONTEXT32_SIZE: u64 = 0x04;

/// `sizeof(EXCEPTION_REGISTRATION_RECORD)`: `Next`, `Handler`.
pub const EXCEPTION_REGISTRATION_RECORD_SIZE: u64 = 0x08;
const REGISTRATION_NEXT: u64 = 0x00;
const REGISTRATION_HANDLER: u64 = 0x04;

/// `EXCEPTION_CHAIN_END`: the `Next` that ends the `FS:[0]` chain.
pub const EXCEPTION_CHAIN_END: u64 = 0xFFFF_FFFF;

/// The most `EXCEPTION_REGISTRATION_RECORD`s a chain is walked through
/// before it is called a loop that the cycle check did not catch. Lives in
/// the ceilings registry since wave 6 (D7); re-exported here.
pub use crate::limits::MAX_CHAIN_RECORDS;

// The scope-table reader lives in `pe_exception.rs` since wave 6 task 2 —
// one reader for the shim and for the static `scope_table_of`; the ceiling
// (`MAX_SCOPE_RECORDS`) is enforced there.
use crate::pe_exception::read_scope_table;

/// The shadow space a Win64 caller reserves for its callee.
const SHADOW_SPACE: u64 = 0x20;

/// Bytes left untouched below the faulting stack pointer before the
/// dispatcher's structures: x64 Windows has no red zone, but a fault inside
/// a `push` sequence the engine half-completed should not have its slot
/// overwritten by the record that describes it.
const DISPATCH_GAP: u64 = 0x100;

// ---------------------------------------------------------------------------
// Nested calls
// ---------------------------------------------------------------------------

use crate::limits::MAX_DISPATCH_NESTING;
/// How deep guest calls nest before the dispatcher calls the recursion a
/// loop. Lives in the ceilings registry since wave 6 (D7); re-exported here.
pub use crate::limits::MAX_GUEST_CALL_DEPTH;

/// The return address a nested guest call at depth `depth` (one and up) is
/// given: non-canonical, never mapped, and distinct per depth and from the
/// executor's [`RETURN_SENTINEL_64`], so a handler that returns through a
/// sentinel not its own is named rather than mistaken for a normal return.
pub const fn nested_sentinel(depth: usize) -> u64 {
    0xFFFF_8000_0001_0000 + depth as u64 * 0x10
}

/// Whether `address` is a sentinel any 64-bit run ends at — the executor's
/// or a nested call's — which is where the frame walk ends.
pub fn is_sentinel(address: u64) -> bool {
    address == RETURN_SENTINEL_64
        || (1..=MAX_GUEST_CALL_DEPTH).any(|depth| nested_sentinel(depth) == address)
}

/// The 32-bit twin of [`nested_sentinel`]: a 4-byte return address in the
/// last page of the 32-bit address space, which no band maps, beside the
/// executor's own [`RETURN_SENTINEL_32`] and distinct per depth.
pub const fn nested_sentinel_32(depth: usize) -> u64 {
    RETURN_SENTINEL_32 + depth as u64 * 0x10
}

/// The 32-bit twin of [`is_sentinel`].
pub fn is_sentinel_32(address: u64) -> bool {
    address == RETURN_SENTINEL_32
        || (1..=MAX_GUEST_CALL_DEPTH).any(|depth| nested_sentinel_32(depth) == address)
}

// ---------------------------------------------------------------------------
// The record and the outcome
// ---------------------------------------------------------------------------

/// An `EXCEPTION_RECORD` as the dispatcher builds and reads it: the code,
/// the flags, the address, and up to fifteen parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionRecord {
    /// `ExceptionCode`.
    pub code: u32,
    /// `ExceptionFlags`.
    pub flags: u32,
    /// `ExceptionAddress`.
    pub address: u64,
    /// `ExceptionInformation[0 .. NumberParameters]`.
    pub information: Vec<u64>,
    /// `ExceptionRecord`: the guest address of the record this one was
    /// raised while dispatching — `STATUS_NONCONTINUABLE_EXCEPTION` chains
    /// to the exception a handler continued — or `NULL`.
    pub chained: u64,
}

impl ExceptionRecord {
    /// A record with no parameters and no chained record.
    pub fn new(code: u32, flags: u32, address: u64) -> Self {
        ExceptionRecord {
            code,
            flags,
            address,
            information: Vec::new(),
            chained: 0,
        }
    }

    /// The name `ntstatus.h` gives the code, for messages.
    pub fn status_name(&self) -> &'static str {
        match self.code {
            STATUS_BREAKPOINT => "STATUS_BREAKPOINT",
            STATUS_ACCESS_VIOLATION => "STATUS_ACCESS_VIOLATION",
            STATUS_ILLEGAL_INSTRUCTION => "STATUS_ILLEGAL_INSTRUCTION",
            STATUS_NONCONTINUABLE_EXCEPTION => "STATUS_NONCONTINUABLE_EXCEPTION",
            STATUS_INVALID_DISPOSITION => "STATUS_INVALID_DISPOSITION",
            STATUS_UNWIND => "STATUS_UNWIND",
            STATUS_INVALID_UNWIND_TARGET => "STATUS_INVALID_UNWIND_TARGET",
            STATUS_BAD_STACK => "STATUS_BAD_STACK",
            STATUS_INTEGER_DIVIDE_BY_ZERO => "STATUS_INTEGER_DIVIDE_BY_ZERO",
            STATUS_FLOAT_DIVIDE_BY_ZERO => "STATUS_FLOAT_DIVIDE_BY_ZERO",
            STATUS_FLOAT_INEXACT_RESULT => "STATUS_FLOAT_INEXACT_RESULT",
            STATUS_FLOAT_INVALID_OPERATION => "STATUS_FLOAT_INVALID_OPERATION",
            STATUS_FLOAT_OVERFLOW => "STATUS_FLOAT_OVERFLOW",
            STATUS_FLOAT_STACK_CHECK => "STATUS_FLOAT_STACK_CHECK",
            STATUS_FLOAT_UNDERFLOW => "STATUS_FLOAT_UNDERFLOW",
            STATUS_INTEGER_OVERFLOW => "STATUS_INTEGER_OVERFLOW",
            STATUS_PRIVILEGED_INSTRUCTION => "STATUS_PRIVILEGED_INSTRUCTION",
            STATUS_STACK_OVERFLOW => "STATUS_STACK_OVERFLOW",
            STATUS_LONGJUMP => "STATUS_LONGJUMP",
            STATUS_UNWIND_CONSOLIDATE => "STATUS_UNWIND_CONSOLIDATE",
            _ => "a code ntstatus.h does not name",
        }
    }

    /// Read the record at `address` out of guest memory.
    pub fn read(memory: &dyn MemoryTrait, address: u64) -> Result<Self> {
        let at = record_field(address);
        let code = memory.read_u32(at(RECORD_CODE)?)?;
        let flags = memory.read_u32(at(RECORD_FLAGS)?)?;
        let chained = memory.read_u64(at(RECORD_RECORD)?)?;
        let exception_address = memory.read_u64(at(RECORD_ADDRESS)?)?;
        let count = memory.read_u32(at(RECORD_NUMBER_PARAMETERS)?)?;
        let count = (count as usize).min(EXCEPTION_MAXIMUM_PARAMETERS);
        let mut information = Vec::with_capacity(count);
        for index in 0..count {
            information.push(memory.read_u64(at(RECORD_INFORMATION + index as u64 * 8)?)?);
        }
        Ok(ExceptionRecord {
            code,
            flags,
            address: exception_address,
            information,
            chained,
        })
    }

    /// Write the record at `address`: every field, the unused parameter
    /// slots zeroed.
    pub fn write(&self, memory: &mut dyn MemoryTrait, address: u64) -> Result<()> {
        let at = record_field(address);
        memory.write_u32(at(RECORD_CODE)?, self.code)?;
        memory.write_u32(at(RECORD_FLAGS)?, self.flags)?;
        memory.write_u64(at(RECORD_RECORD)?, self.chained)?;
        memory.write_u64(at(RECORD_ADDRESS)?, self.address)?;
        let count = self.information.len().min(EXCEPTION_MAXIMUM_PARAMETERS);
        memory.write_u32(at(RECORD_NUMBER_PARAMETERS)?, count as u32)?;
        memory.write_u32(at(RECORD_NUMBER_PARAMETERS + 4)?, 0)?;
        for index in 0..EXCEPTION_MAXIMUM_PARAMETERS {
            let value = self.information.get(index).copied().unwrap_or(0);
            memory.write_u64(at(RECORD_INFORMATION + index as u64 * 8)?, value)?;
        }
        Ok(())
    }

    /// Write only the flags, which have one place at both widths. An unwind changes
    /// nothing else: `longjmp` gives a record without room for unused parameters.
    fn write_flags(&self, memory: &mut dyn MemoryTrait, address: u64) -> Result<()> {
        memory.write_u32(record_field(address)(RECORD_FLAGS)?, self.flags)
    }

    /// Read the x86 record at `address`: the same fields at four bytes a
    /// pointer, zero-extended.
    pub fn read_x86(memory: &dyn MemoryTrait, address: u64) -> Result<Self> {
        let at = record_field(address);
        let code = memory.read_u32(at(RECORD32_CODE)?)?;
        let flags = memory.read_u32(at(RECORD32_FLAGS)?)?;
        let chained = u64::from(memory.read_u32(at(RECORD32_RECORD)?)?);
        let exception_address = u64::from(memory.read_u32(at(RECORD32_ADDRESS)?)?);
        let count = memory.read_u32(at(RECORD32_NUMBER_PARAMETERS)?)?;
        let count = (count as usize).min(EXCEPTION_MAXIMUM_PARAMETERS);
        let mut information = Vec::with_capacity(count);
        for index in 0..count {
            information.push(u64::from(
                memory.read_u32(at(RECORD32_INFORMATION + index as u64 * 4)?)?,
            ));
        }
        Ok(ExceptionRecord {
            code,
            flags,
            address: exception_address,
            information,
            chained,
        })
    }

    /// Write the x86 record at `address`: every field at four bytes, the
    /// unused parameter slots zeroed. A value that does not fit in four
    /// bytes is a record built for the wrong width, refused by name.
    pub fn write_x86(&self, memory: &mut dyn MemoryTrait, address: u64) -> Result<()> {
        let at = record_field(address);
        let narrow = |what: &str, value: u64| -> Result<u32> {
            u32::try_from(value).map_err(|_| {
                EmulatorError::HookError(format!(
                    "writing the x86 EXCEPTION_RECORD at {address:#x}: {what} {value:#x} does not fit in four bytes; the record was built for a 64-bit guest"
                ))
            })
        };
        memory.write_u32(at(RECORD32_CODE)?, self.code)?;
        memory.write_u32(at(RECORD32_FLAGS)?, self.flags)?;
        memory.write_u32(
            at(RECORD32_RECORD)?,
            narrow("ExceptionRecord", self.chained)?,
        )?;
        memory.write_u32(
            at(RECORD32_ADDRESS)?,
            narrow("ExceptionAddress", self.address)?,
        )?;
        let count = self.information.len().min(EXCEPTION_MAXIMUM_PARAMETERS);
        memory.write_u32(at(RECORD32_NUMBER_PARAMETERS)?, count as u32)?;
        for index in 0..EXCEPTION_MAXIMUM_PARAMETERS {
            let value = self.information.get(index).copied().unwrap_or(0);
            memory.write_u32(
                at(RECORD32_INFORMATION + index as u64 * 4)?,
                narrow("ExceptionInformation", value)?,
            )?;
        }
        Ok(())
    }
}

impl fmt::Display for ExceptionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({:#010x}) at {:#x}, flags {:#x}, {} parameter(s)",
            self.status_name(),
            self.code,
            self.address,
            self.flags,
            self.information.len()
        )?;
        if !self.information.is_empty() {
            write!(f, " [")?;
            for (index, value) in self.information.iter().enumerate() {
                if index > 0 {
                    write!(f, ", ")?;
                }
                write!(f, "{value:#x}")?;
            }
            write!(f, "]")?;
        }
        if self.chained != 0 {
            write!(f, ", chained to the record at {:#x}", self.chained)?;
        }
        Ok(())
    }
}

/// The field accessor every record read and write goes through: a record
/// near the top of the address space is a named failure, not a wrapped
/// pointer.
fn record_field(address: u64) -> impl Fn(u64) -> Result<u64> {
    move |offset: u64| {
        address.checked_add(offset).ok_or_else(|| {
            EmulatorError::HookError(format!(
                "the EXCEPTION_RECORD at {address:#x} runs past the end of the address space at offset {offset:#x}"
            ))
        })
    }
}

/// The x64 general registers' names, in encoding order.
const REGISTER_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

mod report;
pub use report::{DetailedDispatch, DetailedUnhandledException, ReportedFrame};

/// One frame the dispatcher walked, as [`Dispatch::Unhandled`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The pc the frame was looked up with: the faulting `Rip` for the
    /// first, a return address for every other.
    pub pc: u64,
    /// `Rsp` when the frame was entered by the walk.
    pub rsp: u64,
    /// The frame's establisher frame, or `Rsp` for a leaf. On a frame with no
    /// handler that took it from a volatile register, what the context held:
    /// nothing was called with it, and it is a record and no more.
    /// [`establisher_read`](Self::establisher_read) says which this is.
    pub establisher_frame: u64,
    /// The volatile register `establisher_frame` was taken from, by encoding
    /// number, as in `WalkStop::VolatileFrameRegister`. `Some` means the value
    /// is untrusted: the host's dispatcher does not read that register from the
    /// context, so it is no recovered frame. Only a frame with no handler can
    /// carry it, because the search ends before reporting one that has a
    /// handler to call with the value. `None` for every other frame.
    pub establisher_read: Option<u8>,
    /// The guest address of the `RUNTIME_FUNCTION` the frame was unwound
    /// with; `None` for a leaf.
    pub function_entry: Option<u64>,
    /// The language handler called for the frame, if its info had one.
    pub handler: Option<u64>,
    /// What that handler answered.
    pub disposition: Option<u32>,
    /// For a 32-bit guest: the guest address of the
    /// `EXCEPTION_REGISTRATION_RECORD` the frame is — which is also its
    /// establisher frame — and `None` on x64, where frames come from
    /// tables. `pc` is the faulting `Eip` (the chain does not carry return
    /// addresses) and `rsp` the record's `Next`.
    pub registration: Option<u64>,
}

impl fmt::Display for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with_origin(f, self.establisher_read)
    }
}

impl Frame {
    fn fmt_with_origin(&self, f: &mut fmt::Formatter<'_>, origin: Option<u8>) -> fmt::Result {
        if let Some(registration) = self.registration {
            write!(
                f,
                "EXCEPTION_REGISTRATION_RECORD at {registration:#x}, Next {:#x}",
                self.rsp
            )?;
            if let Some(handler) = self.handler {
                write!(f, ", handler {handler:#x}")?;
                match self.disposition {
                    Some(DISPOSITION_CONTINUE_SEARCH) => {
                        write!(f, " answered ExceptionContinueSearch")?
                    }
                    Some(other) => write!(f, " answered {other:#x}")?,
                    None => {}
                }
            }
            return Ok(());
        }
        write!(f, "pc {:#x}, rsp {:#x}", self.pc, self.rsp)?;
        match self.function_entry {
            Some(entry) => {
                write!(
                    f,
                    ", RUNTIME_FUNCTION at {entry:#x}, establisher {:#x}",
                    self.establisher_frame
                )?;
                if let Some(register) = origin {
                    let name = REGISTER_NAMES
                        .get(usize::from(register))
                        .copied()
                        .unwrap_or("no such register");
                    write!(
                        f,
                        " (untrusted: what the context held in volatile register {register}, {name}; not a recovered frame)"
                    )?;
                }
            }
            None => write!(f, ", leaf")?,
        }
        if let Some(handler) = self.handler {
            write!(f, ", handler {handler:#x}")?;
            match self.disposition {
                Some(DISPOSITION_CONTINUE_SEARCH) => {
                    write!(f, " answered ExceptionContinueSearch")?
                }
                Some(other) => write!(f, " answered {other:#x}")?,
                None => {}
            }
        }
        Ok(())
    }
}

/// What dispatching an exception produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dispatch {
    /// A handler said continue: the context — as the handler left it — is
    /// loaded and the run goes on from there.
    Continued,
    /// A handler was chosen and the frames between the fault and it were
    /// unwound, their termination handlers run; the run goes on at the
    /// handler with the target frame's context.
    Unwound {
        /// Where the run continues: the `JumpTarget` (or `TargetIp`).
        target_rip: u64,
        /// The target frame's stack pointer.
        target_rsp: u64,
    },
    /// Nothing handled it: the record and the frames the walk visited.
    Unhandled(ExceptionRecord, Vec<Frame>),
}

/// The run's error for an exception nothing handled: the same failure a
/// fault was before the dispatcher existed, now carrying the walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnhandledException {
    /// The record as it was offered to the handlers.
    pub record: ExceptionRecord,
    /// The frames walked, innermost first.
    pub frames: Vec<Frame>,
    /// How the walk ended, and what the unhandled filter said if there
    /// was one.
    pub ending: String,
    /// The guest-call depth the exception was raised at: zero for the
    /// run itself, one and up for a fault inside a handler.
    pub depth: usize,
    /// The engine's own message for the fault, when the exception came from
    /// one.
    pub engine_error: Option<String>,
}

impl fmt::Display for UnhandledException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unhandled exception {}: no vectored handler, frame handler or unhandled-exception filter took it; {} frame(s) walked",
            self.record,
            self.frames.len()
        )?;
        if self.depth > 0 {
            write!(f, " at guest-call depth {}", self.depth)?;
        }
        if !self.ending.is_empty() {
            write!(f, "; {}", self.ending)?;
        }
        for (index, frame) in self.frames.iter().enumerate() {
            write!(f, "\n  frame {index}: {frame}")?;
        }
        if let Some(error) = &self.engine_error {
            write!(f, "\nOriginal error: {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for UnhandledException {}

/// A context an unwind landed in, and the guest-call depth of the run
/// whose frames it belongs to. A landing computed by a shim inside a
/// handler's run belongs to the run that called the handler (one depth
/// up); one an exception dispatched from inside a hook landed in belongs
/// to the run the hook ran in (the same depth) — and it is the loop of
/// *that* run that applies it, wherever the engine was stopped. Getting the
/// depth wrong is the regression fix round 2 removed: a landing inside a
/// handler applied at depth 0 abandons the handler (`re-review-t3-fix1.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landing {
    /// The depth of the run whose frames hold the landing.
    pub depth: usize,
    /// The context to continue in.
    pub context: GuestContext,
}

/// The dispatcher's state, kept in [`WinEnvState::exceptions`](crate::WinEnvState#structfield.exceptions).
///
/// Every field but the unhandled filter is crate-private since wave 6 task
/// H2-C (a declared break): the loops own them, and the doors below read
/// them.
#[derive(Debug, Clone, Default)]
pub struct ExceptionState {
    /// The vectored exception handlers; see [`VectoredList`].
    vectored: VectoredList,
    /// The next handle `AddVectoredExceptionHandler` hands out.
    next_handle: u64,
    /// The unhandled-exception filter, or zero.
    pub unhandled_filter: u64,
    /// A context an unwind landed in, for the loop of the run at
    /// [`Landing::depth`] to apply once the engine has stopped — the runs
    /// between abandoned, each handing it up until that one.
    ///
    /// The dispatcher's loops consume every landing they produce, and a
    /// landing written from outside breaks the sentinel discipline every
    /// refusal in this file assumes — the run refuses it by name. Read it
    /// through [`has_pending_landing`](Self::has_pending_landing); a test
    /// plants one through [`__plant_landing_for_tests`](Self::__plant_landing_for_tests).
    pub(crate) landing: Option<Landing>,
    /// How many guest calls are in flight: zero in the run itself. The
    /// loops own it; read it through [`depth`](Self::depth).
    pub(crate) depth: usize,
    /// How many exception dispatches are in flight on the host stack: zero
    /// between runs. Held to
    /// [`MAX_DISPATCH_NESTING`] (task H1, G-S1).
    dispatch_nesting: usize,
    /// Active x86 handlers: (registration frame, owning run depth, call ESP).
    chain_handlers: Vec<(u64, usize, u64)>,
    /// Logical frame links across scope-filter guest-call sentinels.
    scope_bridges: Vec<ScopeBridge>,
    /// Logical frame ownership while a language handler is running.
    dispatch_frames: Vec<DispatchFrame>,
    /// How many runs owned by [`WindowsEnvironment::run_guest`] are on the
    /// stack: zero on the plain-hooks path, where no loop can restart the
    /// engine after a nested handler call stopped it.
    owned_runs: usize,
    /// The exception nothing handled, when an `int3` or a `RaiseException`
    /// was dispatched from inside a hook — where only a string can be
    /// returned — so the run's owner can report it typed. [`run_guest`]
    /// takes it on the way out; on the plain-hooks path
    /// (`ExecutionController::execute_with_hooks` with rdex's hooks) it
    /// stays here for the caller to read, and the next run clears it.
    ///
    /// The door is [`WindowsEnvironment::take_unhandled_exception`].
    pub(crate) last_unhandled: Option<DetailedUnhandledException>,
    /// Whether an `int3` outside the trampoline page is left alone — the
    /// behaviour before the dispatcher existed — instead of raised as
    /// `STATUS_BREAKPOINT`. Off by default.
    ///
    /// The door is [`WindowsEnvironment::keep_int3_as_no_op`].
    pub(crate) int3_is_no_op: bool,
}

#[derive(Debug, Clone)]
struct ScopeBridge {
    sentinel: u64,
    context: ThreadContext,
    owner_depth: usize,
    frame: u64,
}

#[derive(Debug, Clone)]
struct DispatchFrame {
    frame: u64,
    owner_depth: usize,
    context: ThreadContext,
    /// The depth of the run the exception came in, and where its `CONTEXT` is.
    fault: (usize, u64),
}

struct BridgeWalk {
    depth: usize,
}

impl BridgeWalk {
    fn new(depth: usize) -> Self {
        Self { depth }
    }
}

// Borrow the environment itself so recursive calls can reborrow it safely;
// no pointer into movable exception state survives across a guest callback.
#[derive(Clone, Copy)]
enum ExceptionCounter {
    DispatchNesting,
    GuestCallDepth,
}
impl ExceptionCounter {
    fn get(self, environment: &mut WindowsEnvironment) -> &mut usize {
        match self {
            Self::DispatchNesting => &mut environment.state.exceptions.dispatch_nesting,
            Self::GuestCallDepth => &mut environment.state.exceptions.depth,
        }
    }
}
struct ExceptionCounterGuard<'a> {
    environment: &'a mut WindowsEnvironment,
    counter: ExceptionCounter,
    previous: usize,
}
impl<'a> ExceptionCounterGuard<'a> {
    fn enter(environment: &'a mut WindowsEnvironment, counter: ExceptionCounter) -> Self {
        let value = counter.get(environment);
        let previous = *value;
        *value += 1;
        Self {
            environment,
            counter,
            previous,
        }
    }
    fn environment(&mut self) -> &mut WindowsEnvironment {
        self.environment
    }
}
impl Drop for ExceptionCounterGuard<'_> {
    fn drop(&mut self) {
        *self.counter.get(self.environment) = self.previous;
    }
}

impl ExceptionState {
    fn reset_in_flight(&mut self) {
        self.dispatch_frames.clear();
        self.scope_bridges.clear();
        self.chain_handlers.clear();
        self.depth = 0;
        self.dispatch_nesting = 0;
    }

    fn bridge_context(
        &self,
        memory: &dyn MemoryTrait,
        frame: u64,
        caller_context: u64,
    ) -> Result<ThreadContext> {
        match self
            .dispatch_frames
            .iter()
            .rev()
            .find(|entry| entry.frame == frame)
        {
            Some(entry) => Ok(entry.context.clone()),
            // A direct C-specific-handler invocation has no logical dispatch
            // frame: its explicit ContextRecord starts at the virtual-unwind
            // caller, not the fault. Read it only on that fallback path.
            None => Ok(context::read(memory, caller_context)?.registers),
        }
    }

    fn chain_owner_depth(&self, target_frame: u64) -> usize {
        // NULL denotes an exit unwind and crosses every executing frame.
        // The public shim still refuses exit termination explicitly; this
        // selector must not mistake its zero target for a lower stack frame.
        self.chain_handlers
            .iter()
            .filter(|(frame, _, _)| target_frame == 0 || *frame < target_frame)
            .map(|(_, owner, _)| *owner)
            .min()
            .unwrap_or(self.depth.saturating_sub(1))
    }

    fn walk_bridge(&self, pc: u64, walk: &mut BridgeWalk) -> Result<Option<ScopeBridge>> {
        let Some(bridge) = self.scope_bridges.iter().rev().find(|b| b.sentinel == pc) else {
            return Ok(None);
        };
        // Strictly decreasing depth bounds the walk and prevents revisiting
        // a bridge, including a guest-written self-cycle or two-bridge cycle.
        if bridge.owner_depth >= walk.depth {
            return Err(EmulatorError::HookError(format!(
                "scope-bridge cycle or non-decreasing run depth at {pc:#x}: depth {} -> {}; each scope bridge may be crossed only once per walk",
                walk.depth, bridge.owner_depth
            )));
        }
        walk.depth = bridge.owner_depth;
        Ok(Some(bridge.clone()))
    }
    /// Whether a landing is pending — for a test that checks the loops
    /// consumed the one it planted. `false` between runs is the invariant.
    pub fn has_pending_landing(&self) -> bool {
        self.landing.is_some()
    }

    /// Whether the run itself runs, and nothing it called back.
    pub(super) fn is_outermost(&self) -> bool {
        self.owned_runs == 1 && self.depth == 0 && self.dispatch_nesting == 0
    }

    /// How many guest calls are in flight: zero between runs.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Whether an `int3` outside the trampoline page is a no-op; set through
    /// [`WindowsEnvironment::keep_int3_as_no_op`].
    pub fn int3_is_no_op(&self) -> bool {
        self.int3_is_no_op
    }

    /// The exception the last run left unhandled, if any, without taking it
    /// — [`WindowsEnvironment::take_unhandled_exception`] is the door that
    /// takes it.
    pub fn last_unhandled(&self) -> Option<&UnhandledException> {
        self.last_unhandled
            .as_ref()
            .map(DetailedUnhandledException::exception)
    }

    /// **Test door.** Plant `landing` as if a loop had produced it, so the
    /// guards that refuse a stale or mislabelled one can be exercised
    /// (`winapi_test.rs`, two tests). Not part of the API: no consumer has a
    /// reason to write a landing (wave-5 final review, L7).
    #[doc(hidden)]
    pub fn __plant_landing_for_tests(&mut self, landing: Landing) {
        self.landing = Some(landing);
    }

    /// The registered vectored handlers in the order a dispatch calls them:
    /// `(handle, handler address)`. A handler removed while a call of it is
    /// in flight is still here, as it is still in the host's list, until
    /// that call returns (and so is it counted by
    /// [`vectored_len`](Self::vectored_len)).
    pub fn vectored_handlers(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.vectored
            .by_seq
            .values()
            .map(|entry| entry.clone().into_pair())
    }

    /// How many vectored handlers are registered.
    pub fn vectored_len(&self) -> usize {
        self.vectored.by_seq.len()
    }

    /// **Test door.** The work the vectored list has done **on this
    /// thread** since the thread started: `(comparisons, entries read)`.
    /// A comparison is one [`Ord::cmp`] of two list positions, counted in
    /// the comparison itself; an entry read is one entry copied out of the
    /// list, counted in its `Clone`, which is the only way out. Both are
    /// counted where they happen rather than derived from a formula, so a
    /// change that makes an operation linear moves them (task H2-C, tests
    /// C1–C3). Per thread, so parallel tests do not see each other's work.
    #[doc(hidden)]
    pub fn __vectored_work_for_tests() -> (u64, u64) {
        VECTORED_WORK.with(|work| (work.comparisons.get(), work.entries_read.get()))
    }
}

/// The first handle `AddVectoredExceptionHandler` hands out. Opaque on
/// Windows too (a pointer into ntdll's list); a distinctive range here so a
/// guest that passes one where an address is expected is caught by name.
const FIRST_VECTORED_HANDLE: u64 = 0x7FFD_2010;

/// The vectored handlers: an ordered map keyed by a signed position, and a
/// map from handle to position (task H2-C, design §3 GU-3).
///
/// # Why this shape
///
/// A registration at the head takes the position one below the lowest
/// ever given (`front`), one at the tail one above the highest (`back`), so
/// both ends are O(log n) where the `Vec` this replaced shifted every entry
/// for a head insert, and removal by handle is O(log n) where it walked the
/// whole list. There is no cap: the host has none up to 1,000,000
/// registrations at either end (outside measurement, design §3), and every
/// registration and every handler call is guest work the run's budget
/// (task H2-E) pays for.
///
/// # A dispatch walks the live list, not a copy
///
/// [`next_after`](Self::next_after) is the one step of a dispatch: the first
/// entry after the position of the handler just called. So a dispatch costs
/// O(log n) per handler actually called, and one whose first handler
/// continues costs O(log n) whatever the length — the `Vec` was cloned in
/// full on every fault. It is also what the host does, measured
/// (`tests/guest_limits_host_oracle.rs`, O-V, 2026-09-24): with A, B and C
/// registered at the tail, a handler A that removes B and registers D at
/// the tail sees C and then D called in the same dispatch, and B not; with
/// D registered at the head instead, D is not called. A position below the
/// cursor is never reached and an entry gone from the map is never read,
/// which is those two answers by construction.
///
/// Two more, measured in fix round 1 of task H2-C. A handler that removes
/// **itself** is followed by the next one (`ABCF`): the cursor need not be
/// in the map. And a handler that removes itself and then raises inside its
/// own call is **called again** by the nested dispatch (`ABabcCF`): the host
/// counts the calls in flight on each entry and unlinks a removed one only
/// when the last returns, so this list does the same (`running`,
/// `removed`, [`VectoredList::end_call`]).
///
/// Fix round 2 measured the corner after that: a handler that removes
/// itself **twice** during its own call gets 1 both times, the second
/// removal unlinks it at once (the nested dispatch that follows does not
/// call it), and when the call returns the host's process ends with
/// `STATUS_STACK_BUFFER_OVERRUN` — every time, **provided nothing touched
/// the heap after the second removal** (2,500 of 2,500, task GATEFLAKE-B,
/// 2026-09-26). The walker still holds the entry that removal freed, and
/// a guest that allocates before the call returns plays a lottery with
/// what the allocation did to that memory: one four-byte block let the
/// process go on to the next handler as if nothing had happened in 91 of
/// 2,500 runs, and a thirty-two-byte one hung it in 19 of 300. This list
/// answers the fail-fast, the one ending of the guest that allocates
/// nothing and the one that names the tear, and the run ends there
/// (`torn`); the oracle (`tests/guest_limits_host_oracle.rs`) pins the
/// first shape in the gate and names both endings of the second.
///
/// **Unmeasured ([I]):** a handler call **abandoned by an unwind** — a
/// nested exception inside the handler handled by a frame outside it, or a
/// handler that leaves through `RtlRestoreContext` — never returns to the
/// host's walker, which has no `__finally` to drop its reference, so on the
/// host that entry most likely stays referenced for good: linked after a
/// later removal, and still called. This list ends the call when the run
/// comes back through `run_vectored` either way, and unlinks such an entry
/// on its removal. Copying the host's leak would be the owner's decision;
/// it is recorded, and measured if a guest ever depends on it.
#[derive(Debug, Clone, Default)]
struct VectoredList {
    /// Position → the registration there.
    by_seq: BTreeMap<Seq, VectoredEntry>,
    /// Handle → its position, for removal.
    by_handle: BTreeMap<u64, Seq>,
    /// The position of the lowest registration ever made at the head (zero
    /// before any); the next one takes one below it.
    front: i64,
    /// The position the next registration at the tail takes.
    back: i64,
    /// Positions removed twice while a call of them was in flight, for
    /// [`VectoredList::end_call`] to report (O-V `double`).
    torn: std::collections::BTreeSet<Seq>,
}

/// A position in [`VectoredList`]. Its `Ord` counts itself (see
/// [`ExceptionState::__vectored_work_for_tests`]).
///
/// An `i64` cannot run out: each position is one guest call to
/// `AddVectoredExceptionHandler`, and 2^63 of them is centuries of calls at
/// any speed this emulator has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seq(i64);

impl Ord for Seq {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        VECTORED_WORK.with(|work| work.comparisons.set(work.comparisons.get() + 1));
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for Seq {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One registration. Not `Copy`: its `Clone` is the only way an entry
/// leaves the list, and it counts itself.
#[derive(Debug)]
struct VectoredEntry {
    handle: u64,
    handler: u64,
    /// How many calls of this handler are in flight: a dispatch raised
    /// inside the handler calls it again (O-V (f)).
    running: u32,
    /// Removed while a call of it was in flight: it stays in the list, and a
    /// nested dispatch still calls it, until the last such call returns —
    /// ntdll's per-entry reference count, measured (O-V (f)).
    removed: bool,
}

impl Clone for VectoredEntry {
    fn clone(&self) -> Self {
        VECTORED_WORK.with(|work| work.entries_read.set(work.entries_read.get() + 1));
        Self {
            handle: self.handle,
            handler: self.handler,
            running: self.running,
            removed: self.removed,
        }
    }
}

impl VectoredEntry {
    fn into_pair(self) -> (u64, u64) {
        (self.handle, self.handler)
    }
}

/// The per-thread counters behind [`ExceptionState::__vectored_work_for_tests`].
struct VectoredWork {
    comparisons: std::cell::Cell<u64>,
    entries_read: std::cell::Cell<u64>,
}

thread_local! {
    static VECTORED_WORK: VectoredWork = const {
        VectoredWork {
            comparisons: std::cell::Cell::new(0),
            entries_read: std::cell::Cell::new(0),
        }
    };
}

impl VectoredList {
    /// Register at the head (`first`) or the tail.
    fn add(&mut self, first: bool, handle: u64, handler: u64) {
        let seq = if first {
            self.front -= 1;
            Seq(self.front)
        } else {
            let seq = Seq(self.back);
            self.back += 1;
            seq
        };
        self.by_seq.insert(
            seq,
            VectoredEntry {
                handle,
                handler,
                running: 0,
                removed: false,
            },
        );
        self.by_handle.insert(handle, seq);
    }

    /// Unregister `handle`; `false` when nothing is registered under it.
    ///
    /// A handler with a call in flight (it is removing itself, or a handler
    /// of a nested dispatch is removing it) is not unlinked yet: it is
    /// marked, a nested dispatch still calls it, and [`end_call`](Self::end_call)
    /// unlinks it when the last call returns. That is the host's answer
    /// (O-V (f)): a handler that removes itself and then raises is called
    /// again by the nested dispatch.
    ///
    /// A **second** removal of such a handler, while the call is still in
    /// flight, is measured too (O-V `double`, fix round 2): the host answers
    /// 1 again and unlinks it at once — the nested dispatch that follows
    /// does not call it — and when the call returns, the host's process
    /// ends with `STATUS_STACK_BUFFER_OVERRUN` (a fail-fast on the list
    /// entry it had already freed), every time when nothing allocates in
    /// between and in about 24 runs of 25 when something does (task
    /// GATEFLAKE-B, 2026-09-26). So the second removal answers `true` and
    /// unlinks, and the position is remembered in `torn` for
    /// [`end_call`](Self::end_call) to report as the fail-fast.
    fn remove(&mut self, handle: u64) -> bool {
        let Some(&seq) = self.by_handle.get(&handle) else {
            return false;
        };
        let Some(entry) = self.by_seq.get_mut(&seq) else {
            self.by_handle.remove(&handle);
            return false;
        };
        if entry.removed {
            // The second removal while running: unlinked now, torn when
            // the call in flight returns.
            self.by_seq.remove(&seq);
            self.by_handle.remove(&handle);
            self.torn.insert(seq);
        } else if entry.running > 0 {
            // The handle stays findable while the entry is linked, as the
            // host's list entry is: a second removal finds it.
            entry.removed = true;
        } else {
            self.by_seq.remove(&seq);
            self.by_handle.remove(&handle);
        }
        true
    }

    /// A dispatch is about to call the handler at `at`.
    fn begin_call(&mut self, at: Seq) {
        if let Some(entry) = self.by_seq.get_mut(&at) {
            entry.running += 1;
        }
    }

    /// The call of the handler at `at` returned (or the run ended inside
    /// it): unlink it if it was removed meanwhile and no other call of it is
    /// in flight. `Err` names the case the host does not survive: the entry
    /// was removed twice during the call (see [`remove`](Self::remove)).
    fn end_call(&mut self, at: Seq) -> std::result::Result<(), ()> {
        if self.torn.remove(&at) {
            return Err(());
        }
        if let Some(entry) = self.by_seq.get_mut(&at) {
            entry.running = entry.running.saturating_sub(1);
            if entry.running == 0 && entry.removed {
                let handle = entry.handle;
                self.by_seq.remove(&at);
                self.by_handle.remove(&handle);
            }
        }
        Ok(())
    }

    /// The registration a dispatch calls after the one at `cursor` (the
    /// first, for `None`), with its position: the list as it is **now**,
    /// so a handler removed since is skipped (unless a call of it is still
    /// in flight, see [`remove`](Self::remove)) and one added at the tail is
    /// reached. The cursor need not be in the list any more: a handler that
    /// removed itself is followed by the next one (O-V (e)).
    fn next_after(&self, cursor: Option<Seq>) -> Option<(Seq, u64)> {
        let next = match cursor {
            None => self.by_seq.iter().next(),
            Some(at) => self
                .by_seq
                .range((std::ops::Bound::Excluded(at), std::ops::Bound::Unbounded))
                .next(),
        };
        next.map(|(seq, entry)| (*seq, entry.clone().handler))
    }
}

impl ExceptionState {
    /// Register `handler` at the head (`first`) or the tail of the list, as
    /// `AddVectoredExceptionHandler` does, and hand back its handle.
    pub fn add_vectored(&mut self, first: bool, handler: u64) -> u64 {
        let handle = FIRST_VECTORED_HANDLE + self.next_handle * 0x10;
        self.next_handle += 1;
        self.vectored.add(first, handle, handler);
        handle
    }

    /// Remove the handler `handle` names; `false` when none does.
    pub fn remove_vectored(&mut self, handle: u64) -> bool {
        self.vectored.remove(handle)
    }
}

// ---------------------------------------------------------------------------
// The engine's Err as a record
// ---------------------------------------------------------------------------

/// Translate the engine's error into the record the host would have built
/// for the same instruction — or `None` when the error is not a guest
/// exception at all (an unsupported instruction is a gap in this emulator,
/// a failing shim is this layer's, and both stay the run's error).
///
/// `fault_site` is the address of the instruction the engine was executing
/// — the last `on_code` address — and `rip` the engine's instruction
/// pointer as the error left it (on the instruction for a refused access, a
/// decode-time or a fetch fault; possibly past it for the others). Every row is measured
/// except the `#UD` of `syscall` outside 64-bit mode
/// (`STATUS_ILLEGAL_INSTRUCTION`), which is the SDM's until a 32-bit case
/// measures it. `#OF` (`into` with OF set, 32-bit only) was measured
/// 2026-12-10 (`int_vector_host_oracle.rs`): `STATUS_INTEGER_OVERFLOW`,
/// no parameters, the address on the `into`, and the context's PC on the
/// next instruction, which the dispatcher sets.
pub fn record_for_fault(
    error: &EmulatorError,
    fault_site: u64,
    rip: u64,
) -> Option<ExceptionRecord> {
    match error {
        EmulatorError::UnmappedMemory {
            address,
            kind: AccessKind::Fetch,
            ..
        }
        | EmulatorError::PermissionDenied {
            address,
            kind: AccessKind::Fetch,
            ..
        } => {
            // The fetch faulted at `rip` itself: the kernel reports the
            // address the fetch was of, which is the instruction pointer
            // for an unmapped or non-executable target (measured on a
            // `call` into an uncommitted page and into a `PAGE_READWRITE`
            // one).
            let mut record = ExceptionRecord::new(STATUS_ACCESS_VIOLATION, 0, rip);
            record.information = vec![EXCEPTION_EXECUTE_FAULT, *address];
            Some(record)
        }
        EmulatorError::UnmappedMemory { address, kind, .. }
        | EmulatorError::PermissionDenied { address, kind, .. } => {
            let mut record = ExceptionRecord::new(STATUS_ACCESS_VIOLATION, 0, fault_site);
            let what = match kind {
                AccessKind::Write => EXCEPTION_WRITE_FAULT,
                AccessKind::Read | AccessKind::Fetch => EXCEPTION_READ_FAULT,
            };
            record.information = vec![what, *address];
            Some(record)
        }
        EmulatorError::InvalidInstruction(address) => Some(ExceptionRecord::new(
            STATUS_ILLEGAL_INSTRUCTION,
            0,
            *address,
        )),
        EmulatorError::InvalidOpcode => Some(ExceptionRecord::new(
            STATUS_ILLEGAL_INSTRUCTION,
            0,
            fault_site,
        )),
        EmulatorError::DivisionByZero => Some(ExceptionRecord::new(
            STATUS_INTEGER_DIVIDE_BY_ZERO,
            0,
            fault_site,
        )),
        EmulatorError::FaultsInUserMode(what) => {
            // The engine names the mnemonic and the fault class in the
            // string, and the class is what picks the status — but only for
            // the classes the host was measured on. `I/O privilege level`
            // is `cli`, `sti`, `in`, `out` and their string forms; `outside
            // an interrupt handler` is `iret`; both `#GP`s the kernel
            // reports as `STATUS_PRIVILEGED_INSTRUCTION` (measured on `cli`
            // and `in`). A `#UD` is `STATUS_ILLEGAL_INSTRUCTION` (the
            // engine's only one is `syscall` outside 64-bit mode). `#OF` is
            // `into`, 32-bit mode only, `STATUS_INTEGER_OVERFLOW` per the
            // SDM. The other `#GP`s the engine raises — a misaligned
            // `movaps`, an `xrstor` of a bad image, `xgetbv` of a bad index —
            // are ones the kernel reports as an access violation or
            // otherwise, and stay the run's error until measured rather
            // than guessed.
            let code = if what.contains("(#OF trap)") {
                STATUS_INTEGER_OVERFLOW
            } else if what.contains("(#GP: I/O privilege level)")
                || what.contains("outside an interrupt handler (#GP)")
            {
                STATUS_PRIVILEGED_INSTRUCTION
            } else if what.contains("(#UD)") {
                STATUS_ILLEGAL_INSTRUCTION
            } else {
                return None;
            };
            Some(ExceptionRecord::new(code, 0, fault_site))
        }
        _ => None,
    }
}

/// The record of a pending x87 exception (`#MF`), at the waiting instruction
/// that met it. The engine's error does not say which exception is pending, so
/// the code comes from the status word, in the kernel's order: invalid first
/// (a stack fault has its own code), then divide by zero, denormal (reported
/// as an invalid operation), overflow, underflow, inexact. Measured on every
/// status and mask, x64 and x86, 2026-12-04.
fn x87_record(
    error: &EmulatorError,
    fault_site: u64,
    fpu: &remu64::cpu::FpuState,
) -> Option<ExceptionRecord> {
    let EmulatorError::FaultsInUserMode(what) = error else {
        return None;
    };
    if !what.contains("(#MF)") {
        return None;
    }
    let pending = fpu.status_word & !fpu.control_word & 0x3f;
    let code = if pending & 0x01 != 0 && fpu.status_word & 0x40 != 0 {
        STATUS_FLOAT_STACK_CHECK
    } else if pending & 0x01 != 0 {
        STATUS_FLOAT_INVALID_OPERATION
    } else if pending & 0x04 != 0 {
        STATUS_FLOAT_DIVIDE_BY_ZERO
    } else if pending & 0x02 != 0 {
        STATUS_FLOAT_INVALID_OPERATION
    } else if pending & 0x08 != 0 {
        STATUS_FLOAT_OVERFLOW
    } else if pending & 0x10 != 0 {
        STATUS_FLOAT_UNDERFLOW
    } else if pending & 0x20 != 0 {
        STATUS_FLOAT_INEXACT_RESULT
    } else {
        return None;
    };
    let mut record = ExceptionRecord::new(code, 0, fault_site);
    record.information = vec![0];
    Some(record)
}

// ---------------------------------------------------------------------------
// The dispatcher
// ---------------------------------------------------------------------------

// Both frame preparation and execution forward an actual resource refusal.
// Only non-budget errors may be decorated with a nested caller's context.
fn contextualize_nested_error(
    error: EmulatorError,
    context: impl FnOnce(EmulatorError) -> EmulatorError,
) -> EmulatorError {
    match error {
        error @ EmulatorError::BudgetExhausted { .. } => error,
        other => context(other),
    }
}

fn nested_frame_write_error(
    purpose: &str,
    slot: &str,
    address: u64,
    error: EmulatorError,
) -> EmulatorError {
    contextualize_nested_error(error, |error| {
        EmulatorError::HookError(format!(
            "calling {purpose}: the {slot} slot at {address:#x} cannot be written ({error}); the guest stack is exhausted"
        ))
    })
}

pub(super) fn prepare_win32_nested_frame(
    engine: &mut GuestEngine,
    rsp_before: u64,
    sentinel: u32,
    args: &[u64],
    purpose: &str,
) -> Result<u64> {
    for (index, &value) in args.iter().enumerate().rev() {
        if u32::try_from(value).is_err() {
            return Err(EmulatorError::HookError(format!(
                "calling {purpose}: argument {index} ({value:#x}) does not fit in a 32-bit slot"
            )));
        }
    }
    let top = rsp_before & !0xf;
    let args_bytes = args.len().checked_mul(4).ok_or_else(|| {
        EmulatorError::HookError(format!("calling {purpose}: argument byte count overflow"))
    })?;
    let first_arg = top.checked_sub(args_bytes as u64).ok_or_else(|| {
        EmulatorError::HookError(format!(
            "no room below esp {rsp_before:#x} for the call frame of {purpose}"
        ))
    })?;
    let esp = first_arg.checked_sub(4).ok_or_else(|| {
        EmulatorError::HookError(format!(
            "no room below esp {rsp_before:#x} for the return address of {purpose}"
        ))
    })?;
    let len = args_bytes.checked_add(4).ok_or_else(|| {
        EmulatorError::HookError(format!("calling {purpose}: frame byte count overflow"))
    })?;

    // Keep common handler calls on the stack. Larger explicit host argument
    // lists are validated and allocated before touching guest memory.
    let mut inline = [0; 36];
    let mut heap = Vec::new();
    let frame = if len <= inline.len() {
        &mut inline[..len]
    } else {
        heap.try_reserve_exact(len).map_err(|error| {
            EmulatorError::HookError(format!(
                "calling {purpose}: cannot stage a {len}-byte guest frame ({error})"
            ))
        })?;
        heap.resize(len, 0);
        &mut heap[..]
    };
    frame[..4].copy_from_slice(&sentinel.to_le_bytes());
    for (slot, &value) in frame[4..].as_chunks_mut::<4>().0.iter_mut().zip(args) {
        *slot = (value as u32).to_le_bytes();
    }
    engine.memory.write_atomic(esp, frame).map_err(|error| {
        let address = match &error {
            EmulatorError::UnmappedMemory { address, .. }
            | EmulatorError::PermissionDenied { address, .. }
                if (*address >= esp && *address < top) =>
            {
                *address & !3
            }
            _ => esp,
        };
        let slot = if address == esp {
            "return-address"
        } else {
            "argument"
        };
        nested_frame_write_error(purpose, slot, address, error)
    })?;
    Ok(esp)
}

/// What a nested guest call ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallOutcome {
    /// The engine reached this call's return sentinel: the value in EAX or RAX.
    Returned(u64),
    /// An unwind inside the call landed in a frame above it: the context to
    /// continue in, for the owner of that frame.
    Landed(Box<GuestContext>),
}

/// How a run the environment owns ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEnd {
    /// Execution reached the run's `until` address.
    Reached,
    /// A hook stopped the run (the zero-page filler's `Stop`, say) with
    /// nothing for the dispatcher to do.
    Stopped,
}

/// The hooks a run of the engine is given: the environment for the
/// trampolines and the interrupts, everything else delegated to `rest`. The
/// same composition serves the outermost run and every nested guest call,
/// which is what makes a handler run under the rules of guest code.
pub(crate) struct GuestRun<'a> {
    pub(crate) environment: &'a mut WindowsEnvironment,
    pub(crate) rest: &'a mut GuestHooks<'a>,
    /// The address and length of the last instruction `on_code` saw: the
    /// site of an execute-time fault, whose error leaves `Rip` past it.
    pub(crate) last_instruction: Option<(u64, usize)>,
}

impl HookManager<CowMemory<VmMemory>> for GuestRun<'_> {
    fn on_pre_code(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
    ) -> Result<remu64::HookAction> {
        self.rest.on_pre_code(engine, address)
    }

    fn on_code(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        size: usize,
    ) -> Result<remu64::HookAction> {
        #[cfg(feature = "emulate")]
        if self.environment.enters_system(engine, address)? {
            return Ok(remu64::HookAction::Stop);
        }
        self.last_instruction = Some((address, size));
        self.rest.on_code(engine, address, size)
    }

    fn on_rep_iteration(
        &mut self,
        engine: &GuestEngine,
        address: u64,
    ) -> Result<remu64::HookAction> {
        self.rest.on_rep_iteration(engine, address)
    }

    fn on_rep_retired(&mut self, engine: &GuestEngine, address: u64) {
        self.rest.on_rep_retired(engine, address);
    }

    fn on_fetch(&mut self, engine: &mut GuestEngine, address: u64, size: usize) -> Result<()> {
        self.rest.on_fetch(engine, address, size)
    }

    fn on_mem_read(&mut self, engine: &mut GuestEngine, address: u64, size: usize) -> Result<()> {
        self.rest.on_mem_read(engine, address, size)
    }

    fn on_mem_post_read(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        data: &[u8],
    ) -> Result<()> {
        self.rest.on_mem_post_read(engine, address, data)
    }

    fn on_mem_write(&mut self, engine: &mut GuestEngine, address: u64, data: &[u8]) -> Result<()> {
        self.rest.on_mem_write(engine, address, data)
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut GuestEngine,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<remu64::FaultOutcome> {
        self.rest.on_mem_fault(engine, kind, address, size)
    }

    fn on_prot_fault(
        &mut self,
        engine: &mut GuestEngine,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<remu64::FaultOutcome> {
        self.rest.on_prot_fault(engine, kind, address, size)
    }

    fn on_interrupt(&mut self, engine: &mut GuestEngine, intno: u64, size: usize) -> Result<()> {
        self.environment
            .on_interrupt_inner(engine, intno, size, self.rest)
    }

    fn on_port_in(
        &mut self,
        engine: &mut GuestEngine,
        port: u16,
        size: usize,
    ) -> Result<remu64::PortInOutcome> {
        self.rest.on_port_in(engine, port, size)
    }

    fn on_port_out(
        &mut self,
        engine: &mut GuestEngine,
        port: u16,
        size: usize,
        value: u64,
    ) -> Result<remu64::FaultOutcome> {
        self.rest.on_port_out(engine, port, size, value)
    }

    fn on_cpuid(
        &mut self,
        engine: &mut GuestEngine,
        leaf: u32,
        subleaf: u32,
    ) -> Result<remu64::CpuidOutcome> {
        self.rest.on_cpuid(engine, leaf, subleaf)
    }

    fn on_rdtsc(
        &mut self,
        engine: &mut GuestEngine,
        kind: remu64::TscRead,
    ) -> Result<remu64::TscOutcome> {
        self.rest.on_rdtsc(engine, kind)
    }

    fn on_descriptor_table_read(
        &mut self,
        engine: &mut GuestEngine,
        table: remu64::DescriptorTable,
    ) -> Result<remu64::DescriptorTableOutcome> {
        self.rest.on_descriptor_table_read(engine, table)
    }

    fn on_system_register_read(
        &mut self,
        engine: &mut GuestEngine,
        reg: remu64::SystemRegister,
    ) -> Result<remu64::SystemRegisterOutcome> {
        self.rest.on_system_register_read(engine, reg)
    }

    fn on_xgetbv(&mut self, engine: &mut GuestEngine, xcr: u32) -> Result<remu64::XcrOutcome> {
        self.rest.on_xgetbv(engine, xcr)
    }

    fn on_invalid(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        size: usize,
    ) -> Result<remu64::FaultOutcome> {
        self.rest.on_invalid(engine, address, size)
    }
}

/// A hook manager that does nothing, for the environment's entry points
/// that have no run to carry hooks for.
pub(crate) struct NoRest;

impl HookManager<CowMemory<VmMemory>> for NoRest {}

/// The exception a run's error is, for the error's owner: the run's typed
/// failure when nothing handled a guest exception, or the engine's error as
/// it was.
#[derive(Debug)]
#[non_exhaustive]
pub enum RunError {
    /// A declared import reached without a model.
    NoModel(super::NoModel),
    /// A guest exception nothing handled.
    Unhandled(Box<UnhandledException>),
    /// An unhandled exception whose frames carry additional provenance.
    UnhandledWithFrameEvidence(Box<DetailedUnhandledException>),
    /// The engine's error, not a guest exception.
    Engine(EmulatorError),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::NoModel(record) => record.fmt(f),
            RunError::Unhandled(unhandled) => unhandled.fmt(f),
            RunError::UnhandledWithFrameEvidence(report) => report.fmt(f),
            RunError::Engine(error) => {
                f.write_str(&super::probe_assist::source_error_message(error))
            }
        }
    }
}

impl std::error::Error for RunError {}

impl From<EmulatorError> for RunError {
    fn from(error: EmulatorError) -> Self {
        RunError::Engine(error)
    }
}

/// A stack allocator over the guest's stack pointer: each block is placed
/// below the last, aligned, and the engine's `RSP` moved down to it.
struct GuestStack {
    rsp: u64,
}

impl GuestStack {
    fn below(engine: &GuestEngine) -> Result<Self> {
        Ok(GuestStack {
            rsp: engine.try_reg_read(Register::RSP)?,
        })
    }

    fn push(&mut self, size: u64, what: &str) -> Result<u64> {
        let block = self
            .rsp
            .checked_sub(size)
            .map(|address| address & !0xf)
            .ok_or_else(|| {
                EmulatorError::HookError(format!(
                    "no room below rsp {:#x} for the {what} ({size:#x} bytes) the dispatcher writes; the stack pointer is not an address",
                    self.rsp
                ))
            })?;
        self.rsp = block;
        Ok(block)
    }

    fn apply(&self, engine: &mut GuestEngine) -> Result<()> {
        engine.try_reg_write(Register::RSP, self.rsp)
    }
}

/// Where a chain record may lie — see `WindowsEnvironment::stack_bounds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackBounds {
    /// `[NtTib.StackLimit, NtTib.StackBase)` as the TEB carries them, or
    /// `None` when either is zero or they are not ordered (a synthetic TEB).
    pub teb: Option<(u64, u64)>,
    /// The layout's stack band, `[base, top)`.
    pub band: (u64, u64),
}

impl StackBounds {
    /// Whether an `EXCEPTION_REGISTRATION_RECORD` at `frame` lies, with its
    /// two words, inside either range.
    pub fn holds(&self, frame: u64) -> bool {
        let Some(end) = frame.checked_add(EXCEPTION_REGISTRATION_RECORD_SIZE) else {
            return false;
        };
        let inside = |(low, high): (u64, u64)| frame >= low && end <= high;
        inside(self.band) || self.teb.is_some_and(inside)
    }
}

impl fmt::Display for StackBounds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the layout's stack band {:#x}..{:#x}",
            self.band.0, self.band.1
        )?;
        match self.teb {
            Some((limit, base)) => write!(
                f,
                " and the TEB's NtTib.StackLimit..StackBase {limit:#x}..{base:#x}"
            ),
            None => write!(
                f,
                " (the TEB's NtTib.StackBase/StackLimit are unset, as a synthetic TEB leaves them)"
            ),
        }
    }
}

/// Where a dispatch put the guest's structures — see
/// [`WindowsEnvironment::push_structures`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Structures {
    context_at: u64,
    record_at: u64,
    pointers_at: u64,
    dispatcher_at: u64,
}

/// One `EXCEPTION_REGISTRATION_RECORD` a [`ChainWalk`] handed out: its
/// address, its `Next`, its `Handler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChainRecord {
    frame: u64,
    next: u64,
    handler: u64,
}

/// The handler of the record the 32-bit dispatch puts at the head of the chain
/// while it calls a handler, as Windows does. The C++ runtime links that record
/// again before a `catch` block. Both walks pass over it.
const DISPATCHER_HANDLER: u32 = nested_sentinel_32(0) as u32;

/// The walk over the `FS:[0]` chain both the 32-bit dispatch and
/// `RtlUnwind` make: from the chain head to [`EXCEPTION_CHAIN_END`], every
/// record checked against the thread's stack bounds and alignment, against
/// the records already visited (a cycle), and against
/// [`MAX_CHAIN_RECORDS`]. Owns that bookkeeping so the two walks cannot
/// drift apart in what they refuse; the callers own what they do with each
/// record. Every refusal is a `HookError` prefixed `dispatching {record}`
/// — `RtlUnwind` wraps it in its own name.
struct ChainWalk {
    bounds: StackBounds,
    visited: std::collections::BTreeSet<u64>,
    /// The record [`next_record`](Self::next_record) hands out next, or the
    /// chain's end.
    frame: u64,
    /// How many records have been handed out.
    walked: usize,
}

impl ChainWalk {
    /// Start at `FS:[0]`.
    fn start(
        environment: &WindowsEnvironment,
        engine: &GuestEngine,
        record: &ExceptionRecord,
    ) -> Result<Self> {
        let mut walk = ChainWalk {
            bounds: environment.stack_bounds(engine, record)?,
            visited: std::collections::BTreeSet::new(),
            frame: read_chain_head(engine, environment.state.teb, record)?,
            walked: 0,
        };
        walk.pass_dispatcher(engine);
        Ok(walk)
    }

    /// Go past the dispatcher's own records.
    fn pass_dispatcher(&mut self, engine: &GuestEngine) {
        let word = |at| engine.memory.read_u32(at).ok();
        while self.bounds.holds(self.frame)
            && word(self.frame + 4) == Some(DISPATCHER_HANDLER)
            && self.visited.insert(self.frame)
        {
            self.frame = word(self.frame).map_or(EXCEPTION_CHAIN_END, u64::from);
        }
    }

    /// The record the next call hands out — [`EXCEPTION_CHAIN_END`] at the
    /// end — for a caller that stops at a frame of its own choosing.
    fn frame(&self) -> u64 {
        self.frame
    }

    /// How many records have been handed out so far.
    fn walked(&self) -> usize {
        self.walked
    }

    /// The next record — checked, read — or `None` at the chain's end.
    fn next_record(
        &mut self,
        engine: &GuestEngine,
        record: &ExceptionRecord,
    ) -> Result<Option<ChainRecord>> {
        let frame = self.frame;
        if frame == EXCEPTION_CHAIN_END {
            return Ok(None);
        }
        self.refuse_bad_record(record, frame)?;
        if !self.visited.insert(frame) {
            return Err(EmulatorError::HookError(format!(
                "dispatching {record}: the FS:[0] chain cycles — the EXCEPTION_REGISTRATION_RECORD at {frame:#x} is reached again after {} record(s); the host's dispatcher would walk it forever",
                self.walked
            )));
        }
        if self.walked >= MAX_CHAIN_RECORDS {
            return Err(EmulatorError::HookError(format!(
                "dispatching {record}: the FS:[0] chain runs to {MAX_CHAIN_RECORDS} records without reaching its end; the EXCEPTION_REGISTRATION_RECORD at {frame:#x} is the next, and no thread registers that many handlers"
            )));
        }
        let (next, handler) = read_registration(engine, frame, self.walked, record)?;
        self.walked += 1;
        self.frame = next;
        self.pass_dispatcher(engine);
        Ok(Some(ChainRecord {
            frame,
            next,
            handler,
        }))
    }

    /// The checks the host's x86 dispatcher makes on each record before
    /// calling its handler: inside the thread's stack with room for its two
    /// words, four-byte aligned. Anything else is a refusal by name here.
    /// What the host does with such a record is inferred from `ntdll`'s
    /// source, not measured: `RtlDispatchException` marks the record
    /// `EXCEPTION_STACK_INVALID` and stops the walk, the fault going
    /// second-chance under its own code; `RtlUnwind` raises
    /// `STATUS_BAD_STACK`. What **was** measured (2026-09-18,
    /// `tests/seh32_host_oracle.rs` case (i), a record in `.data`): the
    /// host calls the vectored handler first with the record's flags still
    /// `0`, never calls the off-stack record's handler nor any handler
    /// behind it, and the process ends with the fault's own code.
    fn refuse_bad_record(&self, record: &ExceptionRecord, frame: u64) -> Result<()> {
        let walked = self.walked;
        let bounds = &self.bounds;
        if !bounds.holds(frame) {
            return Err(EmulatorError::HookError(format!(
                "dispatching {record}: the EXCEPTION_REGISTRATION_RECORD at {frame:#x} (record {walked} of the FS:[0] chain) lies outside the thread's stack — {bounds}; the host's dispatcher marks such a record EXCEPTION_STACK_INVALID and lets the fault go second-chance, and its RtlUnwind raises STATUS_BAD_STACK (inferred from ntdll; measured only that the handler is never called and the process dies)"
            )));
        }
        if frame & 0x3 != 0 {
            return Err(EmulatorError::HookError(format!(
                "dispatching {record}: the EXCEPTION_REGISTRATION_RECORD at {frame:#x} (record {walked} of the FS:[0] chain) is not four-byte aligned; the host's dispatcher marks such a record EXCEPTION_STACK_INVALID and lets the fault go second-chance, and its RtlUnwind raises STATUS_BAD_STACK (inferred from ntdll, not measured)"
            )));
        }
        Ok(())
    }
}

impl WindowsEnvironment {
    /// Whether this guest is 32-bit: the `FS:[0]` chain, four-byte records
    /// and the x86 `CONTEXT` throughout the dispatcher.
    pub(super) fn is_x86(&self) -> bool {
        self.layout.architecture() == ProcessArchitecture::X86
    }

    /// The engine's registers as the context at a fault, at the guest's
    /// width.
    pub(super) fn capture(&self, engine: &GuestEngine) -> Result<ThreadContext> {
        if self.is_x86() {
            context::capture_x86(engine)
        } else {
            context::capture(engine)
        }
    }

    /// The `ContextFlags` a hardware exception's handler sees on this
    /// guest: measured per architecture (`0x10005f` on x64, `0x1007f` on
    /// x86).
    pub(super) fn hardware_exception_context_flags(&self) -> u32 {
        if self.is_x86() {
            EXCEPTION_CONTEXT32_FLAGS
        } else {
            HARDWARE_EXCEPTION_CONTEXT_FLAGS
        }
    }

    /// `CONTEXT_FULL` at the guest's width: the flags a landing context
    /// built from the engine's own registers carries, so [`apply_context`](Self::apply_context)
    /// loads every set it holds.
    fn full_context_flags(&self) -> u32 {
        if self.is_x86() {
            CAPTURED_CONTEXT32_FLAGS | context::CONTEXT32_EXTENDED
        } else {
            context::CONTEXT_FULL
        }
    }

    /// Read the `CONTEXT` at `at`, at the guest's width.
    fn read_context(&self, engine: &GuestEngine, at: u64) -> Result<GuestContext> {
        if self.is_x86() {
            context::read_x86(&engine.memory, at)
        } else {
            context::read(&engine.memory, at)
        }
    }

    /// Load `context` into the engine, at the guest's width.
    fn apply_context(&self, engine: &mut GuestEngine, context: &GuestContext) -> Result<()> {
        if self.is_x86() {
            context::apply_x86(engine, context)
        } else {
            context::apply(engine, context)
        }
    }

    /// Whether `address` is a sentinel a run of this guest ends at.
    fn is_run_sentinel(&self, address: u64) -> bool {
        if self.is_x86() {
            is_sentinel_32(address)
        } else {
            is_sentinel(address)
        }
    }

    /// Where an `EXCEPTION_REGISTRATION_RECORD` may lie: the thread's stack
    /// as its TEB describes it — `[NtTib.StackLimit, NtTib.StackBase)`, which
    /// a dumped thread's TEB carries and a synthetic one leaves zero
    /// (`PeProcess::teb_is_synthetic`) — **and** the layout's stack band,
    /// which is the stack every run of this executor puts `esp` on
    /// (`FunctionExecutor::new`), whatever the TEB says. Both, not either:
    /// a 32-bit process out of a dump has a real TEB naming the dumped
    /// stack, where the chain head `FS:[0]` already points, while every
    /// record the run pushes lands on the band — the first draft accepted
    /// the TEB's range alone when it was set, and refused every record a
    /// dumped process pushed (review H1; `win32_join_oracle.rs` cell 2 is
    /// the case).
    fn stack_bounds(&self, engine: &GuestEngine, record: &ExceptionRecord) -> Result<StackBounds> {
        let layout = self.state.teb_layout;
        let teb = self.state.teb;
        let read = |what: &str, at: u64| {
            teb::read_pointer(engine, &layout, at).map_err(|error| {
                EmulatorError::HookError(format!(
                    "dispatching {record}: NtTib.{what} at {at:#x} in the TEB at {teb:#x} cannot be read, so the FS:[0] chain cannot be bounded: {error}"
                ))
            })
        };
        let base = read("StackBase", layout.stack_base(teb))?;
        let limit = read("StackLimit", layout.stack_limit(teb))?;
        let teb_range = (base != 0 && limit != 0 && limit < base).then_some((limit, base));
        let band = self.state.stack(&self.layout);
        Ok(StackBounds {
            teb: teb_range,
            band,
        })
    }

    /// Deliver `record` to the guest's handlers, with `context` as the
    /// context at the fault. See the module docs for the order: the
    /// vectored handlers, the frame walk with each frame's language handler,
    /// the unhandled-exception filter, then [`Dispatch::Unhandled`]. On
    /// `Continued` and `Unwound` the engine holds the state to continue
    /// from; on `Unhandled` it holds whatever the last handler left.
    ///
    /// `rest` carries the run's other hooks for the guest calls this makes;
    /// [`crate::ExecutionController`] passes its own, and a caller with
    /// none passes a hook manager that does nothing.
    pub fn dispatch_exception(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        record: ExceptionRecord,
        context: ThreadContext,
    ) -> Result<Dispatch> {
        self.dispatch_exception_detailed(engine, rest, record, context)
            .map(DetailedDispatch::into_legacy)
    }

    /// Dispatch as [`Self::dispatch_exception`], retaining typed per-frame evidence.
    /// Use this entry point when interpreting establisher values in an unhandled walk.
    pub fn dispatch_exception_detailed(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        record: ExceptionRecord,
        context: ThreadContext,
    ) -> Result<DetailedDispatch> {
        self.dispatch(
            engine,
            rest,
            record,
            context,
            HARDWARE_EXCEPTION_CONTEXT_FLAGS,
        )
        .map_err(super::probe_assist::public_error)
    }

    /// [`dispatch_exception`](Self::dispatch_exception) with the
    /// `ContextFlags` the handlers are to see, which differ between a
    /// hardware exception and a raised one (measured; see the constants).
    ///
    /// **Every entry is counted, and the count is on the host's own
    /// recursion** (task H1, G-S1). A dispatch re-enters this function in
    /// two ways: a handler's guest run faults (one guest-call depth deeper,
    /// which [`MAX_GUEST_CALL_DEPTH`] already bounds), and a frame handler
    /// or the unhandled filter continues an `EXCEPTION_NONCONTINUABLE`
    /// record, which [`continue_or_refuse`](Self::continue_or_refuse)
    /// answers by dispatching `STATUS_NONCONTINUABLE_EXCEPTION` from here —
    /// *after* the handler's guest call has returned, so the guest-call
    /// depth is back where it was and nothing else counted it. A handler
    /// that continues everything made that an unbounded host recursion and
    /// a stack overflow no caller can catch; it is now refused by name at
    /// [`MAX_DISPATCH_NESTING`].
    fn dispatch(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        record: ExceptionRecord,
        context: ThreadContext,
        context_flags: u32,
    ) -> Result<DetailedDispatch> {
        if let Some(work) = &self.state.run_records.work {
            work.api_step.set(work.step.get());
            work.raised_step.set(work.step.get());
        }
        let nesting = self.state.exceptions.dispatch_nesting;
        if nesting >= MAX_DISPATCH_NESTING {
            return Err(EmulatorError::HookError(format!(
                "exception dispatch is nested MAX_DISPATCH_NESTING ({MAX_DISPATCH_NESTING}) deep and {record} would be the next: the handlers keep continuing a noncontinuable exception (each continue is answered with STATUS_NONCONTINUABLE_EXCEPTION, which they continue too) or keep faulting. Windows raises each STATUS_NONCONTINUABLE_EXCEPTION from inside its dispatcher, so there the guest's own stack grows with every nested raise until the thread's stack is exhausted (not measured here); this dispatcher re-dispatches in the first exception's context, so the guest stack does not grow, and the chain is refused here instead of exhausting the host's stack"
            )));
        }
        let mut nesting_guard =
            ExceptionCounterGuard::enter(self, ExceptionCounter::DispatchNesting);
        #[cfg(test)]
        tests::panic_at_counter_scope(tests::CounterPanicPoint::Dispatch);
        nesting_guard.environment().dispatch_at_this_nesting(
            engine,
            rest,
            record,
            context,
            context_flags,
        )
    }

    /// [`dispatch`](Self::dispatch)'s body, one nesting level in.
    fn dispatch_at_this_nesting(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        mut record: ExceptionRecord,
        context: ThreadContext,
        context_flags: u32,
    ) -> Result<DetailedDispatch> {
        if self.is_x86() {
            return self.dispatch_x86(engine, rest, record, context, context_flags);
        }

        // 1. The guest's structures, 2. the vectored handlers.
        let structures = self.push_structures(engine, &record, &context, context_flags)?;
        if let Some(outcome) = self.run_vectored(
            engine,
            rest,
            &record,
            structures.pointers_at,
            structures.context_at,
        )? {
            return Ok(outcome);
        }

        // 3. The frame walk.
        let mut frames = Vec::new();
        let mut current = context.clone();
        let frame_context_at = {
            let mut stack = GuestStack::below(engine)?;
            let at = stack.push(CONTEXT_SIZE, "virtual-unwind working CONTEXT")?;
            stack.apply(engine)?;
            at
        };
        let ending;
        let mut nested_boundary = None;
        let mut bridges = BridgeWalk::new(self.state.exceptions.depth);
        let mut owner_depth = self.state.exceptions.depth;
        loop {
            let pc = current.rip;
            if is_sentinel(pc) {
                if let Some(bridge) = self.state.exceptions.walk_bridge(pc, &mut bridges)? {
                    current = bridge.context.clone();
                    owner_depth = bridge.owner_depth;
                    nested_boundary = Some(bridge.frame);
                    record = ExceptionRecord::read(&engine.memory, structures.record_at)?;
                    record.flags |= EXCEPTION_NESTED_CALL;
                    engine
                        .memory
                        .write_u32(structures.record_at + 4, record.flags)?;
                    continue;
                }
                ending = format!(
                    "the walk reached the run's return sentinel {pc:#x}, where the thread's stack ends here"
                );
                break;
            }
            if frames.len() == MAX_UNWIND_FRAMES {
                ending = format!(
                    "the walk stopped at {MAX_UNWIND_FRAMES} frames without reaching the run's return sentinel"
                );
                break;
            }
            // A module whose table cannot be read — a `MiniDumpNormal` dump
            // captures no header pages — ends the walk with that reason: the
            // fault stays the fault, reported unhandled with the frames
            // walked to here, rather than being replaced by the lookup's
            // error (the `RtlLookupFunctionEntry` shim refuses the same
            // case by name, because there a guest asked and `NULL` would
            // be an answer; here nothing asked).
            let found = match find_function_entry(engine, &mut self.state, pc) {
                Ok(found) => found,
                Err(error) => {
                    ending = format!(
                        "frame {} at pc {pc:#x} could not be looked up, so the walk ends there: {error}",
                        frames.len()
                    );
                    break;
                }
            };
            match found {
                Found::Entry {
                    image_base,
                    address,
                    entry,
                } => {
                    let traced = match virtual_unwind_traced(
                        &engine.memory,
                        image_base,
                        pc,
                        &entry,
                        &current,
                        HandlerType::Exception,
                    ) {
                        Ok(traced) => traced,
                        Err(error) => {
                            ending = format!(
                                "frame {} at pc {pc:#x} (RUNTIME_FUNCTION at {address:#x}) could not be unwound: {error:#}",
                                frames.len()
                            );
                            break;
                        }
                    };
                    if let Some(register) = traced.volatile_read {
                        ending = format!(
                            "frame {} at pc {pc:#x} (RUNTIME_FUNCTION at {address:#x}) {}",
                            frames.len(),
                            rests_on_a_volatile_register(register)
                        );
                        break;
                    }
                    let establisher_read = traced.establisher_read;
                    let unwound = traced.unwound;
                    let mut frame = Frame {
                        pc,
                        rsp: current.rsp(),
                        establisher_frame: unwound.establisher_frame,
                        establisher_read,
                        function_entry: Some(address),
                        handler: unwound.handler,
                        disposition: None,
                        registration: None,
                    };
                    if let Some(handler) = unwound.handler {
                        if let Some(register) = establisher_read {
                            ending = format!(
                                "frame {} at pc {pc:#x} (RUNTIME_FUNCTION at {address:#x}) {}",
                                frames.len(),
                                establisher_on_a_volatile_register(register)
                            );
                            break;
                        }
                        record = ExceptionRecord::read(&engine.memory, structures.record_at)?;
                        if nested_boundary
                            .is_some_and(|boundary| unwound.establisher_frame > boundary)
                        {
                            record.flags &= !EXCEPTION_NESTED_CALL;
                            engine
                                .memory
                                .write_u32(structures.record_at + 4, record.flags)?;
                        }
                        let language_data = unwound.language_data.unwrap_or(0);
                        context::write_full(
                            engine,
                            frame_context_at,
                            &unwound.context,
                            context_flags,
                        )?;
                        write_dispatcher_context(
                            &mut engine.memory,
                            structures.dispatcher_at,
                            &DispatcherContext {
                                control_pc: pc,
                                image_base,
                                function_entry: address,
                                establisher_frame: unwound.establisher_frame,
                                target_ip: 0,
                                context_record: frame_context_at,
                                language_handler: handler,
                                handler_data: language_data,
                                scope_index: 0,
                            },
                        )?;
                        self.state.run_records.handler_registration =
                            Some(HandlerRegistration::Pdata {
                                control_pc: pc,
                                image_base,
                                function_entry: address,
                                handler,
                                language_data: unwound.language_data,
                            });
                        self.state.exceptions.dispatch_frames.push(DispatchFrame {
                            frame: unwound.establisher_frame,
                            owner_depth,
                            context: current.clone(),
                            fault: (self.state.exceptions.depth, structures.context_at),
                        });
                        let outcome = self.call_guest_inner(
                            engine,
                            rest,
                            handler,
                            &[
                                structures.record_at,
                                unwound.establisher_frame,
                                structures.context_at,
                                structures.dispatcher_at,
                            ],
                            &format!(
                                "the language handler at {handler:#x} of the frame at pc {pc:#x}"
                            ),
                            Some(&record),
                        );
                        self.state.exceptions.dispatch_frames.pop();
                        let outcome = outcome?;
                        match outcome {
                            CallOutcome::Returned(value) => {
                                let disposition = value as u32;
                                frame.disposition = Some(disposition);
                                match disposition {
                                    DISPOSITION_CONTINUE_EXECUTION => {
                                        return self.continue_or_refuse(
                                            engine,
                                            rest,
                                            &record,
                                            structures.record_at,
                                            structures.context_at,
                                        );
                                    }
                                    DISPOSITION_CONTINUE_SEARCH => {}
                                    DISPOSITION_NESTED_EXCEPTION | DISPOSITION_COLLIDED_UNWIND => {
                                        return Err(EmulatorError::HookError(format!(
                                            "dispatching {record}: the language handler at {handler:#x} of the frame at pc {pc:#x} answered {} ({disposition}), which this dispatcher does not model (the host resumes a collided unwind from the handler's DISPATCHER_CONTEXT)",
                                            if disposition == DISPOSITION_NESTED_EXCEPTION {
                                                "ExceptionNestedException"
                                            } else {
                                                "ExceptionCollidedUnwind"
                                            }
                                        )));
                                    }
                                    other => {
                                        return Err(EmulatorError::HookError(format!(
                                            "dispatching {record}: the language handler at {handler:#x} of the frame at pc {pc:#x} answered {other:#x}, which is no EXCEPTION_DISPOSITION; the host raises STATUS_INVALID_DISPOSITION"
                                        )));
                                    }
                                }
                            }
                            CallOutcome::Landed(landing) => return self.land(engine, &landing),
                        }
                    }
                    frames.push(frame);
                    current = unwound.context;
                }
                Found::Leaf { .. } | Found::Nothing => {
                    let rsp = current.rsp();
                    let return_address = match engine.memory.read_u64(rsp) {
                        Ok(address) => address,
                        Err(error) => {
                            ending = format!(
                                "frame {} at pc {pc:#x} is in no function table (a leaf), and its return address at [rsp] = {rsp:#x} cannot be read: {error}",
                                frames.len()
                            );
                            break;
                        }
                    };
                    frames.push(Frame {
                        pc,
                        rsp,
                        establisher_frame: rsp,
                        establisher_read: None,
                        function_entry: None,
                        handler: None,
                        disposition: None,
                        registration: None,
                    });
                    current.rip = return_address;
                    current.gpr[4] = rsp.checked_add(8).ok_or_else(|| {
                        EmulatorError::HookError(format!(
                            "popping the leaf's return address from {rsp:#x} wraps the stack pointer"
                        ))
                    })?;
                }
            }
        }

        // 4. The unhandled-exception filter.
        record = if self.is_x86() {
            ExceptionRecord::read_x86(&engine.memory, structures.record_at)?
        } else {
            ExceptionRecord::read(&engine.memory, structures.record_at)?
        };
        let mut ending = ending;
        if let Some(outcome) =
            self.run_unhandled_filter(engine, rest, &record, &structures, &mut ending)?
        {
            return Ok(outcome);
        }

        Ok(DetailedDispatch::Unhandled(Box::new(
            DetailedUnhandledException::new(UnhandledException {
                record,
                frames,
                ending,
                depth: self.state.exceptions.depth,
                engine_error: None,
            }),
        )))
    }

    /// The 32-bit dispatch: the module docs' four steps over the `FS:[0]`
    /// chain. Same shape as the x64 [`dispatch`](Self::dispatch), with the
    /// frame walk replaced by the chain walk.
    fn dispatch_x86(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        mut record: ExceptionRecord,
        context: ThreadContext,
        context_flags: u32,
    ) -> Result<DetailedDispatch> {
        // 1. The guest's structures, 2. the vectored handlers.
        let structures = self.push_structures(engine, &record, &context, context_flags)?;
        if let Some(outcome) = self.run_vectored(
            engine,
            rest,
            &record,
            structures.pointers_at,
            structures.context_at,
        )? {
            return Ok(outcome);
        }

        let teb = self.state.teb;
        let own = {
            let mut stack = GuestStack::below(engine)?;
            let own = stack.push(8, "EXCEPTION_REGISTRATION_RECORD")?;
            stack.apply(engine)?;
            engine.memory.write_u32(own + 4, DISPATCHER_HANDLER)?;
            own
        };

        // 3. The chain walk.
        let mut frames = Vec::new();
        let mut walk = ChainWalk::start(self, engine, &record)?;
        let ending;
        loop {
            let Some(ChainRecord {
                frame,
                next,
                handler,
            }) = walk.next_record(engine, &record)?
            else {
                ending = format!(
                    "the walk reached the end of the FS:[0] chain after {} record(s)",
                    frames.len()
                );
                break;
            };
            record = ExceptionRecord::read_x86(&engine.memory, structures.record_at)?;
            let low = self
                .state
                .exceptions
                .chain_handlers
                .iter()
                .map(|(_, _, call_esp)| *call_esp)
                .min();
            let high = self
                .state
                .exceptions
                .chain_handlers
                .iter()
                .map(|(frame, _, _)| *frame)
                .max();
            if low
                .zip(high)
                .is_some_and(|(low, high)| low < frame && frame <= high)
            {
                record.flags |= EXCEPTION_NESTED_CALL;
            } else {
                record.flags &= !EXCEPTION_NESTED_CALL;
            }
            engine
                .memory
                .write_u32(structures.record_at + 4, record.flags)?;
            let mut walked = Frame {
                pc: context.rip,
                rsp: next,
                establisher_frame: frame,
                establisher_read: None,
                function_entry: None,
                handler: Some(handler),
                disposition: None,
                registration: Some(frame),
            };
            // X86-FINISH: a handler in no executable memory is never called.
            // The host's `RtlIsValidHandler` finds no image and no
            // executable page there and the fault goes second-chance
            // (inferred from ntdll, not measured). A call here would fault
            // at its first fetch (the engine refuses to execute a page
            // without execute permission, as the host's DEP does), be
            // dispatched to the same handler, and recurse to the depth limit.
            // The memory is judged as it stands: a caller's fault hook that
            // would map the page or grant it execute permission at the
            // fetch is not asked (none of this crate's hooks does either).
            // Any other error of the backing is the backing's, passed on.
            let place = match engine.memory.permissions(handler) {
                Ok(permissions) if permissions.contains(remu64::Permission::EXEC) => None,
                Ok(_) => Some("is mapped without execute permission"),
                Err(EmulatorError::UnmappedMemory { .. }) => Some("is not mapped"),
                Err(error) => return Err(error),
            };
            if let Some(place) = place {
                return Err(EmulatorError::HookError(format!(
                    "dispatching {record}: the handler at {handler:#x} of the EXCEPTION_REGISTRATION_RECORD at {frame:#x} (record {} of the FS:[0] chain) {place}; the host's dispatcher does not call a handler outside every image and every executable page (RtlIsValidHandler) and lets the fault go second-chance (inferred from ntdll, not measured)",
                    walk.walked - 1
                )));
            }
            engine
                .memory
                .write_u32(structures.dispatcher_at, frame as u32)?;
            let head = engine.memory.read_u32(teb)?;
            engine.memory.write_u32(own, head)?;
            engine.memory.write_u32(teb, own as u32)?;
            self.state.run_records.handler_registration = Some(HandlerRegistration::SehChain {
                frame,
                next,
                handler,
                stack_band: walk.bounds.band,
            });
            let outcome = self.call_guest_inner(
                engine,
                rest,
                handler,
                &[
                    structures.record_at,
                    frame,
                    structures.context_at,
                    structures.dispatcher_at,
                ],
                &format!(
                    "the handler at {handler:#x} of the EXCEPTION_REGISTRATION_RECORD at {frame:#x}"
                ),
                Some(&record),
            );
            let outcome = outcome?;
            match outcome {
                CallOutcome::Returned(value) => {
                    let head = engine.memory.read_u32(own)?;
                    engine.memory.write_u32(teb, head)?;
                    let disposition = value as u32;
                    walked.disposition = Some(disposition);
                    match disposition {
                        DISPOSITION_CONTINUE_EXECUTION => {
                            return self.continue_or_refuse(
                                engine,
                                rest,
                                &record,
                                structures.record_at,
                                structures.context_at,
                            );
                        }
                        DISPOSITION_CONTINUE_SEARCH => {}
                        DISPOSITION_NESTED_EXCEPTION | DISPOSITION_COLLIDED_UNWIND => {
                            return Err(EmulatorError::HookError(format!(
                                "dispatching {record}: the handler at {handler:#x} of the EXCEPTION_REGISTRATION_RECORD at {frame:#x} answered {} ({disposition}), which this dispatcher does not model (the host resumes from the DISPATCHER_CONTEXT's registration pointer)",
                                if disposition == DISPOSITION_NESTED_EXCEPTION {
                                    "ExceptionNestedException"
                                } else {
                                    "ExceptionCollidedUnwind"
                                }
                            )));
                        }
                        other => {
                            return Err(EmulatorError::HookError(format!(
                                "dispatching {record}: the handler at {handler:#x} of the EXCEPTION_REGISTRATION_RECORD at {frame:#x} answered {other:#x}, which is no EXCEPTION_DISPOSITION; the host raises STATUS_INVALID_DISPOSITION"
                            )));
                        }
                    }
                }
                CallOutcome::Landed(landing) => return self.land(engine, &landing),
            }
            frames.push(walked);
        }

        // Above every chain registration the native nested flag is cleared.
        record = ExceptionRecord::read_x86(&engine.memory, structures.record_at)?;
        record.flags &= !EXCEPTION_NESTED_CALL;
        engine
            .memory
            .write_u32(structures.record_at + 4, record.flags)?;
        // 4. The unhandled-exception filter.
        record = if self.is_x86() {
            ExceptionRecord::read_x86(&engine.memory, structures.record_at)?
        } else {
            ExceptionRecord::read(&engine.memory, structures.record_at)?
        };
        let mut ending = ending;
        if let Some(outcome) =
            self.run_unhandled_filter(engine, rest, &record, &structures, &mut ending)?
        {
            return Ok(outcome);
        }

        Ok(DetailedDispatch::Unhandled(Box::new(
            DetailedUnhandledException::new(UnhandledException {
                record,
                frames,
                ending,
                depth: self.state.exceptions.depth,
                engine_error: None,
            }),
        )))
    }

    /// Step 1 of a dispatch: the guest's structures, below the fault — or
    /// below the engine's own stack pointer when that is lower: a dispatch
    /// raised from inside a dispatch (`STATUS_NONCONTINUABLE_EXCEPTION`)
    /// must not overwrite the structures its record chains to. The `CONTEXT`,
    /// the `EXCEPTION_RECORD`, an `EXCEPTION_POINTERS` naming both, and one
    /// `DISPATCHER_CONTEXT` slot, at the guest's widths. A stack that cannot
    /// hold them is a stack overflow, refused by name.
    fn push_structures(
        &self,
        engine: &mut GuestEngine,
        record: &ExceptionRecord,
        context: &ThreadContext,
        context_flags: u32,
    ) -> Result<Structures> {
        let x86 = self.is_x86();
        let sp = if x86 { "esp" } else { "rsp" };
        let below_fault = context.rsp().checked_sub(DISPATCH_GAP).ok_or_else(|| {
            EmulatorError::HookError(format!(
                "the context's {} {:#x} leaves no room below it for the exception frame",
                if x86 { "Esp" } else { "Rsp" },
                context.rsp()
            ))
        })?;
        let mut stack = GuestStack {
            rsp: below_fault.min(engine.try_reg_read(Register::RSP)?),
        };
        let (context_size, record_size, pointers_size, dispatcher_size) = if x86 {
            (
                CONTEXT32_SIZE,
                EXCEPTION_RECORD32_SIZE,
                EXCEPTION_POINTERS32_SIZE,
                DISPATCHER_CONTEXT32_SIZE,
            )
        } else {
            (
                CONTEXT_SIZE,
                EXCEPTION_RECORD_SIZE,
                EXCEPTION_POINTERS_SIZE,
                DISPATCHER_CONTEXT_SIZE,
            )
        };
        let structures = Structures {
            context_at: stack.push(context_size, "CONTEXT")?,
            record_at: stack.push(record_size, "EXCEPTION_RECORD")?,
            pointers_at: stack.push(pointers_size, "EXCEPTION_POINTERS")?,
            dispatcher_at: stack.push(dispatcher_size, "DISPATCHER_CONTEXT")?,
        };
        let stack_overflow = |error: EmulatorError| {
            EmulatorError::HookError(format!(
                "dispatching {record}: the stack below {sp} {:#x} cannot hold the exception frame ({error}); on Windows this is STATUS_STACK_OVERFLOW, which no handler of this guest is given",
                context.rsp()
            ))
        };
        let Structures {
            context_at,
            record_at,
            pointers_at,
            ..
        } = structures;
        if x86 {
            context::write_full_x86(engine, context_at, context, context_flags)
                .map_err(stack_overflow)?;
            record
                .write_x86(&mut engine.memory, record_at)
                .map_err(stack_overflow)?;
            engine
                .memory
                .write_u32(pointers_at, record_at as u32)
                .map_err(stack_overflow)?;
            engine
                .memory
                .write_u32(pointers_field(pointers_at, 4)?, context_at as u32)
                .map_err(stack_overflow)?;
        } else {
            context::write_full(engine, context_at, context, context_flags)
                .map_err(stack_overflow)?;
            record
                .write(&mut engine.memory, record_at)
                .map_err(stack_overflow)?;
            engine
                .memory
                .write_u64(pointers_at, record_at)
                .map_err(stack_overflow)?;
            engine
                .memory
                .write_u64(pointers_field(pointers_at, 8)?, context_at)
                .map_err(stack_overflow)?;
        }
        stack.apply(engine)?;
        Ok(structures)
    }

    /// Step 2 of a dispatch: the vectored handlers, in registration order
    /// with a `First = 1` registration at the head, each called with the
    /// `EXCEPTION_POINTERS`. `EXCEPTION_CONTINUE_EXECUTION` (`-1`) reloads
    /// the context as the handler left it — obeyed even for an
    /// `EXCEPTION_NONCONTINUABLE` record: the host's
    /// `STATUS_NONCONTINUABLE_EXCEPTION` is the frame-handler path's (see
    /// `continue_or_refuse`), and a vectored handler's continue is simply
    /// taken, measured 2026-09-18, where the first draft refused it here
    /// too. Anything else — `EXCEPTION_CONTINUE_SEARCH`, or a value that is
    /// neither — is the next handler's turn, as `RtlCallVectoredHandlers`
    /// treats it. `None` when every handler declined.
    ///
    /// The list is read as it is when each handler returns, as the host
    /// reads it (task H2-C, O-V): a handler a called handler removed is not
    /// called, one it registered at the tail is, and one it registered at
    /// the head is not.
    fn run_vectored(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        record: &ExceptionRecord,
        pointers_at: u64,
        context_at: u64,
    ) -> Result<Option<DetailedDispatch>> {
        // A cursor over the live list, not a copy of it: the host's own
        // answer (O-V, see `VectoredList`), and O(log n) per handler called
        // where the copy was O(n) per fault.
        let mut cursor = None;
        while let Some((at, handler)) = self.state.exceptions.vectored.next_after(cursor) {
            cursor = Some(at);
            // In flight from here until it returns: a removal meanwhile
            // (its own, or a nested dispatch's) leaves it linked until then.
            self.state.exceptions.vectored.begin_call(at);
            self.state.run_records.handler_role = Some(HandlerRole::VectoredHandler);
            let outcome = self.call_guest_inner(
                engine,
                rest,
                handler,
                &[pointers_at],
                &format!("the vectored exception handler at {handler:#x}"),
                Some(record),
            );
            // `end_call` before the `?`, on purpose: a call that failed (a
            // refusal inside the handler, a budget stop) has still ended,
            // and an entry left counted as in flight could never be
            // unlinked — a removal would only mark it, and every later
            // dispatch in this environment would keep calling it. Pinned by
            // `winapi_test`'s `a_handler_whose_call_failed_is_unlinked_by_a_later_removal`
            // (fix round 2, N3).
            let ended = self.state.exceptions.vectored.end_call(at);
            let outcome = outcome?;
            if ended.is_err() {
                // Measured (O-V `double`, re-measured by task GATEFLAKE-B):
                // the host fail-fasts the process here, every time when the
                // handler allocated nothing after its second removal, so
                // the run ends, naming it.
                return Err(EmulatorError::HookError(format!(
                    "the vectored exception handler at {handler:#x} was removed twice during its own call (RemoveVectoredExceptionHandler answered 1 both times, and the second removal unlinked it); when that call returns, Windows ends the process with STATUS_STACK_BUFFER_OVERRUN (0xC0000409), measured (every time unless the handler allocated after the second removal, when the freed entry is a lottery), so the run ends here"
                )));
            }
            match outcome {
                CallOutcome::Returned(value) => {
                    if value as u32 as i32 == EXCEPTION_CONTINUE_EXECUTION {
                        return self.continue_at(engine, context_at).map(Some);
                    }
                }
                CallOutcome::Landed(landing) => return self.land(engine, &landing).map(Some),
            }
        }
        Ok(None)
    }

    /// Step 4 of a dispatch: the unhandled-exception filter
    /// `SetUnhandledExceptionFilter` installed, if any, with the
    /// `EXCEPTION_POINTERS`; `-1` continues (through `continue_or_refuse`,
    /// as the kernel32 frame handler's continue would), any other value is
    /// what that frame would have done with it — terminate the process —
    /// and is written into `ending`. `None` when nothing continued.
    fn run_unhandled_filter(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        record: &ExceptionRecord,
        structures: &Structures,
        ending: &mut String,
    ) -> Result<Option<DetailedDispatch>> {
        let filter = self.state.exceptions.unhandled_filter;
        if filter == 0 {
            return Ok(None);
        }
        self.state.run_records.handler_role = Some(HandlerRole::UnhandledFilter);
        let outcome = self.call_guest_inner(
            engine,
            rest,
            filter,
            &[structures.pointers_at],
            &format!("the unhandled-exception filter at {filter:#x}"),
            Some(record),
        )?;
        match outcome {
            CallOutcome::Returned(value) => {
                let answer = value as u32 as i32;
                if answer == EXCEPTION_CONTINUE_EXECUTION {
                    return self
                        .continue_or_refuse(
                            engine,
                            rest,
                            record,
                            structures.record_at,
                            structures.context_at,
                        )
                        .map(Some);
                }
                *ending = format!(
                    "{ending}; the unhandled-exception filter at {filter:#x} answered {answer} ({}), on which Windows terminates the process",
                    match answer {
                        EXCEPTION_EXECUTE_HANDLER => "EXCEPTION_EXECUTE_HANDLER",
                        EXCEPTION_CONTINUE_SEARCH => "EXCEPTION_CONTINUE_SEARCH",
                        _ => "neither EXCEPTION_EXECUTE_HANDLER nor EXCEPTION_CONTINUE_SEARCH",
                    }
                );
                Ok(None)
            }
            CallOutcome::Landed(landing) => self.land(engine, &landing).map(Some),
        }
    }

    /// A **frame handler** (or the unhandled filter, which the kernel32
    /// frame handler calls) said continue: load the context it left at
    /// `context_at` and continue there — unless the record is
    /// `EXCEPTION_NONCONTINUABLE`, in which case Windows raises
    /// `STATUS_NONCONTINUABLE_EXCEPTION` instead — itself noncontinuable
    /// and software-originated (flags `0x81`), no parameters, and
    /// **`ExceptionRecord` `NULL`**: it chains to nothing — and dispatches
    /// *that* to the same handlers. **Measured on the host 2026-09-18**
    /// (`tests/seh_host_oracle.rs`): an `__except` filter continuing a
    /// `RaiseException(code, EXCEPTION_NONCONTINUABLE, ..)` is called again
    /// with `STATUS_NONCONTINUABLE_EXCEPTION`, flags `0x81`, `ContextFlags`
    /// `0x10000f`, chained to nothing — while a **vectored** handler's
    /// continue of the same
    /// exception is simply obeyed, which is why [`continue_at`] is what the
    /// vectored path calls. The new record's address is the first record's
    /// here (on the host it is inside `ntdll`'s dispatcher, a frame that
    /// does not exist under the emulator), and its context is the first
    /// exception's — the frames the walk must visit are the same. The
    /// unhandled-filter path is inferred from the frame path (its
    /// continue is the same disposition from the kernel32 frame), not
    /// measured.
    ///
    /// **On x86 the same record differs in three measured ways**
    /// (`tests/seh32_host_oracle.rs` case (g), 2026-09-18): flags `0x1` —
    /// no `EXCEPTION_SOFTWARE_ORIGINATE`, which the x86 host sets on
    /// nothing; **`ExceptionRecord` chains to the first record** (the x64
    /// host's is `NULL`); and `ContextFlags` `0x1007f`, the same value as
    /// every other x86 exception context, not the capture's `0x10007` the
    /// first draft inferred from x64.
    fn continue_or_refuse(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        record: &ExceptionRecord,
        record_at: u64,
        context_at: u64,
    ) -> Result<DetailedDispatch> {
        if record.flags & EXCEPTION_NONCONTINUABLE != 0 {
            let x86 = self.is_x86();
            let mut nested = ExceptionRecord::new(
                STATUS_NONCONTINUABLE_EXCEPTION,
                EXCEPTION_NONCONTINUABLE | if x86 { 0 } else { EXCEPTION_SOFTWARE_ORIGINATE },
                record.address,
            );
            if x86 {
                nested.chained = record_at;
            }
            let context = self.read_context(engine, context_at)?.registers;
            let flags = if x86 {
                EXCEPTION_CONTEXT32_FLAGS
            } else {
                CAPTURED_CONTEXT_FLAGS
            };
            return self.dispatch(engine, rest, nested, context, flags);
        }
        self.continue_at(engine, context_at)
    }

    /// Load the context a handler left at `context_at` and continue there.
    fn continue_at(
        &mut self,
        engine: &mut GuestEngine,
        context_at: u64,
    ) -> Result<DetailedDispatch> {
        let context = self.read_context(engine, context_at)?;
        self.apply_context(engine, &context)?;
        context::apply_x87(engine, context_at, context.flags, self.is_x86())?;
        Ok(DetailedDispatch::Continued)
    }

    /// Continue in a context an unwind landed in.
    fn land(
        &mut self,
        engine: &mut GuestEngine,
        landing: &GuestContext,
    ) -> Result<DetailedDispatch> {
        if self.state.exceptions.landing.is_none() {
            self.apply_context(engine, landing)?;
        }
        Ok(DetailedDispatch::Unwound {
            target_rip: landing.registers.rip,
            target_rsp: landing.registers.rsp(),
        })
    }

    /// Call `function` as a guest function with `args` — the first four
    /// in the register arguments of a 64-bit guest, all of them pushed
    /// right to left for a 32-bit one, as a `__cdecl` or `__stdcall`
    /// callee reads them (the stack pointer is put back afterwards
    /// whichever popped) — one depth deeper than the current run, and hand
    /// back what it returned in `Rax` (`Eax`) — or the context an unwind
    /// inside it landed in above it. A clean stop without an unwind landing
    /// returns a hook error, not the current contents of the result register.
    /// A worker marked for discard is refused before its stack or registers
    /// are changed. Restore an intact CPU and memory checkpoint and retry
    /// on a fresh worker, not on the refused worker.
    /// See the module docs.
    ///
    /// `purpose` names the callee for messages and `while_dispatching` the
    /// record being dispatched when the call is a handler's, so a fault
    /// inside the callee is reported naming both.
    pub fn call_guest(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        function: u64,
        args: &[u64],
        purpose: &str,
        while_dispatching: Option<&ExceptionRecord>,
    ) -> Result<CallOutcome> {
        self.call_guest_inner(engine, rest, function, args, purpose, while_dispatching)
            .map_err(super::probe_assist::public_error)
    }

    fn call_guest_inner(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        function: u64,
        args: &[u64],
        purpose: &str,
        while_dispatching: Option<&ExceptionRecord>,
    ) -> Result<CallOutcome> {
        let depth = self.state.exceptions.depth;
        let registration = self.state.run_records.handler_registration.take();
        let role = self
            .state
            .run_records
            .handler_role
            .take()
            .unwrap_or_else(|| {
                registration
                    .as_ref()
                    .map_or(HandlerRole::GuestCall, HandlerRegistration::role)
            });
        // Consume per-call dispatcher metadata, but never prepare the guest
        // frame for a run that the engine would refuse to admit.
        if engine.requires_discard() {
            return Err(EmulatorError::InvalidArgument(
                "discard this worker and restore an intact CPU and memory checkpoint before running again"
                    .into(),
            ));
        }
        if depth >= MAX_GUEST_CALL_DEPTH {
            return Err(EmulatorError::HookError(format!(
                "guest calls are nested {MAX_GUEST_CALL_DEPTH} deep and {purpose} would be the next: the handlers are recursing{}",
                match while_dispatching {
                    Some(record) =>
                        format!(" — the exception being dispatched at this depth is {record}"),
                    None => String::new(),
                }
            )));
        }
        let rsp_before = engine.try_reg_read(Register::RSP)?;
        let sentinel = if self.is_x86() {
            // Same frame as right-to-left stack pushes, prepared as one
            // operation so a refusal cannot publish a partial call frame.
            let sentinel = nested_sentinel_32(depth + 1);
            let esp =
                prepare_win32_nested_frame(engine, rsp_before, sentinel as u32, args, purpose)?;
            engine.try_reg_write(Register::RSP, esp)?;
            sentinel
        } else {
            let call_rsp = rsp_before
                .checked_sub(SHADOW_SPACE)
                .map(|address| address & !0xf)
                .and_then(|address| address.checked_sub(8))
                .ok_or_else(|| {
                    EmulatorError::HookError(format!(
                        "no room below rsp {rsp_before:#x} for the call frame of {purpose}"
                    ))
                })?;
            let sentinel = nested_sentinel(depth + 1);
            engine
                .memory
                .write_u64(call_rsp, sentinel)
                .map_err(|error| {
                    nested_frame_write_error(purpose, "return-address", call_rsp, error)
                })?;
            engine.try_reg_write(Register::RSP, call_rsp)?;
            // Every one of the four is written, the unused ones with zero —
            // what the `[u64; 4]` this took before wave 5 task 6 did, and
            // what a handler reading an argument it was not given sees.
            for (register, value) in [Register::RCX, Register::RDX, Register::R8, Register::R9]
                .into_iter()
                .zip(args.iter().copied().chain(std::iter::repeat(0)))
            {
                engine.try_reg_write(register, value)?;
            }
            sentinel
        };

        let active = match registration.as_ref() {
            Some(HandlerRegistration::SehChain { frame, .. }) => {
                Some((*frame, depth, engine.try_reg_read(Register::RSP)?))
            }
            _ => None,
        };
        if let Some(active) = active {
            self.state.exceptions.chain_handlers.push(active);
        }
        let mut depth_guard = ExceptionCounterGuard::enter(self, ExceptionCounter::GuestCallDepth);
        let environment = depth_guard.environment();
        #[cfg(test)]
        tests::panic_at_counter_scope(tests::CounterPanicPoint::GuestCall);
        let dispatch_site = environment.state.run_records.dispatch_site;
        if let Some(record) = while_dispatching {
            environment.state.run_records.dispatch_site = Some(record.address);
            if let Some(assist) = &mut environment.state.run_records.assist {
                assist.guest_handler_dispatches += 1;
            }
        }
        let trace_index = while_dispatching.and_then(|record| {
            environment
                .state
                .run_records
                .assist
                .as_mut()
                .and_then(|assist| {
                    if assist.handler_runs.len() >= assist.max_handler_runs {
                        assist.handler_runs_truncated += 1;
                        return None;
                    }
                    let index = assist.handler_runs.len();
                    assist.handler_runs.push(super::ProbeHandlerRun {
                        code: record.code,
                        flags: record.flags,
                        information: record.information.clone(),
                        fault: record.address,
                        handler: function,
                        depth: depth + 1,
                        role,
                        registration,
                        returned: None,
                        resumed: None,
                        failed: false,
                    });
                    Some(index)
                })
        });
        let end = environment.run_guest(engine, rest, function, sentinel, purpose);
        if let Some(active) = active {
            environment
                .state
                .exceptions
                .chain_handlers
                .retain(|entry| *entry != active);
        }
        if let Some(index) = trace_index {
            let returned = matches!(&end, Ok(RunEnd::Reached)).then(|| {
                engine.reg_read(if environment.is_x86() {
                    Register::EAX
                } else {
                    Register::RAX
                })
            });
            let resumed = environment
                .state
                .exceptions
                .landing
                .as_ref()
                .map(|landing| landing.context.registers.rip);
            let trace = &mut environment
                .state
                .run_records
                .assist
                .as_mut()
                .expect("installed")
                .handler_runs[index];
            trace.returned = returned;
            trace.resumed = resumed;
            trace.failed = end.is_err();
        }
        environment.state.run_records.dispatch_site = dispatch_site;
        drop(depth_guard);

        match end {
            Ok(RunEnd::Reached) => {
                let value = if self.is_x86() {
                    engine.try_reg_read(Register::EAX)?
                } else {
                    engine.try_reg_read(Register::RAX)?
                };
                engine.try_reg_write(Register::RSP, rsp_before)?;
                Ok(CallOutcome::Returned(value))
            }
            Ok(RunEnd::Stopped) => {
                if let Some(landing) = self.state.exceptions.landing.take() {
                    if landing.depth > depth {
                        return Err(EmulatorError::HookError(format!(
                            "{purpose} stopped with a landing at {:#x} for guest-call depth {}, handed to the caller at depth {depth}; the environment's exception state is inconsistent",
                            landing.context.registers.rip, landing.depth
                        )));
                    }
                    let context = landing.context.clone();
                    if landing.depth < depth {
                        self.state.exceptions.landing = Some(landing);
                    }
                    return Ok(CallOutcome::Landed(Box::new(context)));
                }
                Err(EmulatorError::HookError(format!(
                    "{purpose} was stopped by a hook before it returned (a zero-page filler set to stop, or an emu_stop), which a handler call cannot continue past"
                )))
            }
            Err(RunError::NoModel(mut record)) => {
                let cause = record.context.clone().unwrap_or_else(|| record.to_string());
                let message = format!(
                    "{purpose} (guest-call depth {}) failed: Hook error: {cause}",
                    depth + 1
                );
                record.context = Some(message.clone());
                self.state.run_records.no_model = Some(record);
                Err(EmulatorError::HookError(message))
            }
            Err(RunError::Unhandled(unhandled)) => Err(self.nested_exception_error(
                DetailedUnhandledException::from(*unhandled),
                depth,
                purpose,
                while_dispatching,
            )),
            Err(RunError::UnhandledWithFrameEvidence(unhandled)) => {
                Err(self.nested_exception_error(*unhandled, depth, purpose, while_dispatching))
            }
            Err(RunError::Engine(error)) => Err(contextualize_nested_error(error, |error| {
                let message = format!(
                    "{purpose} (guest-call depth {}) failed: {}",
                    depth + 1,
                    super::probe_assist::source_error_message(&error)
                );
                let source = super::probe_assist::source_error_id(&error);
                let records = &mut self.state.run_records;
                if let Some(instruction) = super::probe_assist::unsupported_instruction(&error) {
                    records.unsupported = Some(instruction);
                    records.unsupported_source = Some(std::sync::Arc::new(error));
                    let (wrapped, id) = records.tag_error(EmulatorError::HookError(message));
                    records.unsupported_error = Some(id);
                    return wrapped;
                }
                match source {
                    Some(id) => id.wrap(message),
                    None => EmulatorError::HookError(message),
                }
            })),
        }
    }
    fn nested_exception_error(
        &mut self,
        unhandled: DetailedUnhandledException,
        depth: usize,
        purpose: &str,
        while_dispatching: Option<&ExceptionRecord>,
    ) -> EmulatorError {
        let error = EmulatorError::HookError(format!(
            "nested exception at guest-call depth {}: {purpose} raised {} while {}; nothing in that run handled it: {unhandled}",
            depth + 1,
            unhandled.exception().record,
            while_dispatching.map_or_else(
                || "being called".to_string(),
                |record| format!("dispatching {record}")
            )
        ));
        let (error, id) = self.state.run_records.tag_error(error);
        self.state.run_records.nested_unhandled = Some(unhandled);
        self.state.run_records.nested_error = Some(id);
        error
    }

    /// Own a run of the engine from `start` until `until`: the engine's
    /// `Err` is dispatched here, at the depth the run is at; an exception a
    /// hook raised (`int3`, `RaiseException`) was dispatched inside the hook
    /// and reaches here only as the typed record it left when nothing
    /// handled it; a landing an unwind left for this depth is applied here
    /// and the run continues. This is the one loop; the executor's run and
    /// every nested guest call go through it.
    pub(crate) fn run_guest(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        start: u64,
        until: u64,
        purpose: &str,
    ) -> std::result::Result<RunEnd, RunError> {
        // Nothing from a previous run may survive into this one: a landing
        // left behind would be applied to a run it does not belong to, and
        // is refused by name; the last unhandled record is the plain-hooks
        // path's read-back and is simply gone once a new run starts.
        if let Some(landing) = self.state.exceptions.landing.take() {
            return Err(RunError::Engine(EmulatorError::HookError(format!(
                "{purpose}: a landing at {:#x} (rsp {:#x}, guest-call depth {}) from a previous run survived into this one; the environment's exception state is inconsistent",
                landing.context.registers.rip,
                landing.context.registers.rsp(),
                landing.depth
            ))));
        }
        self.state.exceptions.last_unhandled = None;
        let top_level = self.state.exceptions.owned_runs == 0;
        // A handler entered by plain hooks has no owned outer run, but its
        // dispatch is already in flight. It must retain that walk's state.
        let idle = top_level
            && self.state.exceptions.depth == 0
            && self.state.exceptions.dispatch_nesting == 0;
        if idle {
            self.state.exceptions.reset_in_flight();
            self.state.run_records.handler_registration = None;
            self.state.run_records.reset_error_ids();
            self.state.run_records.handler_role = None;
            self.state.run_records.shim_refusal = None;
            self.state.run_records.nested_unhandled = None;
            self.state.run_records.nested_error = None;
            self.state.run_records.unsupported_error = None;
            self.state.run_records.unsupported = None;
            self.state.run_records.no_model = None;
            self.state.run_records.fatal = None;
            self.state.run_records.unbound_syscall = None;
        }
        self.state.exceptions.owned_runs += 1;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run_owned(engine, rest, start, until, purpose)
        }));
        self.state.exceptions.owned_runs -= 1;
        let result = match result {
            Ok(result) => result,
            Err(payload) => {
                if top_level {
                    // The last owned loop is unwinding out of its caller;
                    // there is no live dispatch to preserve after the panic.
                    self.state.exceptions.reset_in_flight();
                    self.state.exceptions.landing = None;
                }
                std::panic::resume_unwind(payload)
            }
        };
        if let Some(record) = if top_level {
            self.state.run_records.no_model.take()
        } else {
            self.state.run_records.no_model.clone()
        } {
            return Err(RunError::NoModel(record));
        }
        result
    }

    /// The loop of [`run_guest`](Self::run_guest), with the ownership
    /// count held for its duration.
    fn run_owned(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        start: u64,
        until: u64,
        purpose: &str,
    ) -> std::result::Result<RunEnd, RunError> {
        let mut start = start;
        loop {
            let count = self.turn_length();
            let began = self.steps();
            let (result, last_instruction) = {
                let mut run = GuestRun {
                    environment: self,
                    rest,
                    last_instruction: None,
                };
                let result = engine.emu_start_with_reason(start, until, 0, count, &mut run);
                (result, run.last_instruction)
            };
            if let Some(rip) = self.state.run_records.redirected.take() {
                self.keep_turn(count, began);
                start = rip;
                continue;
            }
            if let Ok(stop) = result
                && !self.state.exceptions.has_pending_landing()
            {
                match self.next_turn(engine, rest, until, stop)? {
                    Turn::Own => {}
                    Turn::At(rip) => {
                        start = rip;
                        continue;
                    }
                    Turn::Ended(end) => return Ok(end),
                }
            }
            let rip = engine.try_reg_read(Register::RIP)?;
            let (record, context, context_flags, engine_error) = match result {
                // A hook can stop without setting the engine's stop flag,
                // even after setting RIP to this call's sentinel. Only the
                // orchestrator can say that the sentinel boundary was reached.
                Ok(remu64::RunStop::Until) => return Ok(RunEnd::Reached),
                Ok(_) => {
                    if let Some(landing) = self.state.exceptions.landing.take() {
                        if landing.depth == self.state.exceptions.depth {
                            // This run's own frames: continue here.
                            self.apply_context(engine, &landing.context)?;
                            start = landing.context.registers.rip;
                            continue;
                        }
                        // A landing above this run: hand it up — unless
                        // there is no run above to hand it to. Every
                        // producer labels a landing at or below the depth it
                        // runs at, so a label above this loop's depth, or
                        // any foreign label at depth 0, is a state no
                        // producer wrote: refuse it here, loudly, rather than
                        // end this run quietly and let the *next* run refuse
                        // the survivor (final review, L3).
                        let depth = self.state.exceptions.depth;
                        if landing.depth > depth || depth == 0 {
                            return Err(RunError::Engine(EmulatorError::HookError(format!(
                                "{purpose}: a landing at {:#x} for guest-call depth {} reached the loop at depth {depth}, which has no run above it to hand it to; the environment's exception state is inconsistent",
                                landing.context.registers.rip, landing.depth
                            ))));
                        }
                        self.state.exceptions.landing = Some(landing);
                        return Ok(RunEnd::Stopped);
                    }
                    self.state.run_records.paused = self.state.exceptions.is_outermost();
                    self.keep_turn(count, began);
                    return Ok(RunEnd::Stopped);
                }
                Err(error) => {
                    // An `int3` or a `RaiseException` nothing handled was
                    // dispatched inside a hook, which could only return a
                    // string: the typed record it left is this run's error.
                    if let Some(unhandled) = self.state.exceptions.last_unhandled.take() {
                        return Err(Box::new(unhandled).into_run_error());
                    }
                    if self.is_run_sentinel(rip) && !matches!(error, EmulatorError::HookError(_)) {
                        return Err(RunError::Engine(EmulatorError::HookError(format!(
                            "{purpose}: execution reached {rip:#x}, a return sentinel that is not this run's ({until:#x}) — the guest returned through a frame that belongs to another run, which is what an unwind past a handler's own frames looks like: {error}"
                        ))));
                    }
                    let (site, length) = match last_instruction {
                        Some((address, length)) => (address, Some(length)),
                        None => (rip, None),
                    };
                    let record = record_for_fault(&error, site, rip)
                        .or_else(|| x87_record(&error, site, &engine.cpu.fpu));
                    let Some(record) = record else {
                        return Err(RunError::Engine(error));
                    };
                    // The context at the fault: every register as the engine
                    // holds it — the fault left them — with `Rip` on the
                    // faulting instruction.
                    let mut context = self.capture(engine)?;
                    context.rip = record.address;
                    // `#OF` is a trap: the record names `into`, but the
                    // context's PC is on the next instruction (measured in
                    // a WoW64 process 2026-12-10, `int_vector_host_oracle.rs`).
                    if let (EmulatorError::FaultsInUserMode(what), Some(length)) = (&error, length)
                        && what.contains("(#OF trap)")
                    {
                        context.rip = site.wrapping_add(length as u64);
                    }
                    if let EmulatorError::UnmappedMemory {
                        kind: AccessKind::Fetch,
                        ..
                    }
                    | EmulatorError::PermissionDenied {
                        kind: AccessKind::Fetch,
                        ..
                    } = error
                    {
                        context.rip = rip;
                    }
                    (
                        record,
                        context,
                        self.hardware_exception_context_flags(),
                        Some(error.to_string()),
                    )
                }
            };
            let outcome = self.dispatch(engine, rest, record, context, context_flags)?;
            match outcome {
                DetailedDispatch::Continued | DetailedDispatch::Unwound { .. } => {
                    if let Some(landing) = self.state.exceptions.landing.take() {
                        if landing.depth < self.state.exceptions.depth {
                            self.state.exceptions.landing = Some(landing);
                            return Ok(RunEnd::Stopped);
                        }
                        self.apply_context(engine, &landing.context)?;
                    }
                    start = engine.try_reg_read(Register::RIP)?;
                }
                DetailedDispatch::Unhandled(mut report) => {
                    report.exception.engine_error = engine_error;
                    return Err(report.into_run_error());
                }
            }
        }
    }

    /// Dispatch an exception raised from inside a hook — `int3` in
    /// [`super::WindowsEnvironment::on_interrupt_with`], `RaiseException`
    /// — where the run's owner is not on the stack to receive the outcome.
    /// `Continued` leaves the engine holding the context to continue from
    /// and the hook returns into it. `Unwound` means a nested handler call
    /// stopped the engine to hand its landing up, and only the run's owner
    /// can restart the engine: the landing is handed to it again
    /// ([`ExceptionState::landing`]) — or, on a run rdex does not own
    /// (`ExecutionController::execute_with_hooks` with rdex's hooks),
    /// refused by name rather than left as a truncated run. `Unhandled`
    /// becomes an error naming the exception, with the typed record left in
    /// [`ExceptionState::last_unhandled`] for the owner to report typed, or
    /// for the plain-hooks caller to read.
    pub(super) fn dispatch_from_hook(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        record: ExceptionRecord,
        context: ThreadContext,
        context_flags: u32,
    ) -> Result<()> {
        match self.dispatch(engine, rest, record, context, context_flags)? {
            DetailedDispatch::Continued => Ok(()),
            DetailedDispatch::Unwound {
                target_rip,
                target_rsp,
            } => {
                if self.state.exceptions.owned_runs == 0 {
                    return Err(EmulatorError::HookError(format!(
                        "an exception handler unwound to {target_rip:#x} (rsp {target_rsp:#x}) in a run rdex does not own: the nested handler call stopped the engine to hand the landing up, and ExecutionController::execute_with_hooks has no loop to restart it at the landing — run through ExecutionController::execute_guest_with_outcome (what FunctionExecutor does) for a guest whose handlers unwind"
                    )));
                }
                // The landing is in the frames of the run this hook ran in:
                // its own loop applies it, at this depth.
                let landing = Landing {
                    depth: self.state.exceptions.depth,
                    context: GuestContext {
                        flags: self.full_context_flags(),
                        registers: self.capture(engine)?,
                    },
                };
                if self.state.exceptions.landing.is_none() {
                    self.state.exceptions.landing = Some(landing);
                }
                engine.emu_stop();
                Ok(())
            }
            DetailedDispatch::Unhandled(unhandled) => {
                let message = unhandled.to_string();
                self.state.exceptions.last_unhandled = Some(*unhandled);
                Err(EmulatorError::HookError(message))
            }
        }
    }

    /// The exception the last run left unhandled, if the run was one that
    /// could only report it as a string — `ExecutionController::execute_with_hooks`
    /// with rdex's hooks — taken so it cannot be read twice. A run through
    /// `ExecutionController::execute_guest` reports it as the run's own
    /// error instead and leaves nothing here.
    pub fn take_unhandled_exception(&mut self) -> Option<UnhandledException> {
        self.take_unhandled_exception_detailed()
            .map(DetailedUnhandledException::into_exception)
    }

    /// Take the same one-shot plain-hooks report, including its walk ending and frame evidence.
    pub fn take_unhandled_exception_detailed(&mut self) -> Option<DetailedUnhandledException> {
        self.state.exceptions.last_unhandled.take()
    }

    /// Keep an `int3` outside the trampoline page a no-op — the behaviour
    /// before the dispatcher existed, for a caller tracing a dump littered
    /// with a debugger's breakpoints — instead of raising `STATUS_BREAKPOINT`
    /// to the guest's handlers. Off by default: with no debugger attached,
    /// Windows delivers the trap, and a guest that installs a vectored
    /// handler and executes `int3` to see whether one is attached is
    /// answered as it would be there.
    pub fn keep_int3_as_no_op(&mut self, keep: bool) {
        self.state.exceptions.int3_is_no_op = keep;
    }

    /// Whether [`keep_int3_as_no_op`](Self::keep_int3_as_no_op) is on.
    pub fn int3_is_no_op(&self) -> bool {
        self.state.exceptions.int3_is_no_op
    }

    // -----------------------------------------------------------------------
    // The reentrant shims: those that call guest code
    // -----------------------------------------------------------------------

    /// `EXCEPTION_DISPOSITION __C_specific_handler(PEXCEPTION_RECORD, PVOID EstablisherFrame, PCONTEXT, PDISPATCHER_CONTEXT)`
    /// — the `SCOPE_TABLE_AMD64` search; see the module docs.
    pub(super) fn c_specific_handler(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
    ) -> Result<Invoked> {
        call.refuse_32_bit(self)?;
        let record_at = call.arg(engine, 0)?;
        let establisher_frame = call.arg(engine, 1)?;
        let context_at = call.arg(engine, 2)?;
        let dispatcher_at = call.arg(engine, 3)?;
        for (pointer, what) in [
            (record_at, "ExceptionRecord"),
            (context_at, "ContextRecord"),
            (dispatcher_at, "DispatcherContext"),
        ] {
            if pointer == 0 {
                return Err(call.fail(format!(
                    "{what} is NULL; the real handler would fault reading it"
                )));
            }
        }
        let record = ExceptionRecord::read(&engine.memory, record_at)?;
        let dc = read_dispatcher_context(&engine.memory, dispatcher_at)?;
        let scope_table = read_scope_table(&engine.memory, dc.handler_data)
            .map_err(|error| {
                call.fail(format!(
                    "the SCOPE_TABLE at HandlerData {:#x} cannot be read: {error:#}",
                    dc.handler_data
                ))
            })?
            .entries;
        let control_pc = dc
            .control_pc
            .checked_sub(dc.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .ok_or_else(|| {
                call.fail(format!(
                    "ControlPc {:#x} is not an RVA of the image at {:#x}",
                    dc.control_pc, dc.image_base
                ))
            })?;

        let mut stack = GuestStack::below(engine)?;
        if record.flags & EXCEPTION_UNWIND == 0 {
            // The dispatch pass.
            let pointers_at = stack.push(EXCEPTION_POINTERS_SIZE, "EXCEPTION_POINTERS")?;
            engine.memory.write_u64(pointers_at, record_at)?;
            engine
                .memory
                .write_u64(pointers_field(pointers_at, 8)?, context_at)?;
            stack.apply(engine)?;
            for (index, scope) in scope_table.iter().enumerate().skip(dc.scope_index as usize) {
                if !(scope.begin <= control_pc && control_pc < scope.end) || scope.jump_target == 0
                {
                    continue;
                }
                let value = if scope.handler == EXCEPTION_EXECUTE_HANDLER as u32 {
                    EXCEPTION_EXECUTE_HANDLER
                } else {
                    let filter = dc.image_base.checked_add(u64::from(scope.handler)).ok_or_else(|| {
                        call.fail(format!(
                            "scope {index}: the filter RVA {:#x} does not fit above the image at {:#x}",
                            scope.handler, dc.image_base
                        ))
                    })?;
                    self.state.run_records.handler_registration =
                        Some(HandlerRegistration::ScopeFilter {
                            control_pc: dc.control_pc,
                            image_base: dc.image_base,
                            scope_table: dc.handler_data,
                            index: index as u32,
                            begin_rva: scope.begin,
                            end_rva: scope.end,
                            handler_rva: scope.handler,
                            jump_rva: scope.jump_target,
                        });
                    let owner_depth = self
                        .state
                        .exceptions
                        .dispatch_frames
                        .iter()
                        .rev()
                        .find(|b| b.frame == establisher_frame)
                        .map_or(self.state.exceptions.depth.saturating_sub(1), |b| {
                            b.owner_depth
                        });
                    self.state.exceptions.scope_bridges.push(ScopeBridge {
                        sentinel: nested_sentinel(self.state.exceptions.depth + 1),
                        context: self.state.exceptions.bridge_context(
                            &engine.memory,
                            establisher_frame,
                            dc.context_record,
                        )?,
                        owner_depth,
                        frame: establisher_frame,
                    });
                    let outcome = self.call_guest_inner(
                        engine,
                        rest,
                        filter,
                        &[pointers_at, establisher_frame],
                        &format!("the __except filter at {filter:#x} (scope {index})"),
                        Some(&record),
                    );
                    self.state.exceptions.scope_bridges.pop();
                    match outcome? {
                        CallOutcome::Returned(value) => value as u32 as i32,
                        CallOutcome::Landed(landing) => return self.hand_up(engine, *landing),
                    }
                };
                if value < 0 {
                    return Ok(Invoked::Returned(u64::from(DISPOSITION_CONTINUE_EXECUTION)));
                }
                if value > 0 {
                    let target_ip = dc.image_base.checked_add(u64::from(scope.jump_target)).ok_or_else(|| {
                        call.fail(format!(
                            "scope {index}: the JumpTarget RVA {:#x} does not fit above the image at {:#x}",
                            scope.jump_target, dc.image_base
                        ))
                    })?;
                    // `RtlUnwindEx(EstablisherFrame, JumpTarget, ExceptionRecord, ExceptionCode, DispatcherContext->ContextRecord, HistoryTable)`:
                    // the second pass, from the fault's context, which is the
                    // `ContextRecord` this handler was handed.
                    let start = context::read(&engine.memory, context_at)?.registers;
                    // `ReturnValue` is `(PVOID)(LONG_PTR)(LONG)ExceptionCode`:
                    // the landing pad sees the code **sign-extended** —
                    // `0xffffffffc0000005` for an access violation. Measured
                    // 2026-09-18 on every fault of the oracle; the first
                    // draft zero-extended it and was red on `Rax` at the
                    // landing pad.
                    let return_value = record.code as i32 as i64 as u64;
                    let (landing, _) = self.unwind_to(
                        engine,
                        rest,
                        call,
                        start,
                        establisher_frame,
                        target_ip,
                        record_at,
                        return_value,
                        dc.context_record,
                    )?;
                    let owner_depth = self
                        .state
                        .exceptions
                        .dispatch_frames
                        .iter()
                        .rev()
                        .find(|b| b.frame == establisher_frame)
                        .map_or(self.state.exceptions.depth.saturating_sub(1), |b| {
                            b.owner_depth
                        });
                    return self.hand_up_at(engine, landing, owner_depth);
                }
            }
            Ok(Invoked::Returned(u64::from(DISPOSITION_CONTINUE_SEARCH)))
        } else {
            // The unwind pass: the termination handlers.
            let target_pc = dc
                .target_ip
                .checked_sub(dc.image_base)
                .and_then(|rva| u32::try_from(rva).ok());
            let target_unwind = record.flags & EXCEPTION_TARGET_UNWIND != 0;
            for (index, scope) in scope_table.iter().enumerate().skip(dc.scope_index as usize) {
                if !(scope.begin <= control_pc && control_pc < scope.end) {
                    continue;
                }
                if target_unwind
                    && let Some(target_pc) = target_pc
                    && scope.begin <= target_pc
                    && target_pc < scope.end
                {
                    // Landing inside this scope: its `__finally` does not run.
                    break;
                }
                if scope.jump_target != 0 {
                    continue;
                }
                let handler = dc.image_base.checked_add(u64::from(scope.handler)).ok_or_else(|| {
                    call.fail(format!(
                        "scope {index}: the termination handler RVA {:#x} does not fit above the image at {:#x}",
                        scope.handler, dc.image_base
                    ))
                })?;
                engine
                    .memory
                    .write_u32(dc_field(dispatcher_at)(DC_SCOPE_INDEX)?, index as u32 + 1)?;
                self.state.run_records.handler_registration =
                    Some(HandlerRegistration::ScopeFinally {
                        control_pc: dc.control_pc,
                        image_base: dc.image_base,
                        scope_table: dc.handler_data,
                        index: index as u32,
                        begin_rva: scope.begin,
                        end_rva: scope.end,
                        handler_rva: scope.handler,
                    });
                match self.call_guest_inner(
                    engine,
                    rest,
                    handler,
                    &[1, establisher_frame],
                    &format!("the __finally handler at {handler:#x} (scope {index})"),
                    Some(&record),
                )? {
                    CallOutcome::Returned(_) => {}
                    CallOutcome::Landed(landing) => return self.hand_up(engine, *landing),
                }
            }
            Ok(Invoked::Returned(u64::from(DISPOSITION_CONTINUE_SEARCH)))
        }
    }

    /// A landing computed inside a guest call: record it for the loop of the
    /// run it belongs to (one depth up — the run that called the handler),
    /// stop the engine, and return without the trampoline's `ret`.
    pub(super) fn hand_up(
        &mut self,
        engine: &mut GuestEngine,
        landing: GuestContext,
    ) -> Result<Invoked> {
        let owner_depth = self.state.exceptions.depth.saturating_sub(1);
        self.hand_up_at(engine, landing, owner_depth)
    }

    fn hand_up_at(
        &mut self,
        engine: &mut GuestEngine,
        landing: GuestContext,
        owner_depth: usize,
    ) -> Result<Invoked> {
        let depth = self.state.exceptions.depth;
        if depth == 0 {
            // No run to abandon: continue here.
            self.apply_context(engine, &landing)?;
            return Ok(Invoked::Resumed);
        }
        // The shim runs inside a handler's run; the landing is in the frames
        // of the run that called the handler, one depth up.
        if self.state.exceptions.landing.is_none() {
            self.state.exceptions.landing = Some(Landing {
                depth: owner_depth,
                context: landing,
            });
        }
        engine.emu_stop();
        Ok(Invoked::Resumed)
    }

    /// `VOID RtlUnwindEx(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord, PVOID ReturnValue, PCONTEXT ContextRecord, PUNWIND_HISTORY_TABLE HistoryTable)`.
    ///
    /// What task 2 measured stands: the current frame is the caller's (as
    /// `RtlCaptureContext` would capture it), each frame is looked up
    /// through the table cache and unwound with `UNW_FLAG_UHANDLER`, and
    /// the frame whose `EstablisherFrame` is `TargetFrame` is the one whose
    /// own context continues, with `Rip = TargetIp` and `Rax = ReturnValue`.
    /// The `ContextRecord` is the host's working record: the capture first,
    /// and at the end the context one unwind past the target with `Rax =
    /// ReturnValue`. Since task 3 a frame whose info carries an unwind
    /// handler has it called with `(ExceptionRecord, EstablisherFrame,
    /// ContextRecord, DispatcherContext)` — the record `EXCEPTION_UNWINDING`,
    /// plus `EXCEPTION_TARGET_UNWIND` on the target frame; a `NULL` record
    /// is replaced by a `STATUS_UNWIND` one at the caller's `Rip`, as the
    /// host builds — and must answer `ExceptionContinueSearch`; anything else
    /// is refused by name (`STATUS_INVALID_DISPOSITION` on the host, and a
    /// collided unwind, which is not modelled). Refused by name too: a
    /// `NULL` `TargetFrame` (an exit unwind), a walk that passes the target,
    /// one that runs off the stack, and one that walks
    /// [`MAX_UNWIND_FRAMES`] frames without arriving.
    pub(super) fn rtl_unwind_ex(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
    ) -> Result<Invoked> {
        call.refuse_32_bit(self)?;
        let context_record = call.arg(engine, 4)?;
        // Argument 5, `HistoryTable`, is a caller-side cache the lookup does
        // not consult.
        self.unwind_as(engine, rest, call, context_record)
    }

    /// `RtlUnwindEx` with the first four arguments of `call` and this
    /// `ContextRecord`. The x64 `RtlUnwind` is the same with a record of its own.
    fn unwind_as(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
        context_record: u64,
    ) -> Result<Invoked> {
        let target_frame = call.arg(engine, 0)?;
        let target_ip = call.arg(engine, 1)?;
        let exception_record = call.arg(engine, 2)?;
        let return_value = call.arg(engine, 3)?;
        if target_frame == 0 {
            return Err(call.fail(
                "TargetFrame is NULL, which asks for an exit unwind — every frame on the stack unwound and the thread's handlers run with EXCEPTION_EXIT_UNWIND; a walk to the top of the stack has no frame to continue in",
            ));
        }
        if context_record == 0 {
            return Err(call.fail(
                "ContextRecord is NULL; the real function captures the current context into it and would fault",
            ));
        }
        let code = match exception_record {
            0 => STATUS_UNWIND,
            at => engine.memory.read_u32(at)?,
        };

        let (rip, rsp) = call.caller_rip_and_rsp(engine)?;
        let mut start = context::capture(engine)?;
        start.rip = rip;
        start.gpr[4] = rsp;
        // The record is the host's working copy: the current frame's capture
        // first, then what the walk leaves in it.
        context::write_captured(engine, context_record, rip, rsp)?;

        // A `NULL` record: the host builds a `STATUS_UNWIND` record at the
        // caller's `Rip` for the handlers it calls.
        let record_at = if exception_record == 0 {
            let mut stack = GuestStack::below(engine)?;
            let record_at = stack.push(EXCEPTION_RECORD_SIZE, "EXCEPTION_RECORD")?;
            ExceptionRecord::new(STATUS_UNWIND, EXCEPTION_UNWINDING, rip)
                .write(&mut engine.memory, record_at)?;
            stack.apply(engine)?;
            record_at
        } else {
            exception_record
        };

        let (mut landing, depth) = self.unwind_to(
            engine,
            rest,
            call,
            start,
            target_frame,
            target_ip,
            record_at,
            return_value,
            context_record,
        )?;
        if code == STATUS_LONGJUMP {
            let record = ExceptionRecord::read(&engine.memory, record_at)?;
            let buffer = record.information.first().copied().unwrap_or_default();
            read_jump_buffer(engine, buffer, &mut landing.registers)?;
        }
        if code == STATUS_UNWIND_CONSOLIDATE {
            // The frames are one now. The record names a function, such as a C++
            // `catch` block, that runs in their place, below them on the stack,
            // and returns where to go on.
            let record = ExceptionRecord::read(&engine.memory, record_at)?;
            let callback = record.information.first().copied().unwrap_or_default();
            self.state.exceptions.scope_bridges.push(ScopeBridge {
                sentinel: nested_sentinel(self.state.exceptions.depth + 1),
                context: landing.registers.clone(),
                owner_depth: depth,
                frame: 0,
            });
            let purpose = format!("the consolidation callback at {callback:#x}");
            let outcome =
                self.call_guest_inner(engine, rest, callback, &[record_at], &purpose, None);
            self.state.exceptions.scope_bridges.pop();
            match outcome? {
                CallOutcome::Returned(rip) => landing.registers.rip = rip,
                CallOutcome::Landed(landing) => {
                    self.land(engine, &landing)?;
                    if self.state.exceptions.landing.is_some() {
                        engine.emu_stop();
                    }
                    return Ok(Invoked::Resumed);
                }
            }
        }
        if depth < self.state.exceptions.depth {
            return self.hand_up_at(engine, landing, depth);
        }
        context::apply(engine, &landing)?;
        Ok(Invoked::Resumed)
    }

    /// The unwind walk shared by `RtlUnwindEx` and the second pass of
    /// `__C_specific_handler`: from `start`, frame by frame up to the one
    /// whose establisher frame is `target_frame`, calling each unwind
    /// handler with the record at `record_at` (its flags set to
    /// `EXCEPTION_UNWINDING`, plus `EXCEPTION_TARGET_UNWIND` on the target
    /// frame), and leaving in `context_record` what the host leaves — the
    /// context one unwind past the target, `Rax = ReturnValue`. Returns the
    /// context that continues: the target frame's own, `Rip = target_ip`,
    /// `Rax = return_value`; and the depth of the run it belongs to.
    // `expect`: the ten arguments are the unwind's own state, and if they are
    // ever gathered into one the attribute goes red instead of lingering.
    #[expect(clippy::too_many_arguments)]
    fn unwind_to(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
        start: ThreadContext,
        target_frame: u64,
        target_ip: u64,
        record_at: u64,
        return_value: u64,
        context_record: u64,
    ) -> Result<(GuestContext, usize)> {
        let mut record = ExceptionRecord::read(&engine.memory, record_at)?;
        record.flags |= EXCEPTION_UNWINDING;
        record.write_flags(&mut engine.memory, record_at)?;

        // The dispatcher context the handlers see, and a context record for
        // them, below the current stack pointer.
        let mut stack = GuestStack::below(engine)?;
        let dispatcher_at = stack.push(DISPATCHER_CONTEXT_SIZE, "DISPATCHER_CONTEXT")?;
        let frame_context_at = stack.push(CONTEXT_SIZE, "CONTEXT")?;
        stack.apply(engine)?;

        let rip = start.rip;
        let mut context = start;
        let mut frames = 0usize;
        let mut bridges = BridgeWalk::new(self.state.exceptions.depth);
        loop {
            let pc = context.rip;
            if frames == MAX_UNWIND_FRAMES {
                return Err(call.fail(format!(
                    "walked {MAX_UNWIND_FRAMES} frames from {rip:#x} without reaching TargetFrame {target_frame:#x}; frame {frames} is at pc {pc:#x}, rsp {:#x} — the target is not on this stack",
                    context.rsp()
                )));
            }
            if is_sentinel(pc) {
                if let Some(bridge) = self.state.exceptions.walk_bridge(pc, &mut bridges)? {
                    context = bridge.context;
                    continue;
                }
                // A language handler, such as a program's own copy of
                // `__C_specific_handler`, unwinds from inside its call: what was
                // running when the exception came is next.
                let dispatches = self.state.exceptions.dispatch_frames.iter().rev();
                let fault = dispatches
                    .map(|dispatch| dispatch.fault)
                    .find(|(depth, _)| *depth < bridges.depth && nested_sentinel(*depth + 1) == pc);
                if let Some((depth, fault_at)) = fault {
                    bridges.depth = depth;
                    context = context::read(&engine.memory, fault_at)?.registers;
                    continue;
                }
                return Err(call.fail(format!(
                    "frame {frames} at pc {pc:#x} is a return sentinel: the walk reached the end of this run's stack without meeting TargetFrame {target_frame:#x} — the target frame belongs to a run above the handler being unwound, which this dispatcher does not cross"
                )));
            }
            let found = find_function_entry(engine, &mut self.state, pc)
                .map_err(|error| call.fail(error))?;
            // This frame's establisher, and its caller's context.
            let (establisher_frame, caller) = match found {
                Found::Entry {
                    image_base,
                    address,
                    entry,
                } => {
                    let traced = virtual_unwind_traced(
                        &engine.memory,
                        image_base,
                        pc,
                        &entry,
                        &context,
                        HandlerType::Unwind,
                    )
                    .map_err(|error| {
                        call.fail(format!(
                            "frame {frames} at pc {pc:#x} (RUNTIME_FUNCTION at {address:#x}, {entry:?}, rsp {:#x}) could not be unwound: {error:#}",
                            context.rsp()
                        ))
                    })?;
                    if let Some(register) = traced.volatile_read {
                        return Err(call.fail(format!(
                            "frame {frames} at pc {pc:#x} (RUNTIME_FUNCTION at {address:#x}) {}",
                            rests_on_a_volatile_register(register)
                        )));
                    }
                    // Every frame of this pass is compared to the target, with
                    // or without a handler.
                    if let Some(register) = traced.establisher_read {
                        return Err(call.fail(format!(
                            "frame {frames} at pc {pc:#x} (RUNTIME_FUNCTION at {address:#x}) {}",
                            establisher_on_a_volatile_register(register)
                        )));
                    }
                    let unwound = traced.unwound;
                    if let Some(handler) = unwound.handler {
                        let is_target = unwound.establisher_frame == target_frame;
                        if is_target {
                            record.flags |= EXCEPTION_TARGET_UNWIND;
                            record.write_flags(&mut engine.memory, record_at)?;
                        }
                        context::write_full(
                            engine,
                            frame_context_at,
                            &context,
                            CAPTURED_CONTEXT_FLAGS,
                        )?;
                        write_dispatcher_context(
                            &mut engine.memory,
                            dispatcher_at,
                            &DispatcherContext {
                                control_pc: pc,
                                image_base,
                                function_entry: address,
                                establisher_frame: unwound.establisher_frame,
                                target_ip,
                                context_record: frame_context_at,
                                language_handler: handler,
                                handler_data: unwound.language_data.unwrap_or(0),
                                scope_index: 0,
                            },
                        )?;
                        self.state.run_records.handler_registration =
                            Some(HandlerRegistration::PdataUnwind {
                                control_pc: pc,
                                image_base,
                                function_entry: address,
                                handler,
                                language_data: unwound.language_data,
                            });
                        let outcome = self.call_guest_inner(
                            engine,
                            rest,
                            handler,
                            &[
                                record_at,
                                unwound.establisher_frame,
                                frame_context_at,
                                dispatcher_at,
                            ],
                            &format!(
                                "the unwind handler at {handler:#x} of frame {frames} at pc {pc:#x}"
                            ),
                            Some(&record),
                        )?;
                        if is_target {
                            record.flags &= !(EXCEPTION_TARGET_UNWIND | EXCEPTION_COLLIDED_UNWIND);
                            record.write_flags(&mut engine.memory, record_at)?;
                        }
                        match outcome {
                            CallOutcome::Returned(value) => match value as u32 {
                                DISPOSITION_CONTINUE_SEARCH => {}
                                DISPOSITION_COLLIDED_UNWIND => {
                                    return Err(call.fail(format!(
                                        "the unwind handler at {handler:#x} of frame {frames} at pc {pc:#x} answered ExceptionCollidedUnwind, which this dispatcher does not model (the host continues the unwind from the handler's DISPATCHER_CONTEXT)"
                                    )));
                                }
                                other => {
                                    return Err(call.fail(format!(
                                        "the unwind handler at {handler:#x} of frame {frames} at pc {pc:#x} answered {other:#x}, where the host accepts only ExceptionContinueSearch (1) and raises STATUS_INVALID_DISPOSITION for anything else"
                                    )));
                                }
                            },
                            CallOutcome::Landed(_) => {
                                return Err(call.fail(format!(
                                    "the unwind handler at {handler:#x} of frame {frames} at pc {pc:#x} unwound past its own call while an unwind was in progress — a collided unwind, which this dispatcher does not model"
                                )));
                            }
                        }
                    }
                    (unwound.establisher_frame, unwound.context)
                }
                Found::Leaf { .. } | Found::Nothing => {
                    // A leaf: no entry, so the return address is at `[Rsp]` and
                    // the frame is `Rsp` itself.
                    let leaf_rsp = context.rsp();
                    let return_address = engine.memory.read_u64(leaf_rsp).map_err(|error| {
                        call.fail(format!(
                            "frame {frames} at pc {pc:#x} is in no function table (a leaf), and its return address at [rsp] = {leaf_rsp:#x} cannot be read — the walk ran off the stack without reaching TargetFrame {target_frame:#x}: {error}"
                        ))
                    })?;
                    let mut caller = context.clone();
                    caller.rip = return_address;
                    caller.gpr[4] = leaf_rsp.checked_add(8).ok_or_else(|| {
                        call.fail(format!(
                            "frame {frames}: popping the leaf's return address from {leaf_rsp:#x} wraps the stack pointer"
                        ))
                    })?;
                    (leaf_rsp, caller)
                }
            };
            if establisher_frame == target_frame {
                // The target frame's own context continues, but what the
                // host leaves in `ContextRecord` is the caller's, with
                // `Rax = ReturnValue` (measured 2026-09-18, task 2).
                let mut leftover = caller;
                leftover.gpr[0] = return_value;
                context::write_registers(&mut engine.memory, context_record, &leftover)?;
                break;
            }
            if establisher_frame > target_frame {
                return Err(call.fail(format!(
                    "frame {frames} at pc {pc:#x} has establisher frame {establisher_frame:#x}, above TargetFrame {target_frame:#x}: the walk passed the target without meeting it (the host raises STATUS_INVALID_UNWIND_TARGET here — inferred, not measured)"
                )));
            }
            context = caller;
            frames += 1;
        }

        if record.code != STATUS_UNWIND_CONSOLIDATE {
            context.rip = target_ip;
        }
        context.gpr[0] = return_value;
        let landing = GuestContext {
            flags: context::CONTEXT_FULL,
            registers: context,
        };
        Ok((landing, bridges.depth))
    }

    /// `VOID RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags, DWORD nNumberOfArguments, const ULONG_PTR *lpArguments)`.
    ///
    /// Builds the record the host builds — the code, `EXCEPTION_NONCONTINUABLE`
    /// out of the caller's flags and `EXCEPTION_SOFTWARE_ORIGINATE` beside
    /// it, at most fifteen arguments, none when `lpArguments` is `NULL` — and
    /// dispatches it from inside the trampoline's hook with the caller's
    /// context: `Rip` the return address, `Rsp` the caller's. A handler that
    /// continues returns to the caller (with the context as the handler
    /// left it); a chosen `__except` lands in its frame; nothing handling it
    /// is the run's error.
    ///
    /// **What a guest can observe, per side.** On the host,
    /// `ExceptionAddress` and the context's `Rip` are one value inside
    /// `kernelbase!RaiseException` — the return address of its call into
    /// `ntdll!RtlRaiseException`, which captures the context there — and
    /// `Rsp` is inside those frames, below the caller's. That frame does
    /// not exist here. So: `ExceptionAddress` is the **trampoline's own
    /// byte** — outside the guest's image, as the host's is, so a handler
    /// that range-checks the address against its module sees the same
    /// class of answer on both sides; the context's `Rip` is the caller's
    /// return address, because that is where a continue must resume (the
    /// trampoline byte re-executed would raise again) — so a handler
    /// comparing `ExceptionAddress` with `Rip` sees them equal on the host
    /// and not here; and `Rsp` is the caller's. The oracle pins each rule on
    /// its side and compares everything else.
    pub(super) fn raise_exception(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
    ) -> Result<Invoked> {
        let code = call.arg(engine, 0)? as u32;
        let flags = call.arg(engine, 1)? as u32;
        let count = call.arg(engine, 2)? as u32;
        let arguments = call.arg(engine, 3)?;
        let (rip, rsp) = call.caller_rip_and_rsp(engine)?;
        let x86 = self.is_x86();
        // `EXCEPTION_SOFTWARE_ORIGINATE` is what the x64 host sets; the x86
        // host sets **nothing** beside the caller's `EXCEPTION_NONCONTINUABLE`
        // — measured 2026-09-18 in `tests/seh32_host_oracle.rs` (flags `0`
        // for `RaiseException(code, 0, 2, args)`), where x64 measured `0x80`.
        let originate = if x86 { 0 } else { EXCEPTION_SOFTWARE_ORIGINATE };
        let mut record = ExceptionRecord::new(
            code,
            (flags & EXCEPTION_NONCONTINUABLE) | originate,
            call.site,
        );
        if arguments != 0 {
            let count = (count as usize).min(EXCEPTION_MAXIMUM_PARAMETERS);
            // `ULONG_PTR` arguments: four bytes each in a 32-bit guest.
            let width = if x86 { 4 } else { 8 };
            for index in 0..count {
                let at = arguments.checked_add(index as u64 * width).ok_or_else(|| {
                    call.fail(format!(
                        "lpArguments {arguments:#x} runs past the end of the address space at argument {index}"
                    ))
                })?;
                record.information.push(if x86 {
                    u64::from(engine.memory.read_u32(at)?)
                } else {
                    engine.memory.read_u64(at)?
                });
            }
        }
        let mut context = self.capture(engine)?;
        context.rip = rip;
        context.gpr[4] = rsp;
        // The x86 host hands a raised exception the same `ContextFlags` as
        // a hardware one (`0x1007f`, measured); x64 differs (`0x10004f`).
        let context_flags = if x86 {
            EXCEPTION_CONTEXT32_FLAGS
        } else {
            SOFTWARE_EXCEPTION_CONTEXT_FLAGS
        };
        self.dispatch_from_hook(engine, rest, record, context, context_flags)?;
        Ok(Invoked::Resumed)
    }

    /// `void DebugBreak(void)` and `void DbgBreakPoint(void)`: an `int3` and a return. The
    /// `int3` is taken for the last byte of the caller's `call`, so a handler that steps
    /// over it lands after the call, as on Windows.
    pub(super) fn debug_break(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
    ) -> Result<Invoked> {
        let (after, rsp) = call.caller_rip_and_rsp(engine)?;
        let at = after.wrapping_sub(1);
        let mut record = ExceptionRecord::new(STATUS_BREAKPOINT, 0, at);
        record.information.push(0);
        let mut context = self.capture(engine)?;
        context.rip = at;
        context.gpr[4] = rsp;
        let flags = if self.is_x86() {
            EXCEPTION_CONTEXT32_FLAGS
        } else {
            HARDWARE_EXCEPTION_CONTEXT_FLAGS
        };
        self.dispatch_from_hook(engine, rest, record, context, flags)?;
        if engine.reg_read(Register::RIP) == at {
            return Err(call.fail("a handler goes on at the breakpoint itself, again and again"));
        }
        Ok(Invoked::Resumed)
    }

    /// `VOID RtlUnwind(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord, PVOID ReturnValue)`
    /// — the x86 unwind pass over the `FS:[0]` chain; see the module docs
    /// for what was measured. On x64 it is `RtlUnwindEx` with a context of
    /// its own.
    pub(super) fn rtl_unwind(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
    ) -> Result<Invoked> {
        if !self.is_x86() {
            let mut stack = GuestStack::below(engine)?;
            let context_record = stack.push(CONTEXT_SIZE, "CONTEXT")?;
            stack.apply(engine)?;
            return self.unwind_as(engine, rest, call, context_record);
        }
        let target_frame = call.arg(engine, 0)?;
        let target_ip = call.arg(engine, 1)?;
        let exception_record = call.arg(engine, 2)?;
        let return_value = call.arg(engine, 3)?;
        if target_frame == 0 {
            return Err(call.fail(
                "TargetFrame is NULL, which asks for an exit unwind — every record on the FS:[0] chain unwound with EXCEPTION_EXIT_UNWIND and the thread ended; a walk to the chain's end has no frame to continue in",
            ));
        }
        // Nothing of the record is acted on: `STATUS_LONGJUMP` and
        // `STATUS_UNWIND_CONSOLIDATE` are what the x64 `RtlUnwindEx` and
        // `RtlRestoreContext` act on; the x86 `RtlUnwind` has no such rule
        // and walks whatever record it is handed (the x86 CRT's `longjmp`
        // passes `NULL`), so a 32-bit caller's record is taken as it is.
        // The caller's `esp` once this `__stdcall` call has returned: above
        // the return address and the four arguments.
        let (rip, caller_rsp) = call.caller_rip_and_rsp(engine)?;

        // An unwind past an executing registration abandons that handler's
        // run too. The target belongs to the oldest crossed run, not merely
        // to the immediate caller of RtlUnwind (native nested-unwind case).
        let owner_depth = self.state.exceptions.chain_owner_depth(target_frame);

        // The record: the caller's, or a `STATUS_UNWIND` one at the caller's
        // return address, as the host builds when handed none.
        let record_at = if exception_record == 0 {
            let mut stack = GuestStack::below(engine)?;
            let record_at = stack.push(EXCEPTION_RECORD32_SIZE, "EXCEPTION_RECORD")?;
            ExceptionRecord::new(STATUS_UNWIND, 0, rip).write_x86(&mut engine.memory, record_at)?;
            stack.apply(engine)?;
            record_at
        } else {
            exception_record
        };
        let mut record = ExceptionRecord::read_x86(&engine.memory, record_at)?;
        // ORed, as ReactOS's `RtlUnwind` does: measured here from `0` (cases
        // (e) and (h)) and from `0x1` on a noncontinuable record it would be
        // `0x3`, not measured. The callee-saved registers survive this call
        // under the emulator; on the host they do not (measured, case (e) —
        // the fixture saves them as the CRT does), a divergence in the
        // caller's favour.
        record.flags |= EXCEPTION_UNWINDING;
        record.write_flags(&mut engine.memory, record_at)?;

        // The context the handlers see: the caller's capture with
        // `Eax = ReturnValue`, `ContextFlags` the capture's (measured), and
        // one DISPATCHER_CONTEXT word, below the current stack pointer.
        let mut captured = context::capture_x86(engine)?;
        captured.rip = rip;
        captured.gpr[4] = caller_rsp;
        captured.gpr[0] = return_value & 0xFFFF_FFFF;
        let mut stack = GuestStack::below(engine)?;
        let context_at = stack.push(CONTEXT32_SIZE, "CONTEXT")?;
        let dispatcher_at = stack.push(DISPATCHER_CONTEXT32_SIZE, "DISPATCHER_CONTEXT")?;
        stack.apply(engine)?;
        context::write_full_x86(engine, context_at, &captured, CAPTURED_CONTEXT32_FLAGS)?;

        let teb = self.state.teb;
        let mut walk = ChainWalk::start(self, engine, &record).map_err(|error| {
            call.fail(format!(
                "walking the FS:[0] chain to TargetFrame {target_frame:#x}: {error}"
            ))
        })?;
        loop {
            let frame = walk.frame();
            let walked = walk.walked();
            if frame == EXCEPTION_CHAIN_END {
                return Err(call.fail(format!(
                    "the walk reached the end of the FS:[0] chain after {walked} record(s) without meeting TargetFrame {target_frame:#x}; the host re-raises the record there (ZwRaiseException), which this dispatcher does not model"
                )));
            }
            if frame == target_frame {
                break;
            }
            if target_frame < frame {
                return Err(call.fail(format!(
                    "the EXCEPTION_REGISTRATION_RECORD at {frame:#x} (record {walked} of the FS:[0] chain) lies above TargetFrame {target_frame:#x}: the walk passed the target without meeting it; the host raises STATUS_INVALID_UNWIND_TARGET ({STATUS_INVALID_UNWIND_TARGET:#x}) here"
                )));
            }
            let Some(ChainRecord { next, handler, .. }) =
                walk.next_record(engine, &record).map_err(|error| {
                    call.fail(format!(
                        "walking the FS:[0] chain to TargetFrame {target_frame:#x}: {error}"
                    ))
                })?
            else {
                return Err(call.fail(format!("the FS:[0] chain walk reported its end at {frame:#x} after the end test above passed: a dispatcher invariant broke, not the guest")));
            };
            engine.memory.write_u32(dispatcher_at, frame as u32)?;
            let outcome = self.call_guest_inner(
                engine,
                rest,
                handler,
                &[record_at, frame, context_at, dispatcher_at],
                &format!(
                    "the unwind handler at {handler:#x} of the EXCEPTION_REGISTRATION_RECORD at {frame:#x}"
                ),
                Some(&record),
            )?;
            match outcome {
                CallOutcome::Returned(value) => match value as u32 {
                    DISPOSITION_CONTINUE_SEARCH => {}
                    DISPOSITION_COLLIDED_UNWIND => {
                        return Err(call.fail(format!(
                            "the unwind handler at {handler:#x} of the EXCEPTION_REGISTRATION_RECORD at {frame:#x} answered ExceptionCollidedUnwind, which this dispatcher does not model (the host continues the unwind from the DISPATCHER_CONTEXT's registration pointer)"
                        )));
                    }
                    other => {
                        return Err(call.fail(format!(
                            "the unwind handler at {handler:#x} of the EXCEPTION_REGISTRATION_RECORD at {frame:#x} answered {other:#x}, where the host accepts only ExceptionContinueSearch (1) and raises STATUS_INVALID_DISPOSITION for anything else"
                        )));
                    }
                },
                CallOutcome::Landed(_) => {
                    return Err(call.fail(format!(
                        "the unwind handler at {handler:#x} of the EXCEPTION_REGISTRATION_RECORD at {frame:#x} unwound past its own call while an unwind was in progress — a collided unwind, which this dispatcher does not model"
                    )));
                }
            }
            // `RtlpUnlinkHandler`: the record is off the chain once its
            // handler has run.
            engine.memory.write_u32(teb, next as u32)?;
        }

        // The target reached: `FS:[0]` is it, and the caller continues with
        // `eax = ReturnValue` as if `RtlUnwind` had returned — `TargetIp`
        // is not consulted (measured). The context read back is the one
        // written above, so a handler that edited it on the way (as the
        // host's working record permits) is honoured.
        let _ = target_ip;
        engine.memory.write_u32(teb, target_frame as u32)?;
        let landing = context::read_x86(&engine.memory, context_at)?;
        self.hand_up_at(engine, landing, owner_depth)
    }

    /// `LONG UnhandledExceptionFilter(PEXCEPTION_POINTERS ExceptionInfo)`:
    /// calls the filter `SetUnhandledExceptionFilter` installed and answers
    /// with its value; with none installed, `EXCEPTION_EXECUTE_HANDLER`,
    /// which is what the host answers with no debugger attached once error
    /// reporting has run (inferred from the documented contract, not
    /// measured: calling it natively invokes Windows Error Reporting).
    pub(super) fn unhandled_exception_filter(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
    ) -> Result<Invoked> {
        let pointers = call.arg(engine, 0)?;
        if pointers == 0 {
            return Err(
                call.fail("ExceptionInfo is NULL; the real function would fault reading it")
            );
        }
        let filter = self.state.exceptions.unhandled_filter;
        if filter == 0 {
            return Ok(Invoked::Returned(EXCEPTION_EXECUTE_HANDLER as u32 as u64));
        }
        match self.call_guest_inner(
            engine,
            rest,
            filter,
            &[pointers],
            &format!("the unhandled-exception filter at {filter:#x}"),
            None,
        )? {
            CallOutcome::Returned(value) => Ok(Invoked::Returned(u64::from(value as u32))),
            CallOutcome::Landed(landing) => self.hand_up(engine, *landing),
        }
    }

    /// Call the destructor of the slot this `FlsFree` frees for every thread's value
    /// in it.
    pub(super) fn end_fls_value(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
    ) -> Result<()> {
        let index = call.arg(engine, 0)? as u32;
        let Some(callback) = self.state.fls.callback(index) else {
            return Ok(());
        };
        let what = format!("the destructor {callback:#x} of FLS index {index}");
        for value in self.state.take_slot(index) {
            let before = engine.cpu.clone();
            match self.call_guest_inner(engine, rest, callback, &[value], &what, None)? {
                CallOutcome::Returned(_) => engine.cpu = before,
                CallOutcome::Landed(_) => {
                    return Err(call.fail(format!("{what} left FlsFree by an exception")));
                }
            }
        }
        Ok(())
    }
}

/// What `setjmp` saved in its `_JUMP_BUFFER` at `at`, on x64: the registers a call
/// keeps, after the frame it was called in.
fn read_jump_buffer(engine: &GuestEngine, at: u64, registers: &mut ThreadContext) -> Result<()> {
    let mut saved = [0; 0x100];
    engine.memory.read(at, &mut saved)?;
    let word = |at: usize| u64::from_le_bytes(*saved[at..].first_chunk().expect("in it"));
    for (n, register) in [3, 4, 5, 6, 7, 12, 13, 14, 15].into_iter().enumerate() {
        registers.gpr[register] = word(8 + 8 * n);
    }
    registers.rip = word(0x50);
    registers.mxcsr = word(0x58) as u32;
    for (n, xmm) in registers.xmm[6..].iter_mut().enumerate() {
        *xmm = u128::from_le_bytes(*saved[0x60 + 16 * n..].first_chunk().expect("in it"));
    }
    Ok(())
}

/// How a reentrant shim ended, as [`super::WindowsEnvironment`]'s `invoke`
/// reports it: with a value for the return register, or resumed at a
/// context the shim loaded (or stopped with one to hand up).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Invoked {
    /// The shim's return value; the trampoline returns to the caller.
    Returned(u64),
    /// The call waits for another thread, which is next.
    Waits,
    /// It calls a function of the program first.
    CallsBack,
    /// The engine already holds the state to continue from, or has been
    /// stopped with a landing for the loop of the run it belongs to (one
    /// depth up when a shim computed it, this depth when a hook did).
    Resumed,
}

/// What a reentrant shim knows about its call: the same three facts an
/// [`ApiCall`] carries, without the borrows that would keep the environment
/// from running guest code.
pub(super) struct Reentrant {
    /// The API's registered name, for messages.
    pub name: String,
    /// Which register table the arguments arrived in.
    pub abi: CallAbi,
    /// RSP as the callee saw it on entry.
    pub entry_rsp: u64,
    /// The trampoline slot the call trapped at: the shim's own address, as
    /// the guest resolved it.
    pub site: u64,
    /// Bytes the callee pops on the way out — the `__stdcall` argument area
    /// in a 32-bit guest, zero on x64 — so a shim that continues its
    /// caller continues it with the stack a real `ret imm16` leaves.
    pub callee_pop: u64,
}

impl Reentrant {
    pub(super) fn arg(&self, engine: &mut GuestEngine, index: usize) -> Result<u64> {
        integer_argument(engine, self.abi, self.entry_rsp, index)
    }

    pub(super) fn fail(&self, detail: impl fmt::Display) -> EmulatorError {
        EmulatorError::HookError(format!("{}: {}", self.name, detail))
    }

    /// The caller's return address and its stack pointer once the call has
    /// returned, at the guest's width: a four-byte return address in a
    /// 32-bit guest, where the eight-byte read would take the first
    /// argument with it, and the callee's pop above it. **Measured**: the
    /// first draft continued `RaiseException`'s 32-bit caller four slots
    /// too low, and its `pop fs:[0]` took the exception code for a chain.
    fn caller_rip_and_rsp(&self, engine: &GuestEngine) -> Result<(u64, u64)> {
        let (rip, above_return) = if self.abi == CallAbi::Stdcall32 {
            let rip = u64::from(engine.memory.read_u32(self.entry_rsp)?);
            let rsp = self.entry_rsp.checked_add(4).ok_or_else(|| {
                self.fail(format!(
                    "the caller's stack pointer above {:#x} is not an address",
                    self.entry_rsp
                ))
            })?;
            (rip, rsp)
        } else {
            caller_rip_and_rsp_at(engine, self.entry_rsp).map_err(|error| self.fail(error))?
        };
        let rsp = above_return.checked_add(self.callee_pop).ok_or_else(|| {
            self.fail(format!(
                "the caller's stack pointer above {:#x} plus the callee's pop of {:#x} is not an address",
                above_return, self.callee_pop
            ))
        })?;
        Ok((rip, rsp))
    }

    /// The 64-bit-only rows' refusal of a 32-bit caller.
    fn refuse_32_bit(&self, environment: &WindowsEnvironment) -> Result<()> {
        if self.abi == CallAbi::Stdcall32
            || environment.layout.architecture() != ProcessArchitecture::X64
        {
            return Err(self.fail(MISSING_ON_32_BIT));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The plain shims: registration bookkeeping
// ---------------------------------------------------------------------------

/// `PVOID AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler)`.
pub fn add_vectored_exception_handler(call: &mut ApiCall<'_>) -> Result<u64> {
    let first = call.arg_u32(0)?;
    let handler = call.arg(1)?;
    if handler == 0 {
        return Err(call.fail(
            "Handler is NULL; a NULL vectored handler would be called at the next exception",
        ));
    }
    Ok(call
        .state_mut()
        .exceptions
        .add_vectored(first != 0, handler))
}

/// `ULONG RemoveVectoredExceptionHandler(PVOID Handle)`.
pub fn remove_vectored_exception_handler(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg(0)?;
    Ok(u64::from(
        call.state_mut().exceptions.remove_vectored(handle),
    ))
}

/// `LPTOP_LEVEL_EXCEPTION_FILTER SetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER lpTopLevelExceptionFilter)`:
/// the previous filter, `NULL` for none.
pub fn set_unhandled_exception_filter(call: &mut ApiCall<'_>) -> Result<u64> {
    let filter = call.arg(0)?;
    let previous = call.state().exceptions.unhandled_filter;
    call.state_mut().exceptions.unhandled_filter = filter;
    Ok(previous)
}

/// The handler a reentrant name is registered with, so the name has a slot,
/// an ABI and an implementation for the census; `invoke` routes the call to
/// the environment's method before this is reached.
pub fn reentrant_placeholder(call: &mut ApiCall<'_>) -> Result<u64> {
    Err(call.fail(
        "reached through the handler table rather than the environment's reentrant path; this shim calls guest code and is dispatched by name in WindowsEnvironment::invoke",
    ))
}

/// The names `invoke` routes to the environment rather than to the table,
/// upper-cased as the table keys are.
pub(super) const REENTRANT_NAMES: [&str; 11] = [
    "DBGBREAKPOINT",
    "DEBUGBREAK",
    "ENUMSYSTEMLOCALESEX",
    "ENUMSYSTEMLOCALESW",
    "INITONCEEXECUTEONCE",
    "RTLRUNONCEEXECUTEONCE",
    "__C_SPECIFIC_HANDLER",
    "RTLUNWINDEX",
    "RTLUNWIND",
    "RAISEEXCEPTION",
    "UNHANDLEDEXCEPTIONFILTER",
];

/// `FS:[0]`, the chain head, read out of the TEB and named when the page
/// cannot be read.
fn read_chain_head(engine: &GuestEngine, teb: u64, record: &ExceptionRecord) -> Result<u64> {
    engine.memory.read_u32(teb).map(u64::from).map_err(|error| {
        EmulatorError::HookError(format!(
            "dispatching {record}: NtTib.ExceptionList (FS:[0]) at {teb:#x} cannot be read: {error}"
        ))
    })
}

/// `Next` and `Handler` of the `EXCEPTION_REGISTRATION_RECORD` at `frame`,
/// record `walked` of the chain, named when the page cannot be read — a
/// record inside the stack's bounds on a page the dump did not capture, or
/// a guard page, is a refusal naming the record rather than the engine's
/// raw error.
fn read_registration(
    engine: &GuestEngine,
    frame: u64,
    walked: usize,
    record: &ExceptionRecord,
) -> Result<(u64, u64)> {
    let read = |what: &str, offset: u64| -> Result<u64> {
        let at = registration_field(frame, offset)?;
        engine.memory.read_u32(at).map(u64::from).map_err(|error| {
            EmulatorError::HookError(format!(
                "dispatching {record}: the EXCEPTION_REGISTRATION_RECORD at {frame:#x} (record {walked} of the FS:[0] chain) lies inside the thread's stack but its {what} at {at:#x} cannot be read: {error}"
            ))
        })
    };
    Ok((
        read("Next", REGISTRATION_NEXT)?,
        read("Handler", REGISTRATION_HANDLER)?,
    ))
}

/// A field of the `EXCEPTION_REGISTRATION_RECORD` at `frame`, checked.
fn registration_field(frame: u64, offset: u64) -> Result<u64> {
    frame.checked_add(offset).ok_or_else(|| {
        EmulatorError::HookError(format!(
            "the EXCEPTION_REGISTRATION_RECORD at {frame:#x} runs past the end of the address space"
        ))
    })
}

// ---------------------------------------------------------------------------
// DISPATCHER_CONTEXT and SCOPE_TABLE, in guest memory
// ---------------------------------------------------------------------------

/// A `DISPATCHER_CONTEXT` as written for a handler and read back by
/// `__C_specific_handler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DispatcherContext {
    control_pc: u64,
    image_base: u64,
    function_entry: u64,
    establisher_frame: u64,
    target_ip: u64,
    context_record: u64,
    language_handler: u64,
    handler_data: u64,
    scope_index: u32,
}

/// `EXCEPTION_POINTERS`' second field, checked.
fn pointers_field(address: u64, offset: u64) -> Result<u64> {
    address.checked_add(offset).ok_or_else(|| {
        EmulatorError::HookError(format!(
            "the EXCEPTION_POINTERS at {address:#x} runs past the end of the address space"
        ))
    })
}

fn dc_field(address: u64) -> impl Fn(u64) -> Result<u64> {
    move |offset: u64| {
        address.checked_add(offset).ok_or_else(|| {
            EmulatorError::HookError(format!(
                "the DISPATCHER_CONTEXT at {address:#x} runs past the end of the address space at offset {offset:#x}"
            ))
        })
    }
}

/// Why a dispatcher does not go through a frame whose unwind reads `register`
/// (module docs, step 3), after the words naming the frame.
fn rests_on_a_volatile_register(register: u8) -> String {
    format!(
        "reads volatile register {register} to find its caller, and what the host's dispatcher reads there is not the context's: its outcome changes from process to process and can be the process's death (measured), so the walk ends there"
    )
}

/// Why a dispatcher does not use the establisher frame of a frame that took it
/// from `register`, after the words naming the frame. The frame's caller may
/// not need the register, but a handler's argument and a target match do.
fn establisher_on_a_volatile_register(register: u8) -> String {
    format!(
        "takes its establisher frame from volatile register {register}, and what the host's dispatcher reads there is not the context's, so that value is neither handed to a handler nor compared to a target, and the walk ends there"
    )
}

fn write_dispatcher_context(
    memory: &mut dyn MemoryTrait,
    address: u64,
    dc: &DispatcherContext,
) -> Result<()> {
    let at = dc_field(address);
    memory.write_u64(at(DC_CONTROL_PC)?, dc.control_pc)?;
    memory.write_u64(at(DC_IMAGE_BASE)?, dc.image_base)?;
    memory.write_u64(at(DC_FUNCTION_ENTRY)?, dc.function_entry)?;
    memory.write_u64(at(DC_ESTABLISHER_FRAME)?, dc.establisher_frame)?;
    memory.write_u64(at(DC_TARGET_IP)?, dc.target_ip)?;
    memory.write_u64(at(DC_CONTEXT_RECORD)?, dc.context_record)?;
    memory.write_u64(at(DC_LANGUAGE_HANDLER)?, dc.language_handler)?;
    memory.write_u64(at(DC_HANDLER_DATA)?, dc.handler_data)?;
    memory.write_u64(at(DC_HISTORY_TABLE)?, 0)?;
    memory.write_u32(at(DC_SCOPE_INDEX)?, dc.scope_index)?;
    memory.write_u32(at(DC_SCOPE_INDEX + 4)?, 0)?;
    Ok(())
}

fn read_dispatcher_context(memory: &dyn MemoryTrait, address: u64) -> Result<DispatcherContext> {
    let at = dc_field(address);
    Ok(DispatcherContext {
        control_pc: memory.read_u64(at(DC_CONTROL_PC)?)?,
        image_base: memory.read_u64(at(DC_IMAGE_BASE)?)?,
        function_entry: memory.read_u64(at(DC_FUNCTION_ENTRY)?)?,
        establisher_frame: memory.read_u64(at(DC_ESTABLISHER_FRAME)?)?,
        target_ip: memory.read_u64(at(DC_TARGET_IP)?)?,
        context_record: memory.read_u64(at(DC_CONTEXT_RECORD)?)?,
        language_handler: memory.read_u64(at(DC_LANGUAGE_HANDLER)?)?,
        handler_data: memory.read_u64(at(DC_HANDLER_DATA)?)?,
        scope_index: memory.read_u32(at(DC_SCOPE_INDEX)?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum CounterPanicPoint {
        Dispatch,
        GuestCall,
    }
    thread_local! {
        static COUNTER_PANIC_POINT: std::cell::Cell<Option<CounterPanicPoint>> = const {
            std::cell::Cell::new(None)
        };
    }
    // One-shot, test-only panics before run_guest can catch and clean them up.
    pub(super) fn panic_at_counter_scope(point: CounterPanicPoint) {
        COUNTER_PANIC_POINT.with(|armed| {
            if armed.get() == Some(point) {
                armed.set(None);
                panic!("counter scope panic: {point:?}");
            }
        });
    }

    fn plain_hooks_counter_panic_then_fresh_run(point: CounterPanicPoint) {
        use crate::function_map::test_image::{CODE, build_file};
        let file = build_file(
            true,
            &[(".text", 0x1000, CODE, vec![0xcc, 0xc3, 0xc3])],
            &[],
            0x1000,
        );
        let process = crate::pe_process::PeProcess::from_bytes("counter-panic.dll", &file).unwrap();
        let mut executor = crate::FunctionExecutor::new(&process).unwrap();
        executor.install_windows_environment().unwrap();
        let start = process.image().base() + 0x1000;
        let sentinel = executor.vm_context.layout.return_sentinel();
        crate::CallingConvention::setup_fastcall(
            &mut executor.vm_context,
            vec![],
            sentinel,
            crate::ReturnKind::InRegister,
        )
        .unwrap();
        if point == CounterPanicPoint::GuestCall {
            executor
                .environment
                .as_mut()
                .unwrap()
                .state
                .exceptions
                .add_vectored(true, start + 2);
        }
        COUNTER_PANIC_POINT.with(|armed| {
            assert!(armed.replace(Some(point)).is_none());
        });
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut tracer = crate::tracer::InstructionTracer::new(false);
            let mut hooks = crate::ExecutionHooks::new(&process, &mut tracer, None)
                .with_environment(executor.environment.as_mut().unwrap());
            crate::ExecutionController::execute_with_hooks_outcome(
                &mut executor.vm_context.engine,
                start,
                sentinel,
                &mut hooks,
            )
        }))
        .expect_err("the armed counter checkpoint must panic");
        assert_eq!(
            panic.downcast_ref::<String>().unwrap(),
            &format!("counter scope panic: {point:?}")
        );
        COUNTER_PANIC_POINT.with(|armed| assert!(armed.get().is_none()));
        let state = &mut executor.environment.as_mut().unwrap().state.exceptions;
        assert_eq!(
            (state.owned_runs, state.depth, state.dispatch_nesting),
            (0, 0, 0),
            "{point:?}"
        );
        // An abandoned walk can retain these collections even after the
        // counters are restored. The next owned entry must clear all three.
        let context = ThreadContext::new_x64(0, 0);
        state.dispatch_frames.push(DispatchFrame {
            frame: 0x1000,
            owner_depth: 0,
            context: context.clone(),
            fault: (0, 0),
        });
        state.scope_bridges.push(ScopeBridge {
            sentinel: nested_sentinel(1),
            context,
            owner_depth: 0,
            frame: 0x1000,
        });
        state.chain_handlers.push((0x1000, 0, 0x800));
        executor.reset_call_stack();
        executor.execute_function(start + 1, vec![]).unwrap();
        let state = &executor.environment.as_ref().unwrap().state.exceptions;
        assert_eq!(
            (state.owned_runs, state.depth, state.dispatch_nesting),
            (0, 0, 0)
        );
        assert!(
            state.dispatch_frames.is_empty()
                && state.scope_bridges.is_empty()
                && state.chain_handlers.is_empty()
        );
    }

    #[test]
    fn plain_hooks_dispatch_counter_recovers_from_a_panic_before_a_handler_run() {
        plain_hooks_counter_panic_then_fresh_run(CounterPanicPoint::Dispatch);
    }
    #[test]
    fn plain_hooks_guest_call_counter_recovers_from_a_panic_before_run_guest() {
        plain_hooks_counter_panic_then_fresh_run(CounterPanicPoint::GuestCall);
    }

    #[test]
    fn a_known_bridge_frame_never_reads_the_fallback_guest_context() {
        let memory = remu64::OwnedMemory::new();
        let mut state = ExceptionState::default();
        let mut context = ThreadContext::new_x64(0, 0);
        context.rip = 0x1234;
        state.dispatch_frames.push(DispatchFrame {
            frame: 0x1000,
            owner_depth: 0,
            context,
            fault: (0, 0),
        });
        assert_eq!(
            state.bridge_context(&memory, 0x1000, 0xdead).unwrap().rip,
            0x1234
        );
        assert!(state.bridge_context(&memory, 0x2000, 0xdead).is_err());
    }

    #[test]
    fn a_null_unwind_target_crosses_all_executing_handler_owners() {
        let state = ExceptionState {
            depth: 4,
            chain_handlers: vec![(0x2000, 0, 0x1000), (0x1800, 2, 0x900)],
            ..ExceptionState::default()
        };
        assert_eq!(state.chain_owner_depth(0), 0);
        assert_eq!(state.chain_owner_depth(0x1900), 2);
        assert_eq!(state.chain_owner_depth(0x1700), 3);
    }

    #[test]
    fn public_exception_doors_strip_a_tagged_error_to_the_exact_message() {
        struct TaggedStop;
        impl HookManager<CowMemory<VmMemory>> for TaggedStop {
            fn on_code(
                &mut self,
                _: &mut GuestEngine,
                _: u64,
                _: usize,
            ) -> Result<remu64::HookAction> {
                let mut records = super::super::probe_assist::RunRecords::default();
                Err(records
                    .tag_error(EmulatorError::HookError("deliberate stop".into()))
                    .0)
            }
        }
        use crate::function_map::test_image::{CODE, build_file};
        for door in ["dispatch_exception", "on_interrupt_with", "call_guest"] {
            let file = build_file(true, &[(".text", 0x1000, CODE, vec![0xc3])], &[], 0x1000);
            let process = crate::pe_process::PeProcess::from_bytes("errors.dll", &file).unwrap();
            let mut executor = crate::FunctionExecutor::new(&process).unwrap();
            executor.install_windows_environment().unwrap();
            let handler = process.image().base() + 0x1000;
            let env = executor.environment.as_mut().unwrap();
            let engine = &mut executor.vm_context.engine;
            let purpose = if door == "call_guest" {
                "the direct call".to_owned()
            } else {
                format!("the vectored exception handler at {handler:#x}")
            };
            let error = match door {
                "call_guest" => env
                    .call_guest(engine, &mut TaggedStop, handler, &[], &purpose, None)
                    .unwrap_err(),
                "dispatch_exception" => {
                    env.state.exceptions.add_vectored(true, handler);
                    let context = context::capture(engine).unwrap();
                    env.dispatch_exception(
                        engine,
                        &mut TaggedStop,
                        ExceptionRecord::new(STATUS_BREAKPOINT, 0, handler),
                        context,
                    )
                    .unwrap_err()
                }
                "on_interrupt_with" => {
                    env.state.exceptions.add_vectored(true, handler);
                    engine.reg_write(Register::RIP, handler + 1);
                    env.on_interrupt_with(engine, 3, 1, &mut TaggedStop)
                        .unwrap_err()
                }
                _ => unreachable!(),
            };
            assert_eq!(
                error.to_string(),
                format!(
                    "Hook error: {purpose} (guest-call depth 1) failed: Hook error: deliberate stop"
                ),
                "{door}"
            );
        }
    }

    #[test]
    fn a_panic_inside_an_active_x86_handler_releases_dispatch_ownership() {
        struct PanicHandler {
            at: u64,
        }
        impl HookManager<CowMemory<VmMemory>> for PanicHandler {
            fn on_code(
                &mut self,
                _: &mut GuestEngine,
                at: u64,
                _: usize,
            ) -> Result<remu64::HookAction> {
                assert_ne!(at, self.at, "panic inside the active handler");
                Ok(remu64::HookAction::Continue)
            }
        }
        use crate::function_map::test_image::{CODE, build_file};
        let file = build_file(
            false,
            &[(".text", 0x1000, CODE, vec![0xcc, 0xc3, 0xc3])],
            &[],
            0x1000,
        );
        let process = crate::pe_process::PeProcess::from_bytes("panic.dll", &file).unwrap();
        let mut executor = crate::FunctionExecutor::new(&process).unwrap();
        executor.install_windows_environment().unwrap();
        let start = process.image().base() + 0x1000;
        let until = executor.vm_context.layout.return_sentinel();
        let env = executor.environment.as_mut().unwrap();
        let engine = &mut executor.vm_context.engine;
        let frame = engine.reg_read(Register::RSP) + 0x80;
        engine.memory.write_u32(frame, 0xffff_ffff).unwrap();
        engine
            .memory
            .write_u32(frame + 4, (start + 2) as u32)
            .unwrap();
        engine
            .memory
            .write_u32(env.state.teb, frame as u32)
            .unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env.run_guest(
                engine,
                &mut PanicHandler { at: start + 2 },
                start,
                until,
                "outer run",
            )
        }));
        assert!(result.is_err(), "the panic must occur in the guest handler");
        let state = &env.state.exceptions;
        assert_eq!(
            (state.owned_runs, state.depth, state.dispatch_nesting),
            (0, 0, 0)
        );
        assert!(
            state.chain_handlers.is_empty()
                && state.dispatch_frames.is_empty()
                && state.scope_bridges.is_empty()
        );
        engine.memory.write_u32(env.state.teb, 0xffff_ffff).unwrap();
        executor.reset_call_stack();
        executor
            .execute_win32_function(
                start + 1,
                crate::Abi::Cdecl32,
                vec![],
                crate::ReturnKind::InRegister,
            )
            .unwrap();
    }

    #[test]
    fn a_top_level_run_clears_handler_walk_state_after_a_caught_panic() {
        struct PanicHook;
        impl HookManager<CowMemory<VmMemory>> for PanicHook {
            fn on_code(
                &mut self,
                _: &mut GuestEngine,
                _: u64,
                _: usize,
            ) -> Result<remu64::HookAction> {
                panic!("caught hook panic");
            }
        }
        use crate::function_map::test_image::{CODE, build_file};
        let file = build_file(true, &[(".text", 0x1000, CODE, vec![0xc3])], &[], 0x1000);
        let process = crate::pe_process::PeProcess::from_bytes("state.dll", &file).unwrap();
        let mut executor = crate::FunctionExecutor::new(&process).unwrap();
        executor.install_windows_environment().unwrap();
        let env = executor.environment.as_mut().unwrap();
        let engine = &mut executor.vm_context.engine;
        let start = process.image().base() + 0x1000;
        let until = executor.vm_context.layout.return_sentinel();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env.run_guest(engine, &mut PanicHook, start, until, "panic test")
        }));
        assert!(panic.is_err());
        assert_eq!(env.state.exceptions.owned_runs, 0);
        let context = ThreadContext::new_x64(0, 0);
        // The abandoned handler walk may have left any of these entries.
        let state = &mut env.state.exceptions;
        state.dispatch_frames.push(DispatchFrame {
            frame: 0x1000,
            owner_depth: 0,
            context: context.clone(),
            fault: (0, 0),
        });
        state.scope_bridges.push(ScopeBridge {
            sentinel: nested_sentinel(1),
            context,
            owner_depth: 0,
            frame: 0x1000,
        });
        state.chain_handlers.push((0x1000, 0, 0x800));
        // Stale collections with idle counters are reset on the next entry;
        // a nonzero dispatch count instead means a walk is still active.
        env.run_guest(engine, &mut NoRest, start, start, "next run")
            .unwrap();
        let state = &env.state.exceptions;
        assert!(
            state.dispatch_frames.is_empty()
                && state.scope_bridges.is_empty()
                && state.chain_handlers.is_empty()
        );
        assert_eq!(
            (state.owned_runs, state.depth, state.dispatch_nesting),
            (0, 0, 0)
        );
    }

    #[test]
    fn a_bridge_walk_refuses_repeated_or_increasing_depth_hops() {
        let mut state = ExceptionState::default();
        let mut context = ThreadContext::new_x64(0, 0);
        context.rip = nested_sentinel(2);
        state.scope_bridges.push(ScopeBridge {
            sentinel: nested_sentinel(1),
            context: context.clone(),
            owner_depth: 1,
            frame: 0x1000,
        });
        context.rip = nested_sentinel(1);
        state.scope_bridges.push(ScopeBridge {
            sentinel: nested_sentinel(2),
            context,
            owner_depth: 0,
            frame: 0x2000,
        });
        let mut walk = BridgeWalk::new(3);
        let first = state
            .walk_bridge(nested_sentinel(1), &mut walk)
            .unwrap()
            .unwrap();
        let second = state
            .walk_bridge(first.context.rip, &mut walk)
            .unwrap()
            .unwrap();
        let error = state
            .walk_bridge(second.context.rip, &mut walk)
            .unwrap_err()
            .to_string();
        assert!(error.contains("scope-bridge cycle"));
        let mut walk = BridgeWalk::new(1);
        assert!(
            state.walk_bridge(nested_sentinel(1), &mut walk).is_err(),
            "run depth must decrease strictly"
        );
    }

    /// A handler registered with `First = 1` goes to the head; the rest keep
    /// registration order — the order the dispatcher calls them in.
    #[test]
    fn first_puts_a_vectored_handler_at_the_head() {
        let mut state = ExceptionState::default();
        let a = state.add_vectored(false, 0x1000);
        let b = state.add_vectored(false, 0x2000);
        let c = state.add_vectored(true, 0x3000);
        assert_eq!(
            state
                .vectored_handlers()
                .map(|(_, h)| h)
                .collect::<Vec<_>>(),
            vec![0x3000, 0x1000, 0x2000]
        );
        assert!(state.remove_vectored(b));
        assert!(
            !state.remove_vectored(b),
            "a handle removed twice is not found the second time"
        );
        assert_eq!(
            state
                .vectored_handlers()
                .map(|(_, h)| h)
                .collect::<Vec<_>>(),
            vec![0x3000, 0x1000]
        );
        assert_ne!(a, c);
    }

    /// The bound every counted operation on the vectored list is held to:
    /// `c · log2(n) + k` comparisons. A B-tree node is searched linearly, up
    /// to eleven keys, so `c` is sixteen (eleven, rounded up to leave room
    /// for a split); `k` covers the lookups a small map makes.
    fn log_bound(n: usize) -> u64 {
        16 * u64::from(usize::BITS - n.leading_zeros()) + 16
    }

    /// The counters of this thread, as `(comparisons, entries read)`.
    fn work() -> (u64, u64) {
        ExceptionState::__vectored_work_for_tests()
    }

    /// C1 (task H2-C): a million registrations at the head, each one's
    /// counted work held to `c · log2(n) + k`. The `Vec` this replaced moved
    /// every entry for each of them. Two more guards: the counters must see
    /// every add (a list that stops going through [`Seq`] is not the design,
    /// and counts nothing), and the whole run has a deadline that fails
    /// rather than waits — a quadratic list does not finish a million head
    /// inserts in any time a test can spend.
    #[test]
    fn a_million_registrations_at_the_head_each_cost_logarithmic_work() {
        const ADDS: usize = 1_000_000;
        const DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);
        let started = std::time::Instant::now();
        let mut state = ExceptionState::default();
        let mut worst = (0u64, 0usize);
        for n in 0..ADDS {
            let (before, _) = work();
            state.add_vectored(true, 0x1000 + n as u64);
            let (after, _) = work();
            let spent = after - before;
            if n > 0 {
                assert!(
                    spent >= 1,
                    "registration {n} at the head compared no positions: the list no longer goes through Seq, so this test measures nothing"
                );
            }
            assert!(
                spent <= log_bound(n + 1),
                "registration {n} at the head cost {spent} comparisons, above {} = 16*log2(n)+16: a head insert is no longer logarithmic",
                log_bound(n + 1)
            );
            if spent > worst.0 {
                worst = (spent, n);
            }
            if n % 4096 == 0 {
                assert!(
                    started.elapsed() < DEADLINE,
                    "{n} registrations at the head took {:.1} s, past the {} s deadline: a head insert is no longer logarithmic",
                    started.elapsed().as_secs_f64(),
                    DEADLINE.as_secs()
                );
            }
        }
        assert_eq!(state.vectored_len(), ADDS);
        eprintln!(
            "C1: {ADDS} head registrations in {:.2} s, the most any one cost is {} comparisons (at n = {})",
            started.elapsed().as_secs_f64(),
            worst.0,
            worst.1
        );
        // The head is the last one registered.
        let (_, first) = state.vectored.next_after(None).expect("a handler");
        assert_eq!(first, 0x1000 + ADDS as u64 - 1);
    }

    /// C2 (task H2-C): removal by handle is counted logarithmic too, from a
    /// list of 2^17 entries mixed at both ends, removing from the middle.
    #[test]
    fn removing_a_handler_by_handle_costs_logarithmic_work() {
        const N: usize = 1 << 17;
        let mut state = ExceptionState::default();
        let handles: Vec<u64> = (0..N)
            .map(|i| state.add_vectored(i % 2 == 0, 0x1000 + i as u64))
            .collect();
        for (i, &handle) in handles.iter().enumerate().skip(N / 3).step_by(7) {
            let (before, read_before) = work();
            assert!(state.remove_vectored(handle));
            let (after, read_after) = work();
            let live = N - (i - N / 3) / 7;
            assert!(
                after - before <= log_bound(live),
                "removing handle {handle:#x} cost {} comparisons, above {}",
                after - before,
                log_bound(live)
            );
            assert!(
                after > before,
                "a removal compared no positions: the list no longer goes through Seq"
            );
            assert_eq!(read_after, read_before, "a removal copies no entry out");
        }
    }

    /// O-V (e), a handler that removes itself during its own call.
    #[test]
    fn a_handler_that_removes_itself_is_followed_by_the_next_one() {
        // O-V (e): A, B, C; A's call removes A. The dispatch goes on to B.
        let mut state = ExceptionState::default();
        let a = state.add_vectored(false, 0xA);
        state.add_vectored(false, 0xB);
        state.add_vectored(false, 0xC);
        let (at_a, first) = state.vectored.next_after(None).unwrap();
        assert_eq!(first, 0xA);
        state.vectored.begin_call(at_a);
        assert!(state.remove_vectored(a));
        assert_eq!(state.vectored.end_call(at_a), Ok(()));
        assert_eq!(
            state.vectored.next_after(Some(at_a)).map(|(_, h)| h),
            Some(0xB),
            "the cursor's own entry is gone and the next one follows"
        );
        assert_eq!(
            state
                .vectored_handlers()
                .map(|(_, h)| h)
                .collect::<Vec<_>>(),
            vec![0xB, 0xC]
        );
    }

    /// O-V `double` (fix round 2, N1): B removes itself twice inside its own
    /// call. Both removals answer `true`, the second unlinks it at once (a
    /// nested dispatch no longer meets it), and the end of the call is the
    /// host's fail-fast: `end_call` answers `Err`. A third removal finds
    /// nothing.
    #[test]
    fn a_handler_removed_twice_during_its_own_call_is_unlinked_and_the_call_end_is_torn() {
        let mut state = ExceptionState::default();
        state.add_vectored(false, 0xA);
        let b = state.add_vectored(false, 0xB);
        state.add_vectored(false, 0xC);
        let (at_a, _) = state.vectored.next_after(None).unwrap();
        let (at_b, _) = state.vectored.next_after(Some(at_a)).unwrap();
        state.vectored.begin_call(at_b);
        assert!(state.remove_vectored(b), "the first removal");
        assert_eq!(state.vectored_len(), 3, "still linked after one");
        assert!(state.remove_vectored(b), "the second removal answers 1 too");
        assert_eq!(state.vectored_len(), 2, "unlinked by the second");
        assert!(!state.remove_vectored(b), "a third finds nothing");
        let mut nested = Vec::new();
        let mut cursor = None;
        while let Some((at, handler)) = state.vectored.next_after(cursor) {
            nested.push(handler);
            cursor = Some(at);
        }
        assert_eq!(nested, vec![0xA, 0xC], "the nested dispatch skips B");
        assert_eq!(state.vectored.end_call(at_b), Err(()));
        assert_eq!(
            state.vectored.end_call(at_b),
            Ok(()),
            "reported once, not left behind"
        );
    }

    /// O-V (f): B removes itself inside its own call and raises; the nested
    /// dispatch still calls B, and B is unlinked only when its outer call
    /// returns — then the outer dispatch goes on to C.
    #[test]
    fn a_handler_removed_during_its_own_call_stays_until_the_call_returns() {
        let mut state = ExceptionState::default();
        state.add_vectored(false, 0xA);
        let b = state.add_vectored(false, 0xB);
        state.add_vectored(false, 0xC);
        let (at_a, _) = state.vectored.next_after(None).unwrap();
        let (at_b, second) = state.vectored.next_after(Some(at_a)).unwrap();
        assert_eq!(second, 0xB);
        state.vectored.begin_call(at_b);
        assert!(state.remove_vectored(b));

        // The nested dispatch, from the start, calling each handler it meets.
        let mut nested = Vec::new();
        let mut cursor = None;
        while let Some((at, handler)) = state.vectored.next_after(cursor) {
            state.vectored.begin_call(at);
            nested.push(handler);
            assert_eq!(state.vectored.end_call(at), Ok(()));
            cursor = Some(at);
        }
        assert_eq!(
            nested,
            vec![0xA, 0xB, 0xC],
            "B is still linked while it runs"
        );
        assert_eq!(state.vectored_len(), 3);

        assert_eq!(state.vectored.end_call(at_b), Ok(()));
        assert_eq!(
            state.vectored_len(),
            2,
            "unlinked when its own call returned"
        );
        assert_eq!(
            state.vectored.next_after(Some(at_b)).map(|(_, h)| h),
            Some(0xC)
        );
    }

    /// The cursor's rule, which is the host's (O-V): a handler removed after
    /// the cursor is skipped, one added at the tail is reached, one added at
    /// the head is not.
    #[test]
    fn a_dispatch_reads_the_list_as_it_is_now() {
        let mut state = ExceptionState::default();
        let _a = state.add_vectored(false, 0xA);
        let b = state.add_vectored(false, 0xB);
        let _c = state.add_vectored(false, 0xC);
        let (at_a, first) = state.vectored.next_after(None).unwrap();
        assert_eq!(first, 0xA);
        assert!(state.remove_vectored(b));
        state.add_vectored(false, 0xD);
        state.add_vectored(true, 0xE);
        let mut called = Vec::new();
        let mut cursor = Some(at_a);
        while let Some((at, handler)) = state.vectored.next_after(cursor) {
            called.push(handler);
            cursor = Some(at);
        }
        assert_eq!(called, vec![0xC, 0xD]);
        assert_eq!(
            state
                .vectored_handlers()
                .map(|(_, h)| h)
                .collect::<Vec<_>>(),
            vec![0xE, 0xA, 0xC, 0xD]
        );
    }

    /// The sentinels are distinct per depth and from the executor's own, and
    /// every one of them is recognised as a sentinel.
    #[test]
    fn nested_sentinels_are_distinct_and_recognised() {
        let mut seen = std::collections::BTreeSet::new();
        seen.insert(RETURN_SENTINEL_64);
        for depth in 1..=MAX_GUEST_CALL_DEPTH {
            assert!(
                seen.insert(nested_sentinel(depth)),
                "depth {depth} repeats a sentinel"
            );
            assert!(is_sentinel(nested_sentinel(depth)));
        }
        assert!(is_sentinel(RETURN_SENTINEL_64));
        assert!(!is_sentinel(0x1000));
    }

    // `the_guest_layouts_are_the_headers` was here. The three claims it made
    // are `const _: () = assert!(...)` beside the constants themselves now:
    // arithmetic between `const`s needs a compiler, not a test run.

    /// The fault rows the engine can raise map to the statuses the host
    /// reports; an engine gap maps to nothing.
    #[test]
    fn engine_errors_map_to_measured_statuses_or_to_nothing() {
        let site = 0x4000;
        let write = EmulatorError::UnmappedMemory {
            address: 0,
            size: 4,
            kind: AccessKind::Write,
        };
        let record = record_for_fault(&write, site, site + 6).unwrap();
        assert_eq!(record.code, STATUS_ACCESS_VIOLATION);
        assert_eq!(record.address, site);
        assert_eq!(record.information, vec![EXCEPTION_WRITE_FAULT, 0]);
        let fetch = EmulatorError::UnmappedMemory {
            address: 0x9000,
            size: 16,
            kind: AccessKind::Fetch,
        };
        let record = record_for_fault(&fetch, site, 0x9000).unwrap();
        assert_eq!(record.address, 0x9000);
        assert_eq!(record.information, vec![EXCEPTION_EXECUTE_FAULT, 0x9000]);
        assert_eq!(
            record_for_fault(&EmulatorError::InvalidOpcode, site, site + 2)
                .unwrap()
                .code,
            STATUS_ILLEGAL_INSTRUCTION
        );
        assert_eq!(
            record_for_fault(&EmulatorError::DivisionByZero, site, site + 2)
                .unwrap()
                .code,
            STATUS_INTEGER_DIVIDE_BY_ZERO
        );
        assert_eq!(
            record_for_fault(
                &EmulatorError::FaultsInUserMode("Cli (#GP: I/O privilege level)".into()),
                site,
                site + 1
            )
            .unwrap()
            .code,
            STATUS_PRIVILEGED_INSTRUCTION
        );
        assert!(
            record_for_fault(
                &EmulatorError::UnsupportedInstruction("VFOO".into()),
                site,
                site
            )
            .is_none(),
            "an engine gap is not a guest exception"
        );
        assert!(record_for_fault(&EmulatorError::HookError("x".into()), site, site).is_none());
    }

    /// The x86 layouts are `winnt.h`'s: the record is 80 bytes with the
    /// parameters at 20, the registration record two pointers; and the
    /// 32-bit sentinels fit a 32-bit return address, are distinct per depth
    /// and from the executor's, and are not the 64-bit ones.
    #[test]
    fn the_x86_guest_layouts_and_sentinels_are_the_headers() {
        assert_eq!(RECORD32_INFORMATION + 15 * 4, EXCEPTION_RECORD32_SIZE);
        assert_eq!(REGISTRATION_HANDLER + 4, EXCEPTION_REGISTRATION_RECORD_SIZE);
        let mut seen = std::collections::BTreeSet::new();
        seen.insert(RETURN_SENTINEL_32);
        for depth in 1..=MAX_GUEST_CALL_DEPTH {
            let sentinel = nested_sentinel_32(depth);
            assert!(
                sentinel <= 0xFFFF_FFFF,
                "depth {depth} is no 32-bit address"
            );
            assert!(seen.insert(sentinel), "depth {depth} repeats a sentinel");
            assert!(is_sentinel_32(sentinel));
            assert!(!is_sentinel(sentinel));
        }
        assert!(is_sentinel_32(RETURN_SENTINEL_32));
        assert!(!is_sentinel_32(RETURN_SENTINEL_64));
        assert!(!is_sentinel_32(EXCEPTION_CHAIN_END));
    }

    /// An x86 record round-trips at four bytes a field, and one built for
    /// a 64-bit guest — a parameter that does not fit — is refused by name
    /// rather than truncated.
    #[test]
    fn an_x86_record_round_trips_and_a_wide_one_is_refused() {
        let mut memory = remu64::OwnedMemory::new();
        memory.map(0x1000, 0x1000, remu64::Permission::ALL).unwrap();
        let mut record = ExceptionRecord::new(STATUS_ACCESS_VIOLATION, 0, 0x4001);
        record.information = vec![1, 0x10];
        record.write_x86(&mut memory, 0x1000).unwrap();
        assert_eq!(
            memory
                .read_u32(0x1000 + RECORD32_NUMBER_PARAMETERS)
                .unwrap(),
            2
        );
        assert_eq!(
            memory.read_u32(0x1000 + RECORD32_INFORMATION + 4).unwrap(),
            0x10
        );
        assert_eq!(ExceptionRecord::read_x86(&memory, 0x1000).unwrap(), record);
        record.information = vec![1, 0x1_0000_0000];
        let error = record
            .write_x86(&mut memory, 0x1000)
            .expect_err("a parameter wider than four bytes is not an x86 record")
            .to_string();
        assert!(
            error.contains("does not fit in four bytes"),
            "the refusal must name the width: {error}"
        );
    }

    /// A record round-trips through guest memory, parameters included, and
    /// its display names the status.
    #[test]
    fn a_record_round_trips_through_guest_memory() {
        let mut memory = remu64::OwnedMemory::new();
        memory.map(0x1000, 0x1000, remu64::Permission::ALL).unwrap();
        let mut record = ExceptionRecord::new(STATUS_ACCESS_VIOLATION, 0, 0x4001);
        record.information = vec![1, 0x10];
        record.write(&mut memory, 0x1000).unwrap();
        let back = ExceptionRecord::read(&memory, 0x1000).unwrap();
        assert_eq!(back, record);
        assert!(
            back.to_string()
                .starts_with("STATUS_ACCESS_VIOLATION (0xc0000005) at 0x4001")
        );
    }
}
