//! Event Tracing for Windows: the provider side, on a machine where no session
//! is listening.
//!
//! # Why this is an implementation and not a stub
//!
//! `docs/plans/production.md`'s X10 item deferred these four names — with
//! `EtwTraceMessage` at 887 entry points by depth, `EtwEventRegister` 558,
//! `EventWriteTransfer` 525, `EtwEventWriteTransfer` 485 — *on cost, not on
//! principle*: "with no session enabled the host really does return
//! `ERROR_SUCCESS` and discard every write, so there is a correct answer here."
//!
//! That is the whole argument for this module. An emulated machine has no ETW
//! session, no consumer and no controller, and that is not a limitation being
//! papered over: it is a **fact about the emulated machine**, in exactly the
//! sense that "no debugger is attached" is a fact `IsDebuggerPresent` already
//! answers, and "the TSC is a counter, not the host clock" is one
//! [`clock`](super::clock) already answers. A provider running on a real
//! Windows box with nothing tracing it gets precisely the answers below.
//!
//! So there is no plausible-zero here. Every value this module returns is what
//! a real, unenabled provider is told, and a guest that branches on any of them
//! takes the same branch it would take on Windows.
//!
//! # Every answer was measured on a live host, not read out of MSDN
//!
//! A throwaway probe called the genuine `ntdll` and `advapi32` entry points
//! with a provider GUID no session on the machine has ever heard of, and the
//! table below is what came back. `rdex/tests/winapi_host_oracle.rs` re-takes
//! it at test time — every row but the last, which is host policy and is
//! handled below — so nothing here is a number this file decided:
//!
//! | call | returns | `GetLastError` |
//! |---|---|---|
//! | `EtwEventRegister(guid, cb, ctx, &h)` | `ERROR_SUCCESS` and a nonzero `h` | **untouched** |
//! | `EtwEventRegister(NULL, …, &h)` | `ERROR_INVALID_PARAMETER` (87), `h` **untouched** | 87 |
//! | `EtwEventRegister(guid, …, NULL)` | `ERROR_INVALID_PARAMETER` (87) | 87 |
//! | `EtwEventRegister` with [`ETW_REGISTRATIONS_PER_PROCESS`] held (`tests/guest_limits_host_oracle.rs`, O-E) | `ERROR_OUTOFMEMORY` (14), `h` **written with 0** | 14 |
//! | `EtwEventUnregister(live h)` | `ERROR_SUCCESS` | **untouched** |
//! | `EtwEventUnregister(0)` / a dead `h` | `ERROR_INVALID_HANDLE` (6) | 6 |
//! | `EtwEventEnabled(anything, anything)` | `FALSE` | **untouched** |
//! | `EventProviderEnabled(anything, …)` | `FALSE` | **untouched** |
//! | `EtwEventWrite(live h, desc, …)` | `ERROR_SUCCESS` | **untouched** |
//! | `EtwEventWrite(0, …)` | `ERROR_INVALID_HANDLE` (6) | — |
//! | `EtwEventWrite(live h, NULL desc, …)` | `ERROR_INVALID_PARAMETER` (87) | — |
//! | `EtwTraceMessage(0, …)` | `ERROR_INVALID_HANDLE` (6) | **untouched** |
//! | `EtwTraceMessage(nonzero, …)` | *a fact about the host's own sessions* — see below | **untouched** |
//!
//! **The success paths leave `GetLastError` alone** — a guest that writes an
//! event between a failing call and its `GetLastError` must still read the
//! original code, which is the same rule
//! [`local_heap`](super::local_heap)'s `LocalFree` was measured under.
//!
//! # The row that had to be taken back out, and how
//!
//! The last row of that table said `ERROR_WMI_INSTANCE_NOT_FOUND` (4201) at
//! first, because one probe with `0xffff_ffff_ffff_ffff` answered 4201 where
//! zero answered 6, and "a stale handle is a different error from no handle"
//! is a tidy story. Widening the probe to twenty-four handle values destroyed
//! it: `0x10` answered **`ERROR_SUCCESS`**, `2` and `3` answered
//! `ERROR_ACCESS_DENIED`, and `0x1234_5678` answered 6. A `TRACEHANDLE` is a
//! **logger id**, and those were this machine's own running trace sessions.
//!
//! So the host's answer to a nonzero handle is a property of what is tracing on
//! the host at that moment, and reproducing 4201 would have been reproducing
//! one bit pattern on one machine on one day — the shape of mistake
//! `docs/plans/production.md` records under "both bugs were in the comparison
//! rather than the subject". [`ERROR_WMI_INSTANCE_NOT_FOUND`] is kept as a
//! named constant with that sweep in its doc, and is never returned.
//!
//! # The descriptor array is never read, and that is the point
//!
//! `EventWriteTransfer` takes a `PEVENT_DATA_DESCRIPTOR` array whose entries
//! are `(pointer, size)` pairs, and decoding one is the cost the plan item said
//! stopped the previous wave. It does not have to be paid, because **an
//! unenabled provider does not read it either**: the write is discarded before
//! the payload is looked at. Reading the array here would be emulating work
//! Windows does not do, and would turn a guest's stale payload pointer into a
//! fault the host would never raise.
//!
//! What *is* read is the descriptor pointer itself, because the host
//! distinguishes a null one (`ERROR_INVALID_PARAMETER`) from a real one, and a
//! guest can see the difference.
//!
//! # `EtwTraceMessage` is variadic, and that is a `ShimAbi` question
//!
//! `ULONG EtwTraceMessage(TRACEHANDLE, ULONG, LPCGUID, USHORT, ...)` is the
//! only variadic name in this crate's shim set. A variadic Win32 entry point is
//! `__cdecl` — the caller pops, because only the caller knows how many
//! arguments it pushed — so it registers as [`ShimAbi::Cdecl`](super::ShimAbi)
//! and the trampoline pops nothing. That is checked two-sidedly by
//! `rdex/tests/win32_abi_oracle.rs`: `ntdll.lib` carries `_EtwTraceMessage`
//! undecorated and carries **no** `_EtwTraceMessage@N`, which is what
//! `__cdecl` looks like and what `__stdcall` cannot look like.
//!
//! # `REGHANDLE` is eight bytes at both widths, which is the trap
//!
//! Every other parameter in this crate's shim set is pointer-shaped: four bytes
//! in a 32-bit guest, eight in a 64-bit one, one argument slot either way.
//! `REGHANDLE` and `TRACEHANDLE` are `ULONGLONG` — **eight bytes in a 32-bit
//! guest too**, so they occupy *two* `__stdcall` slots there and every
//! parameter after one is displaced. `EventUnregister` takes one argument and
//! is decorated `_EventUnregister@8`; `EventWriteTransfer` takes six and is
//! `@28`.
//!
//! Two things follow, and both are load-bearing:
//!
//! * the registered counts are **slot** counts, not parameter counts, which is
//!   what [`ShimAbi::stdcall`](super::ShimAbi::stdcall) has always meant and
//!   what the host's decoration checks; and
//! * a handler reads one with [`ApiCall::arg_u64`](super::ApiCall::arg_u64),
//!   which joins the two slots in a 32-bit guest and reads the single register
//!   in a 64-bit one. Using [`arg`](super::ApiCall::arg) instead would see the
//!   low half of the handle and then read every later argument one slot early —
//!   silently, and only at 32 bits.
//!
//! # What is *not* here
//!
//! * **The enable callback is never invoked**, which is correct rather than a
//!   shortcut: the callback fires when a *session* enables the provider, and
//!   there is no session. This is not [`InitOnceExecuteOnce`](super)'s problem,
//!   where the callback is the whole contract; here not calling it is what the
//!   host does.
//! * **`EtwEventSetInformation` and `EtwEventActivityIdControl` are declined.**
//!   The first answered a probe with `ERROR_FILE_CORRUPT` (1392) for an
//!   information class it did not like, so its answer is a function of the
//!   class and the schema blob rather than of "no session", and there is no one
//!   value that is honest. The second *generates identifiers* — it returned a
//!   fresh GUID for `EVENT_ACTIVITY_CTRL_CREATE_ID` — which is per-thread state
//!   with a real contract, not a discard. Neither is reached by an entry point
//!   in the coverage sample, so declining them costs nothing measurable.
//! * **The controller side** — `StartTrace`, `ControlTrace`,
//!   `GetTraceLoggerHandle` — is absent, which is why every logger handle a
//!   guest can hold is one this machine has no session for. That is the fact
//!   `trace_message` reports.

use std::collections::BTreeMap;

use remu64::Result;
use remu64::memory::MemoryTrait as _;

use super::ApiCall;

/// `ERROR_SUCCESS`. An unenabled provider's registration, write and
/// unregistration all answer this.
pub const ERROR_SUCCESS: u32 = 0;

/// `ERROR_INVALID_HANDLE`, measured as the answer to `EtwEventUnregister(0)`,
/// `EtwEventWrite(0, …)` and `EtwTraceMessage(0, …)`.
pub const ERROR_INVALID_HANDLE: u32 = 6;

/// `ERROR_INVALID_PARAMETER`, measured as the answer to a null provider GUID, a
/// null `PREGHANDLE`, and a null `PCEVENT_DESCRIPTOR` on a live handle.
pub const ERROR_INVALID_PARAMETER: u32 = 87;

/// `ERROR_WMI_INSTANCE_NOT_FOUND`, which this module **does not return**, and
/// which is here because the reason it does not is the most interesting thing
/// measured on the way to writing it.
///
/// A first probe asked the host `EtwTraceMessage(0xffff_ffff_ffff_ffff, …)`,
/// got 4201 where a zero handle got 6, and the obvious conclusion was that the
/// two shapes are different answers worth reproducing. A wider sweep — the
/// same call over twenty-four handle values — says otherwise:
///
/// ```text
/// 0x0000000000000000 -> 6      0x0000000012345678 -> 6
/// 0x0000000000000001 -> 6      0x00000000ffffffff -> 4201
/// 0x0000000000000002 -> 5      0x0000000100000000 -> 6
/// 0x0000000000000003 -> 5      0x123456789abcdef0 -> 6
/// 0x0000000000000010 -> 0      0xffffffffffffffff -> 4201
/// 0x00000000000000ff -> 6      0x7fffffffffffffff -> 4201
/// ```
///
/// A `TRACEHANDLE` is a **logger id**, and small ones index the sessions this
/// machine is actually running: `0x10` answered `ERROR_SUCCESS` because it hit
/// a live session, and `2` and `3` answered `ERROR_ACCESS_DENIED` because they
/// hit sessions this process may not write to. So the host's answer to a
/// nonzero handle is a fact about **which trace sessions this host has running
/// right now** — not about the API, and not about anything an emulated machine
/// with no sessions could reproduce.
///
/// Reproducing 4201 would have been reproducing the behaviour of one bit
/// pattern on one machine on one day. See [`trace_message`] for what is
/// returned instead and why that is the honest answer.
pub const ERROR_WMI_INSTANCE_NOT_FOUND: u32 = 4201;

/// `ERROR_OUTOFMEMORY`: what `EventRegister` **returns** — and sets as the
/// last error — once the process holds [`ETW_REGISTRATIONS_PER_PROCESS`]
/// registrations. Measured; see there.
pub const ERROR_OUTOFMEMORY: u32 = 14;

/// How many ETW provider registrations one process can hold: 2,047, as the
/// host counts them.
///
/// Measured by `tests/guest_limits_host_oracle.rs` (O-E, three children of
/// the test binary, 2026-09-24, Windows 10.0.26200 x64). Each child counts
/// its own registrations the way the host lists them —
/// `EnumerateTraceGuidsEx`, every provider GUID on the machine and each one's
/// instances whose `Pid` is the child — then calls `EventRegister` until it
/// fails:
///
/// | leg | held before | successes | held at the failure | status, last error |
/// |---|---|---|---|---|
/// | one GUID throughout | 18 | 2,029 | 2,047 | 14, 14 |
/// | a new GUID each call | 18 | 2,029 | 2,047 | 14, 14 |
/// | 100 of one GUID first, then another | 118 | 1,929 | 2,047 | 14, 14 |
///
/// So the limit is **per process, not per GUID**, and it is the same count
/// every time: the next registration fails when the process holds 2,047.
/// (The outside measurement the design started from saw 2,026 successes in
/// a C program, the same pool with 21 already held.) One unregistration frees
/// exactly one: the next `EventRegister` succeeds and the one after fails
/// again. Whether the host's pool is 2,048 with one registration its own
/// listing does not show cannot be told from outside, and makes no
/// difference to a guest: what a guest sees is how many calls succeed.
///
/// On the failing call the host **writes zero** into the `REGHANDLE`
/// out-parameter (a sentinel written first was overwritten with `0` in all
/// three legs) — unlike the null-argument failures, which leave it alone.
/// The design expected the opposite; the host overruled it.
///
/// Not in `crate::limits`: a Windows fact a guest can observe, not a
/// ceiling on what a reader allocates.
pub const ETW_REGISTRATIONS_PER_PROCESS: usize = 2047;

/// How many registrations a guest's process is taken to hold before the
/// guest makes its first: 19, what the oracle's fresh child on 26300.9818
/// holds, so a guest gets 2,028 successes. The earlier table above measured
/// 18 registrations on the previous host.
///
/// Re-measured 2026-11-09 on 26300.9818: unmodified 7b5485bb and this batch
/// both start with 19 (was 18); the 2,047-registration pool and every host
/// response match. This is an input re-record, not a larger resource cap.
///
/// A **declared divergence**: a dumped process held however many its DLLs
/// had registered, and a minidump does not record that number, so no dump
/// can say. A process that loaded more DLLs than a bare one holds more, and
/// its guest code would see fewer successes than this gives it.
pub const ETW_REGISTRATIONS_HELD_AT_START: usize = 19;

/// Bytes of a `GUID`, which is what a `LPCGUID` parameter points at.
pub const GUID_SIZE: u64 = 16;

/// The first `REGHANDLE` this environment hands out.
///
/// Deliberately a value with **both halves nonzero**. The host's own handles
/// look like `0x0000001a00000161`, and a shim that read a `REGHANDLE` out of a
/// single 32-bit argument slot would round-trip a low-half-only value
/// perfectly. A base that fills the high half means a 32-bit guest which
/// registers and then unregisters is a check of the two-slot read rather than
/// of nothing.
pub const FIRST_REGISTRATION_HANDLE: u64 = 0x0000_00E7_0000_0001;

/// Stride between successive handles, so two registrations are never one apart
/// by accident and a guest that treats the handle as an index gets a number
/// that plainly is not one.
pub const REGISTRATION_HANDLE_STRIDE: u64 = 0x10;

/// Why [`EtwProviders::register`] made no registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterRefusal {
    /// The process holds [`ETW_REGISTRATIONS_PER_PROCESS`] registrations:
    /// the host's [`ERROR_OUTOFMEMORY`].
    PoolFull,
    /// The handle numbering would wrap. Not a Windows answer — handles here
    /// are never reused, so the run stops naming it; reaching it takes about
    /// 2^60 registrations.
    HandlesExhausted,
}

/// The provider registrations a guest currently holds.
///
/// Kept out of guest memory, like the heap's bookkeeping and unlike the
/// critical-section structures: `REGHANDLE` is opaque on Windows too — nothing
/// documents a layout behind it — so there is no field a guest could read and
/// no reason to invent one.
///
/// `Clone` (task R21): restored before every function probe.
#[derive(Debug, Clone)]
pub struct EtwProviders {
    /// Live handle to the provider GUID it was registered with, as raw bytes.
    ///
    /// The GUID is kept for the failure messages: "this handle was registered
    /// for {guid}" is a more useful line in a trace than a bare number, and it
    /// costs sixteen bytes per registration.
    live: BTreeMap<u64, [u8; GUID_SIZE as usize]>,
    /// The next handle to hand out. Monotonic — a handle is never reused, so a
    /// use-after-unregister is `ERROR_INVALID_HANDLE` rather than a silent hit
    /// on somebody else's registration.
    next: u64,
    /// Registrations the process is taken to hold that are not the guest's;
    /// see [`ETW_REGISTRATIONS_HELD_AT_START`].
    held_at_start: usize,
}

impl Default for EtwProviders {
    fn default() -> Self {
        Self::new()
    }
}

impl EtwProviders {
    /// An environment with no provider of the guest's registered, in a
    /// process holding [`ETW_REGISTRATIONS_HELD_AT_START`] — which is where
    /// every run starts.
    pub fn new() -> Self {
        Self {
            live: BTreeMap::new(),
            next: FIRST_REGISTRATION_HANDLE,
            held_at_start: ETW_REGISTRATIONS_HELD_AT_START,
        }
    }

    /// **Test door.** A pool whose process is taken to start with `held`
    /// registrations rather than [`ETW_REGISTRATIONS_HELD_AT_START`] — so the
    /// host oracle can hold the emulator to a host child's shape at that
    /// child's own measured start-up count, which a Windows update or a DLL
    /// the test binary loads can move (`tests/guest_limits_host_oracle.rs`,
    /// O-E). Not part of the API.
    #[doc(hidden)]
    pub fn __with_held_at_start_for_tests(held: usize) -> Self {
        Self {
            held_at_start: held,
            ..Self::new()
        }
    }

    /// How many registrations the process holds, the guest's and the ones it
    /// started with: the count [`ETW_REGISTRATIONS_PER_PROCESS`] is held
    /// against.
    pub fn held(&self) -> usize {
        self.held_at_start + self.live.len()
    }

    /// Record a registration and return the handle the guest will hold, or
    /// why there is none.
    pub fn register(
        &mut self,
        provider: [u8; GUID_SIZE as usize],
    ) -> std::result::Result<u64, RegisterRefusal> {
        if self.held() >= ETW_REGISTRATIONS_PER_PROCESS {
            return Err(RegisterRefusal::PoolFull);
        }
        let handle = self.next;
        self.next = self
            .next
            .checked_add(REGISTRATION_HANDLE_STRIDE)
            .ok_or(RegisterRefusal::HandlesExhausted)?;
        self.live.insert(handle, provider);
        Ok(handle)
    }

    /// Forget a registration. `false` when the handle was never live, or was
    /// unregistered already — which is the host's `ERROR_INVALID_HANDLE`.
    pub fn unregister(&mut self, handle: u64) -> bool {
        self.live.remove(&handle).is_some()
    }

    /// Whether `handle` is a live registration.
    pub fn is_live(&self, handle: u64) -> bool {
        self.live.contains_key(&handle)
    }

    /// How many registrations the guest currently holds.
    pub fn live_count(&self) -> usize {
        self.live.len()
    }

    /// The provider GUID `handle` was registered for, if it is live.
    pub fn provider_of(&self, handle: u64) -> Option<[u8; GUID_SIZE as usize]> {
        self.live.get(&handle).copied()
    }
}

/// `ULONG EventRegister(LPCGUID ProviderId, PENABLECALLBACK EnableCallback,
/// PVOID CallbackContext, PREGHANDLE RegHandle)` — and `EtwEventRegister`,
/// which is the same function under `ntdll`'s own name.
///
/// Four parameters, four slots: every one is pointer-shaped, and the
/// **out**-parameter is where the eight-byte `REGHANDLE` travels, so it is
/// written with an explicit 64-bit store rather than at the guest's pointer
/// width. A 32-bit guest reserves eight bytes for a `REGHANDLE` exactly as a
/// 64-bit one does, and writing four would leave the high half holding
/// whatever the guest's stack had.
pub fn event_register(call: &mut ApiCall<'_>) -> Result<u64> {
    let provider = call.arg(0)?;
    let _callback = call.arg(1)?;
    let _context = call.arg(2)?;
    let out = call.arg(3)?;

    // Both null cases are ERROR_INVALID_PARAMETER on the host, and in both the
    // out-parameter is left exactly as the guest had it — measured by writing a
    // sentinel into it first and finding the sentinel afterwards.
    if provider == 0 || out == 0 {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(u64::from(ERROR_INVALID_PARAMETER));
    }

    // The GUID is read rather than ignored. The host dereferences it, so a
    // guest that passes a pointer into memory the dump never captured must
    // fault here — where Windows would — instead of succeeding on a pointer
    // that means nothing.
    let mut guid = [0u8; GUID_SIZE as usize];
    call.engine_ref().memory.read(provider, &mut guid)?;

    let handle = match call.state_mut().etw.register(guid) {
        Ok(handle) => handle,
        Err(RegisterRefusal::PoolFull) => {
            // Measured (O-E): the status is the return value, the last
            // error is set to the same code, and the out-parameter is
            // overwritten with zero.
            call.engine().memory.write_u64(out, 0)?;
            call.set_last_error(ERROR_OUTOFMEMORY)?;
            return Ok(u64::from(ERROR_OUTOFMEMORY));
        }
        Err(RegisterRefusal::HandlesExhausted) => {
            return Err(call.fail(format!(
                "the REGHANDLE numbering is exhausted: this environment hands out registration handles from {FIRST_REGISTRATION_HANDLE:#x} in steps of {REGISTRATION_HANDLE_STRIDE:#x} and never reuses one, and the next would wrap past 2^64"
            )));
        }
    };
    call.engine().memory.write_u64(out, handle)?;
    // No `set_last_error`: the host leaves it alone on the success path.
    Ok(u64::from(ERROR_SUCCESS))
}

/// `ULONG EventUnregister(REGHANDLE RegHandle)` — one parameter, **two slots**
/// in a 32-bit guest, which is why the host decorates it `_EventUnregister@8`.
///
/// A handle this environment never handed out, or handed out and took back,
/// answers `ERROR_INVALID_HANDLE` rather than failing the run. That is the
/// opposite call from [`local_heap`](super::local_heap)'s `LocalFree`, and
/// deliberately: a double `LocalFree` is undefined behaviour on Windows with no
/// answer to copy, whereas a double `EventUnregister` was *measured* returning
/// 6 and setting `GetLastError` to 6. Where the host has an answer, this
/// crate's rule is to give it.
pub fn event_unregister(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_u64(0)?;
    if call.state_mut().etw.unregister(handle) {
        return Ok(u64::from(ERROR_SUCCESS));
    }
    call.set_last_error(ERROR_INVALID_HANDLE)?;
    Ok(u64::from(ERROR_INVALID_HANDLE))
}

/// `BOOLEAN EventEnabled(REGHANDLE RegHandle, PCEVENT_DESCRIPTOR
/// EventDescriptor)` — `FALSE`, always, because nothing is tracing.
///
/// Neither argument is validated, and that is measured rather than lazy:
/// `EventEnabled(0, NULL)` answers `FALSE` on the host too, without touching
/// `GetLastError`. This is the guard well-written providers put in front of
/// their write, so answering it correctly is what keeps a guest from
/// marshalling a payload nobody will read.
pub fn event_enabled(call: &mut ApiCall<'_>) -> Result<u64> {
    let _handle = call.arg_u64(0)?;
    Ok(0)
}

/// `BOOLEAN EventProviderEnabled(REGHANDLE RegHandle, UCHAR Level, ULONGLONG
/// Keyword)` — `FALSE`, for the same reason.
///
/// Five slots in a 32-bit guest for three parameters: two `ULONGLONG`s and a
/// `UCHAR` that still occupies a whole slot. `_EventProviderEnabled@20`.
pub fn event_provider_enabled(call: &mut ApiCall<'_>) -> Result<u64> {
    let _handle = call.arg_u64(0)?;
    Ok(0)
}

/// The body behind `EventWrite` and `EventWriteTransfer`: validate the handle
/// and the descriptor, then discard.
///
/// `descriptor_slot` differs between the two because the `REGHANDLE` ahead of
/// it does not: the descriptor is slot 2 in a 32-bit guest and slot 1 in a
/// 64-bit one, and the callers below get that from
/// [`ApiCall::wide_slots`](super::ApiCall::wide_slots) rather than by writing
/// two numbers down.
fn write_event(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_u64(0)?;
    let descriptor_slot = call.wide_slots();
    let descriptor = call.arg(descriptor_slot)?;

    if !call.state().etw.is_live(handle) {
        call.set_last_error(ERROR_INVALID_HANDLE)?;
        return Ok(u64::from(ERROR_INVALID_HANDLE));
    }
    if descriptor == 0 {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(u64::from(ERROR_INVALID_PARAMETER));
    }
    // The `UserData` array is deliberately not read; see the module docs. An
    // unenabled provider's write is discarded before the payload is looked at,
    // so reading it here would fault where the host does not.
    Ok(u64::from(ERROR_SUCCESS))
}

/// `ULONG EventWrite(REGHANDLE, PCEVENT_DESCRIPTOR, ULONG UserDataCount,
/// PEVENT_DATA_DESCRIPTOR UserData)` — five slots, `_EventWrite@20`.
pub fn event_write(call: &mut ApiCall<'_>) -> Result<u64> {
    write_event(call)
}

/// `ULONG EventWriteTransfer(REGHANDLE, PCEVENT_DESCRIPTOR, LPCGUID ActivityId,
/// LPCGUID RelatedActivityId, ULONG UserDataCount, PEVENT_DATA_DESCRIPTOR
/// UserData)` — seven slots, `_EventWriteTransfer@28`.
///
/// The activity GUIDs are correlation identifiers a consumer would join on.
/// With no consumer they go the same way as the payload.
pub fn event_write_transfer(call: &mut ApiCall<'_>) -> Result<u64> {
    write_event(call)
}

/// `ULONG EtwTraceMessage(TRACEHANDLE LoggerHandle, ULONG MessageFlags,
/// LPCGUID MessageGuid, USHORT MessageNumber, ...)` — WPP's own entry point,
/// and the highest single name in this cluster by depth: **887 of 43,371
/// sample entry points reach it within three calls.**
///
/// It never succeeds here, and that is the honest answer rather than a
/// refusal. A `TRACEHANDLE` comes from `StartTrace` or `GetTraceLoggerHandle`,
/// neither of which exists in this environment, and both of which need a trace
/// session — so every logger handle a guest can present is one this machine has
/// no session for. `ERROR_INVALID_HANDLE` is what the host answers for the
/// handle a guest in that state actually holds, which is **zero**: a WPP
/// control block's logger field stays zero until a session enables the
/// provider, and `WPP_LEVEL_ENABLED` is what would have kept a real guest out
/// of this call altogether.
///
/// **The same answer is given for a nonzero handle, and that is a decision
/// rather than an oversight.** The host's answer there is a function of *its
/// own running sessions* — `0x10` answered `ERROR_SUCCESS` on the machine this
/// was measured on, `2` and `3` answered `ERROR_ACCESS_DENIED`, large values
/// answered `ERROR_WMI_INSTANCE_NOT_FOUND` — because a `TRACEHANDLE` is a
/// logger id into a table this emulated machine does not have. There is no
/// answer for a nonzero handle that is a property of the API rather than of
/// which sessions happened to be running; `ERROR_INVALID_HANDLE` is the one
/// that is true of an environment with none. See
/// [`ERROR_WMI_INSTANCE_NOT_FOUND`] for the sweep, and
/// `rdex/tests/winapi_host_oracle.rs` for the case that compares only the half
/// the host can be held to.
///
/// `GetLastError` is untouched, measured.
///
/// The variadic tail is not read, because there is nothing to write it to.
pub fn trace_message(call: &mut ApiCall<'_>) -> Result<u64> {
    let _logger = call.arg_u64(0)?;
    Ok(u64::from(ERROR_INVALID_HANDLE))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A handle is never reused, so an unregister of a dead handle cannot land
    /// on a live one. That is what makes the `ERROR_INVALID_HANDLE` answer
    /// mean "this registration is gone" rather than "possibly somebody
    /// else's".
    #[test]
    fn handles_are_monotonic_and_never_reused() {
        let mut providers = EtwProviders::new();
        let first = providers.register([1; 16]).unwrap();
        let second = providers.register([2; 16]).unwrap();
        assert_ne!(first, second);
        assert!(providers.unregister(first));
        let third = providers.register([3; 16]).unwrap();
        assert_ne!(
            third, first,
            "a freed handle must not come back: a guest that unregisters twice would then hit a \
             live registration instead of ERROR_INVALID_HANDLE"
        );
        assert!(!providers.unregister(first));
        assert_eq!(providers.live_count(), 2);
    }

    /// Both halves of the first handle are nonzero, which is what makes a
    /// 32-bit round trip through two argument slots a real check.
    #[test]
    fn the_first_handle_fills_both_halves_of_a_reghandle() {
        assert_ne!(FIRST_REGISTRATION_HANDLE & 0xffff_ffff, 0);
        assert_ne!(FIRST_REGISTRATION_HANDLE >> 32, 0);
        let mut providers = EtwProviders::new();
        let handle = providers.register([0; 16]).unwrap();
        assert_eq!(handle, FIRST_REGISTRATION_HANDLE);
        assert_ne!(handle >> 32, 0);
    }

    /// The GUID travels with the registration, so a failure can name the
    /// provider rather than only a number.
    #[test]
    fn a_registration_remembers_the_provider_it_was_made_for() {
        let mut providers = EtwProviders::new();
        let guid = [0xab; 16];
        let handle = providers.register(guid).unwrap();
        assert_eq!(providers.provider_of(handle), Some(guid));
        assert_eq!(providers.provider_of(handle ^ 1), None);
        assert!(providers.is_live(handle));
        providers.unregister(handle);
        assert_eq!(providers.provider_of(handle), None);
        assert!(!providers.is_live(handle));
    }

    /// The number this module deliberately does not return is still a
    /// different number from the one it does, so the doc above is about two
    /// answers rather than one written twice.
    ///
    /// It is worth a test rather than only a comment because the first version
    /// of `trace_message` *did* return 4201 for a nonzero handle, on the
    /// strength of a single probe, and the wider sweep is what took it out. A
    /// future reader who reintroduces it should have to delete this.
    #[test]
    fn the_error_the_host_gives_a_nonzero_logger_is_not_the_one_this_module_gives() {
        assert_ne!(ERROR_INVALID_HANDLE, ERROR_WMI_INSTANCE_NOT_FOUND);
        assert_eq!(ERROR_INVALID_HANDLE, 6);
        assert_eq!(ERROR_WMI_INSTANCE_NOT_FOUND, 4201);
    }

    /// D2 (task H2-D): the pool holds [`ETW_REGISTRATIONS_PER_PROCESS`]
    /// registrations counting the ones the process started with, the next
    /// one is refused as the pool, one unregistration frees exactly one, and
    /// the GUID does not matter — the limit is per process, measured.
    #[test]
    fn the_registration_pool_is_per_process_and_frees_one_for_one() {
        let mut providers = EtwProviders::new();
        let room = ETW_REGISTRATIONS_PER_PROCESS - ETW_REGISTRATIONS_HELD_AT_START;
        // 2026-11-09 / 26300.9818: base7b and batch host children both
        // start at 19, leaving exactly 2,028 successes in the unchanged pool.
        assert_eq!(room, 2028, "the successes the oracle's child got");
        let handles: Vec<u64> = (0..room)
            .map(|i| providers.register([(i % 3) as u8; 16]).unwrap())
            .collect();
        assert_eq!(providers.held(), ETW_REGISTRATIONS_PER_PROCESS);
        assert_eq!(
            providers.register([9; 16]),
            Err(RegisterRefusal::PoolFull),
            "a new GUID does not get a pool of its own"
        );
        assert!(providers.unregister(handles[room / 2]));
        assert!(providers.register([9; 16]).is_ok(), "one freed, one back");
        assert_eq!(providers.register([9; 16]), Err(RegisterRefusal::PoolFull));
    }

    /// The numbering cannot wrap onto a live handle: the step past the last
    /// is a named refusal, not `wrapping_add`.
    #[test]
    fn the_handle_numbering_refuses_to_wrap() {
        let mut providers = EtwProviders::new();
        providers.next = u64::MAX - REGISTRATION_HANDLE_STRIDE + 1;
        assert_eq!(
            providers.register([1; 16]),
            Err(RegisterRefusal::HandlesExhausted)
        );
        assert_eq!(providers.live_count(), 0, "nothing was registered");
    }
}
