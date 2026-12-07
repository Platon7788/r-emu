//! The kernel object table: what a `HANDLE` names, and what it refuses to name.
//!
//! # Why this is one design rather than fifty shims
//!
//! The wave that measured 37 candidate clusters before writing anything found
//! that its three largest — events and waits, files, and `CloseHandle`/`NtClose`
//! — were not three backlogs but one. Every name in them is blocked on the same
//! missing thing: a **handle** that names an object with state.
//! `CreateEventW` had nowhere to put the event, `WaitForSingleObject` had
//! nothing to wait on, and `CloseHandle` had nothing to close, which is why
//! [`super`]'s refusal list said the last of those "enters the tree with the
//! object table, not before".
//!
//! This is that table. It is owned by [`WinEnvState`](super::WinEnvState)
//! beside the heap and the trampolines, and it holds three things: objects with
//! state, handles that name them, and a namespace so that two `CreateEventW`
//! calls with the same name find one event.
//!
//! # What a `HANDLE` is here, and why it is not `1, 2, 3`
//!
//! Handle values come from [`FIRST_OBJECT_HANDLE`] in steps of
//! [`OBJECT_HANDLE_STRIDE`]. Four properties, each of which a guest can see:
//!
//! * **A multiple of four.** The Windows kernel's handle values are indices
//!   scaled by four, and the bottom two bits are reserved for user-mode tagging
//!   — which is why so much code does `handle & ~3` before comparing, and why
//!   `NtClose` accepts a tagged handle. A table handing out `1, 2, 3` is caught
//!   by the first guest that masks.
//! * **Never `NULL` and never `INVALID_HANDLE_VALUE`.** They are different
//!   failure values on Windows — `CreateEventW` fails with `NULL`, `CreateFileW`
//!   with `-1` — and code checks them distinctly. A table that could hand out
//!   either would produce a handle a correct guest treats as an error.
//! * **Inside 32 bits.** A 32-bit guest stores a `HANDLE` in four bytes. A
//!   value above `u32::MAX` is not a wrong answer there but a *truncated* one,
//!   which is the class of bug
//!   [`AddressSpaceLayout`](crate::AddressSpaceLayout) exists to prevent for
//!   trampoline addresses.
//! * **Above every value a real handle table can produce.** Windows' documented
//!   per-process limit is 16,777,216 handles, so the largest value a real
//!   process's table can hand out is `0x0400_0000`. [`FIRST_OBJECT_HANDLE`]
//!   starts above that. This is the property that makes "this table never
//!   handed that handle out" a *statement* rather than a guess: a minidump-backed
//!   guest is holding handles from the process the dump was taken of, and if
//!   this table's values overlapped theirs it would answer confidently for
//!   somebody else's object.
//!
//! # Which objects, and why only these three
//!
//! Taken from measurement, the way [`peb`](crate::peb) took its field set.
//! `remu64-coverage --imports` over the 141-shim baseline says what the sample
//! of real shipped binaries actually reaches, and it says events, mutexes and
//! semaphores are reached and their whole state is knowable here:
//!
//! | object | state | complete? |
//! |---|---|---|
//! | event | manual-reset flag, signalled flag | yes — nothing outside sets it |
//! | mutex | owner and recursion count | yes — only the program's own threads take it |
//! | semaphore | current count, maximum | yes — arithmetic, nothing else |
//!
//! Each of those is a closed system: no other program, no kernel, no device can
//! change it behind the guest's back, so every answer this module gives about
//! one is the answer Windows would give. That is the entry condition, and it is
//! why files are **not** here — see the refusals below.
//!
//! # Closing, and closing twice
//!
//! A handle this table handed out is closed and its object's reference count
//! drops; the object is gone when its last handle closes.
//!
//! **A handle is never reused.** Windows reuses handle values aggressively and
//! this deliberately does not, for the reason [`etw`](super::etw)'s
//! registration handles do not: reuse makes a use-after-close land on somebody
//! else's object, silently, and refusing to reuse turns that into the
//! `ERROR_INVALID_HANDLE` it deserves. It also makes the three-way distinction
//! below possible at all.
//!
//! That is a **declared divergence** from Windows (the owner's decision on
//! task H2, 2026-09-22, and a row in `docs/VECTRE-HANDOFF.md`): the values a
//! guest is handed differ from the ones the host would hand it. The **limit**
//! a guest sees does not. The table holds at most
//! [`PROCESS_HANDLE_TABLE_ENTRIES`] live handles, counted as the host counts
//! them, and past that every call that would create a handle answers what the
//! host answers, [`ERROR_NO_SYSTEM_RESOURCES`] — measured, call by call, in
//! `tests/guest_limits_host_oracle.rs`. Running out of *values* is a
//! different thing, [`CreateOutcome::Exhausted`], which only a guest that
//! makes about a billion handles can reach, and it stops the run by name.
//!
//! [`HandleStatus`] is that distinction, and each arm gets a different answer:
//!
//! * **Live** — the handle names an object. Do the thing.
//! * **Closed** — this table handed it out and has taken it back. Windows'
//!   answer to a double `CloseHandle` on a machine with no debugger attached is
//!   `FALSE` with `ERROR_INVALID_HANDLE`, so that is what is returned. Under a
//!   debugger Windows raises `STATUS_INVALID_HANDLE` instead, and that is not
//!   the machine this is: nothing here is attached to the guest, and
//!   `PEB.BeingDebugged` describes whoever was debugging the process the *dump*
//!   was taken of, not this run. This is the same call
//!   [`etw::event_unregister`](super::etw::event_unregister) makes and for the
//!   same reason — where the host has an answer, give it.
//! * **Unknown** — the handle came from somewhere this layer does not model:
//!   another API, or the dumped process's own handle table when the dump did
//!   not carry one (see "Handles seeded from the dump" below). There is no honest
//!   answer, because the object it names has a state this environment cannot
//!   know, so the run **stops naming the handle**. This is
//!   [`heap_api::check_handle`](super) one layer up: a heap handle from nowhere
//!   fails loudly rather than allocating, and a kernel handle from nowhere
//!   fails loudly rather than reporting a signal that may or may not have
//!   happened.
//!
//! The middle arm is the one the numbering above buys. Without the guarantee
//! that a real process's handles cannot collide with this table's, "closed"
//! and "unknown" would not be separable and both would have to take the loud
//! path.
//!
//! # Handles seeded from the dump
//!
//! The third arm used to be where every handle the dumped process itself held
//! landed: a `HANDLE` sitting in the dump's memory, passed to `CloseHandle` or
//! `WaitForSingleObject`, stopped the run as a handle from nowhere. Since
//! hardening wave 4 the dump's own handle table — the `HandleDataStream`
//! `MiniDumpWithHandleData` writes, read by `MinidumpLoader::handles` — is
//! **seeded** into this table when the environment is installed, through
//! [`HandleTable::adopt`]: the guest's handle *values* are bound here, at the
//! values the process held them, to an object of the kind the dump's type
//! name says and under the name the dump recorded. An `Event` seeds as an
//! event, a `Mutant` as a mutex, a `Semaphore` as a semaphore, and every
//! other type — `File`, `Key`, `Section`, `Thread`, … — as
//! [`ObjectKind::Foreign`], which carries the type name so the refusal can
//! say what it was.
//!
//! Two things are decided rather than read, and `adopt`'s doc says why each
//! choice is the one it is: the seeded *state* (the loader cannot reach the
//! event's signalled flag or the mutex's owner, so a seeded event is
//! unsignalled and manual-reset and a seeded mutex unowned), and the seeded
//! *name* (the NT path's session-local prefix is dropped so `OpenEventW` on
//! the Win32 name finds it). Everything else follows from the existing rules:
//! a wait on a seeded event polls or expires like any other; a wait on a
//! foreign handle stops the run **naming the type**, because a `File`'s
//! signalled state is knowable to nobody here; `CloseHandle` on a foreign
//! handle succeeds, because closing is the one operation with an exact
//! answer; and a seeded handle closed twice answers `ERROR_INVALID_HANDLE`
//! like one this table issued, which the [`adopted`](HandleTable) set is
//! there to make true below [`FIRST_OBJECT_HANDLE`], where the arithmetic
//! cannot.
//!
//! # Waiting, when there is one thread
//!
//! A program in a simulated world can have more, and then a wait lets them run. Any
//! other has one, and what follows is about it.
//!
//! There is one instruction stream. While a guest is inside
//! `WaitForSingleObject`, **nothing else in this machine can run**, so nothing
//! can signal the object it is waiting on. Four cases, and only one of them has
//! no answer:
//!
//! 1. **The object is signalled.** The wait returns `WAIT_OBJECT_0` and takes
//!    the object: an auto-reset event clears, a semaphore's count drops, a
//!    mutex's recursion count rises. Exact — this is what Windows does and
//!    every part of it is state this table holds.
//! 2. **Not signalled, `dwMilliseconds == 0`.** `WAIT_TIMEOUT`, immediately.
//!    Exact: a zero-timeout wait is a poll, and its answer is the state right
//!    now.
//! 3. **Not signalled, a finite non-zero timeout.** The wait *provably* expires,
//!    because the only code that could signal the object is the code that is
//!    blocked in the wait. So `WAIT_TIMEOUT` is not a plausible answer here, it
//!    is the only reachable one. The emulated clock advances by the full
//!    interval through [`clock::sleep`] — the same
//!    decision `Sleep` makes, so a guest that measures elapsed time around its
//!    own wait sees the interval it asked for — and the run itself takes no
//!    longer.
//! 4. **Not signalled, `INFINITE`.** There is no answer. On Windows this call
//!    does not return; here it cannot return either, and every value it could
//!    be given is a lie in a direction a guest acts on. `WAIT_OBJECT_0` says an
//!    event fired that never fired. `WAIT_TIMEOUT` is a value `INFINITE` cannot
//!    produce on any Windows machine, so a guest checking for it will not, and
//!    one that does will take a path the real thread never took. So the run
//!    **stops**, naming the API and the object it was waiting on.
//!
//! Case 4 is where this module differs from
//! [`clock::sleep`], which lets `Sleep(INFINITE)` return
//! after adding 49.7 days to the emulated clock. That is not an inconsistency:
//! `Sleep` returns `void`. It has no answer to invent — the only thing a guest
//! learns from it is the clock, and the clock's arithmetic is well defined for
//! any argument. A wait returns **which of several things happened**, and that
//! is a value; there is no arithmetic that produces it.
//!
//! # What is refused, and what each refusal costs
//!
//! Both prices are measured on the 141-shim baseline over the 43,371-entry-point
//! sample, with `remu64-coverage --imports --have`, marginal over the set this
//! module implements. Rank is a ceiling; the marginal gain is the value.
//!
//! * **Files — 20 names, `CreateFileW`, `ReadFile`, `WriteFile`,
//!   `FindFirstFileW` and the rest, worth a further +148 entry points.** The
//!   most expensive refusal here by a factor of fifty, and it is refused
//!   because a file object's state is **not** a closed system. An event's
//!   signalled flag is knowable because nothing outside this machine can change
//!   it; a file's *contents* are not knowable at all, because there is no
//!   filesystem here and no dump ever captured one. A handle table that
//!   answered `CreateFileW` would then have to answer `ReadFile`, and the only
//!   things it could put in the guest's buffer are bytes nobody wrote. That is
//!   the silent-wrong-answer shape at its worst: the guest parses them, and
//!   every conclusion after it is fiction with no marker on it. The honest
//!   alternative — every `CreateFileW` fails, because this machine has no
//!   volumes — is what [`super`]'s original `CloseHandle` refusal called
//!   "honest and useless": it buys the coverage point and hands every guest
//!   that actually wanted the file a failure path it will not survive. A file
//!   cluster enters the tree with a *source of bytes* — a caller-supplied
//!   filesystem map, the way the registry is meant to arrive — and not before.
//! * **The `Nt*` forms — `NtCreateEvent`, `NtSetEvent`, `NtResetEvent`,
//!   `NtQueryEvent`, `NtWaitForSingleObject`, `NtWaitForMultipleObjects`,
//!   worth +3.** Not refused on principle: they are the same objects under
//!   `ntdll`'s own names and this table could serve them. They are refused on
//!   **price**. Three entry points for six names is a fiftieth of what the
//!   `Win32` spelling of the same objects buys, and each one costs a different
//!   argument shape — `NtCreateEvent` takes an `OBJECT_ATTRIBUTES` and returns
//!   its handle through an out-parameter, `NtWaitForSingleObject` takes a
//!   `PLARGE_INTEGER` timeout in 100 ns units with a sign convention — so six
//!   new places to get a marshalling wrong for three entry points. `NtClose` is
//!   the exception and is implemented: it is one `HANDLE` argument, it is
//!   reached by 1,413 entry points by depth, and it shares `CloseHandle`'s
//!   body exactly.
//! * **`DuplicateHandle` of a pseudo-handle.** The idiom
//!   `DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), …)` exists to
//!   turn `-2` into a *real* handle — one that can be closed, and that is not
//!   equal to `GetCurrentThread()`. This table has no thread object to give a
//!   handle to, and handing back `-2` again would make a guest comparing the
//!   two find them equal where Windows finds them different, and lose the close
//!   that Windows would honour. So it refuses, naming which handle it was
//!   asked to duplicate. Duplicating an *event*, *mutex* or *semaphore* handle
//!   works completely.
//!
//! # The pseudo-handles are not table handles, and are answered anyway
//!
//! [`CURRENT_PROCESS_HANDLE`] and
//! [`CURRENT_THREAD_HANDLE`] are `-1` and `-2`:
//! sentinels, not table entries. Two of this module's operations still have an
//! exact answer for them, and it is exact rather than convenient:
//!
//! * **Waiting** on either is waiting for this process or this thread to
//!   *exit*. Neither has. So they are never signalled, and the four wait cases
//!   above apply unchanged — a zero timeout polls `WAIT_TIMEOUT`, a finite one
//!   expires, and `INFINITE` stops the run.
//! * **Closing** either succeeds and does nothing, which is what Windows
//!   documents for a pseudo-handle. There is no object to release and no
//!   reference count to drop.
//!
//! * **Reading its flags** answers zero, and **writing them** answers `FALSE`
//!   with `ERROR_ACCESS_DENIED`. Both measured, and the asymmetry is the point:
//!   a pseudo-handle is neither inheritable nor protected from close, so zero
//!   is the true answer to the question, and there is no table entry to write
//!   the answer back into.
//!
//! **Duplication** is the one thing that refuses, for the reason given above.
//!
//! # Every parameter here is one argument slot, which is why none of them uses
//! [`arg_u64`](super::ApiCall::arg_u64)
//!
//! [`etw`](super::etw)'s `REGHANDLE` is a `ULONGLONG`: eight bytes in a 32-bit
//! guest as well as a 64-bit one, so **two** `__stdcall` slots, and reading it
//! with [`arg`](super::ApiCall::arg) would take the low half and displace every
//! later argument. Nothing in this module has that shape. A `HANDLE` is
//! pointer-sized, a `DWORD` and a `LONG` are four bytes, and a `BOOL` is a
//! `DWORD`; all of them are one slot at both widths. So every registered count
//! below equals the API's declared parameter count, and every one of those
//! counts came from the **declaration** — never from a handler body, whose
//! highest `arg(i)` is only a lower bound. `rdex/tests/win32_abi_oracle.rs`
//! then checks each against the `_Name@N` the Windows SDK's own x86 import
//! library carries.

use std::collections::{BTreeMap, BTreeSet};

use remu64::Result;
use remu64::memory::MemoryTrait as _;

use super::threads::For;
use super::{ApiCall, CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE, WinEnvState, clock};

/// The first handle this table hands out.
///
/// A multiple of four, inside 32 bits, and above `0x0400_0000` — the largest
/// value a real Windows handle table can produce, since the documented
/// per-process limit is 16,777,216 handles scaled by four. See the module docs
/// for why each of those matters; the last one is what makes an unrecognised
/// handle *provably* not one of this table's rather than merely unrecorded.
pub const FIRST_OBJECT_HANDLE: u64 = 0x0800_0004;

/// Distance between successive handles. Four, which is the kernel's own scale
/// and leaves the bottom two bits clear for the user-mode tagging that real
/// code masks off.
pub const OBJECT_HANDLE_STRIDE: u64 = 4;

/// One past the last handle this table will hand out.
///
/// A 32-bit guest holds a `HANDLE` in four bytes, so a value that does not fit
/// there is not a wrong answer but a truncated one. Running out is a failure
/// that names itself rather than a wrap back onto a live handle.
pub const LAST_OBJECT_HANDLE: u64 = 0xFFFF_FFFC;

/// How many handles a process's handle table holds at once: `0xFF0000`,
/// 16,711,680 — the limit a guest sees, copied from the host.
///
/// Measured by `tests/guest_limits_host_oracle.rs` (O-H, a child of the
/// test binary, 2026-09-24, Windows 10.0.26200 x64): 76 handles open, then
/// 16,711,604 `CreateEventW` successes, then `NULL` with
/// [`ERROR_NO_SYSTEM_RESOURCES`] — `76 + 16,711,604 = 0xFF0000`, and
/// `GetProcessHandleCount` at the full table reads `0xFF0000` too. The
/// outside measurement the design started from found the same sum at x64
/// (59 open) and x86 (78 open). So the table copies the **invariant**, not
/// a success count: it counts the handles **live** in it — its own and the
/// ones seeded from a dump's handle stream — and every call that would
/// create one more fails once that count is this constant.
///
/// What a full table answers, per call (the same probe): `CreateEventW`,
/// named or not, `OpenEventW` and `DuplicateHandle` all fail with 1450;
/// closing one handle frees exactly one slot; and a `DuplicateHandle` with
/// `DUPLICATE_CLOSE_SOURCE` **succeeds**, because the source is closed
/// before the duplicate is made. A guest lifted without a dump's handle
/// stream starts with none of the dozens a real process holds, so it gets
/// that many more creates than the host would give it; with the stream, the
/// count matches.
///
/// Not in `crate::limits`: this is a Windows fact a guest can observe, not
/// a ceiling on what a reader allocates. Host memory is the budget's
/// business (task H2-E); at this many live handles the table holds about
/// 16.7 million slots of the size `tests/guest_limits_host_oracle.rs`
/// measures (D3).
pub const PROCESS_HANDLE_TABLE_ENTRIES: usize = 0x00FF_0000;

/// `ERROR_NO_SYSTEM_RESOURCES`: what every handle-creating call answers once
/// the table holds [`PROCESS_HANDLE_TABLE_ENTRIES`] live handles, measured.
pub const ERROR_NO_SYSTEM_RESOURCES: u32 = 1450;

/// `INVALID_HANDLE_VALUE`, which is `-1` and **not** what a failing
/// `CreateEventW` returns — that is `NULL`. Both are here because the whole
/// point of the numbering above is that a guest can tell the two apart.
pub const INVALID_HANDLE_VALUE: u64 = u64::MAX;

/// `WAIT_OBJECT_0`.
pub const WAIT_OBJECT_0: u32 = 0;

/// What a wait for a mutex answers when the thread that owned it ended.
const WAIT_ABANDONED_0: u64 = 0x80;

/// `WAIT_TIMEOUT`, i.e. `STATUS_TIMEOUT`.
pub const WAIT_TIMEOUT: u32 = 0x0000_0102;

/// `WAIT_FAILED`, the answer to a wait that could not be attempted at all.
pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;

/// `INFINITE`, the timeout with no answer. See the module docs, case 4.
pub const INFINITE: u32 = 0xFFFF_FFFF;

/// `MAXIMUM_WAIT_OBJECTS`, the cap on a `WaitForMultipleObjects` array.
pub const MAXIMUM_WAIT_OBJECTS: u32 = 64;

/// `CREATE_EVENT_MANUAL_RESET`, `CreateEventExW`'s spelling of what
/// `CreateEventW` passes as its `bManualReset` argument.
pub const CREATE_EVENT_MANUAL_RESET: u32 = 0x0000_0001;

/// `CREATE_EVENT_INITIAL_SET`, likewise for `bInitialState`.
pub const CREATE_EVENT_INITIAL_SET: u32 = 0x0000_0002;

/// `CREATE_MUTEX_INITIAL_OWNER`, `CreateMutexExW`'s spelling of
/// `CreateMutexW`'s `bInitialOwner`.
pub const CREATE_MUTEX_INITIAL_OWNER: u32 = 0x0000_0001;

/// `HANDLE_FLAG_INHERIT`.
pub const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;

/// `HANDLE_FLAG_PROTECT_FROM_CLOSE`, which makes [`close_handle`] fail.
pub const HANDLE_FLAG_PROTECT_FROM_CLOSE: u32 = 0x0000_0002;

/// `DUPLICATE_CLOSE_SOURCE`.
pub const DUPLICATE_CLOSE_SOURCE: u32 = 0x0000_0001;

/// `DUPLICATE_SAME_ACCESS`.
pub const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;

/// `STATUS_SUCCESS`, which is what a successful [`nt_close`] returns.
pub const STATUS_SUCCESS: u32 = 0;

/// `STATUS_INVALID_HANDLE`, which is what `NtClose` returns where `CloseHandle`
/// returns `FALSE`.
///
/// [`ntstatus::to_dos_error`](super::ntstatus::to_dos_error) maps it to
/// [`ERROR_INVALID_HANDLE`], and this module's tests check that rather than
/// restate it: the two answers to a double close are one fact in two
/// vocabularies, and a version of this file where they disagreed would have a
/// guest reading a different reason depending on which entry point it used.
pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;

/// `ERROR_FILE_NOT_FOUND`, which is what opening a named object no one has
/// created answers.
pub const ERROR_FILE_NOT_FOUND: u32 = 2;

/// `ERROR_INVALID_HANDLE`.
pub const ERROR_INVALID_HANDLE: u32 = 6;

/// `ERROR_ACCESS_DENIED`, measured as the host's answer to
/// `SetHandleInformation` on a pseudo-handle: it can be *read* — the answer is
/// zero flags — and it cannot be written, because there is no handle-table
/// entry to write to.
pub const ERROR_ACCESS_DENIED: u32 = 5;

/// `ERROR_INVALID_PARAMETER`.
pub const ERROR_INVALID_PARAMETER: u32 = 87;

/// `ERROR_ALREADY_EXISTS`, which a `Create*` that found an existing named
/// object sets **while still succeeding** — the handle is real and the error
/// code is how the caller learns it did not create the object.
pub const ERROR_ALREADY_EXISTS: u32 = 183;

/// `ERROR_NOT_OWNER`, the answer to releasing a mutex this thread does not
/// hold.
pub const ERROR_NOT_OWNER: u32 = 288;

/// `ERROR_TOO_MANY_POSTS`, the answer to a `ReleaseSemaphore` that would take
/// the count past its maximum.
pub const ERROR_TOO_MANY_POSTS: u32 = 298;

/// Which kind of object a handle names.
///
/// Three with state, and each one is here because the sample reaches it *and*
/// because its whole state is knowable on a machine with one thread and no
/// kernel. See the module docs for the table and for what that rules out. The
/// fourth is the kind a handle **seeded from a dump** takes when its type is
/// none of those three — see [`HandleTable::adopt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectKind {
    /// A manual- or auto-reset event.
    Event,
    /// A mutex, which one thread can own.
    Mutex,
    /// A counted semaphore.
    Semaphore,
    /// An object of a type this table does not model — a `File`, a `Key`, a
    /// `Section`, a `Thread` — that the dumped process held a handle to. It
    /// carries its kernel type name (see [`HandleTable::foreign_type`]) so
    /// that every refusal can say *which* type had no answer, and it exists
    /// so that the one operation that *does* have an exact answer for it,
    /// closing, succeeds instead of stopping the run.
    Foreign,
}

impl ObjectKind {
    /// What to call this kind in a failure message.
    pub fn label(self) -> &'static str {
        match self {
            ObjectKind::Event => "event",
            ObjectKind::Mutex => "mutex",
            ObjectKind::Semaphore => "semaphore",
            ObjectKind::Foreign => "foreign object",
        }
    }
}

/// What one object is, and everything a guest can observe about it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ObjectState {
    Event {
        manual_reset: bool,
        signalled: bool,
    },
    Mutex {
        /// How many times its owner has taken it. Zero is unowned, and
        /// therefore signalled.
        recursion: u32,
        /// The number of the thread that took it last.
        owner: usize,
        /// That thread ended without releasing it.
        abandoned: bool,
    },
    Semaphore {
        count: i64,
        maximum: i64,
    },
    /// An object seeded from a dump whose type this table does not model.
    /// No state, because none is knowable; the type name is what the
    /// refusals name.
    Foreign {
        type_name: String,
    },
}

impl ObjectState {
    fn kind(&self) -> ObjectKind {
        match self {
            ObjectState::Event { .. } => ObjectKind::Event,
            ObjectState::Mutex { .. } => ObjectKind::Mutex,
            ObjectState::Semaphore { .. } => ObjectKind::Semaphore,
            ObjectState::Foreign { .. } => ObjectKind::Foreign,
        }
    }

    /// Whether a wait on this object would be satisfied right now.
    ///
    /// A mutex is signalled to everyone when nobody owns it, and otherwise to its
    /// owner, which takes it once more.
    ///
    /// A foreign object answers `false` here and is never asked: both wait
    /// paths refuse it by type before they get this far, because "not
    /// signalled" would be an invented state. The arm exists so the match is
    /// exhaustive, not so it is reached.
    fn signalled(&self, thread: usize) -> bool {
        match self {
            ObjectState::Event { signalled, .. } => *signalled,
            ObjectState::Mutex {
                recursion, owner, ..
            } => *recursion == 0 || *owner == thread,
            ObjectState::Semaphore { count, .. } => *count > 0,
            ObjectState::Foreign { .. } => false,
        }
    }

    /// Take the object, which is the half of a successful wait that changes
    /// something.
    fn acquire(&mut self, thread: usize) {
        match self {
            ObjectState::Event {
                manual_reset,
                signalled,
            } => {
                if !*manual_reset {
                    *signalled = false;
                }
            }
            ObjectState::Mutex {
                recursion, owner, ..
            } => {
                *recursion += 1;
                *owner = thread;
            }
            ObjectState::Semaphore { count, .. } => *count -= 1,
            ObjectState::Foreign { .. } => {}
        }
    }
}

/// One object, and how many handles name it. Its name, if it has one, is
/// kept beside it in [`HandleTable`]'s `object_names`, so an unnamed object
/// — the common one — carries no room for a name.
#[derive(Debug, Clone)]
struct KernelObject {
    state: ObjectState,
    /// How many live handles name this object. The object dies at zero, which
    /// is what makes `DuplicateHandle` followed by one close leave a usable
    /// handle behind.
    handles: u32,
}

/// One entry of the object slab: an object, or a free entry naming the
/// next free one ([`NO_FREE_OBJECT`] ends the list). Object numbers are
/// this table's own and are reused; handle values are what a guest sees,
/// and are not.
#[derive(Debug, Clone)]
enum ObjectSlot {
    Live(KernelObject),
    Free { next: u32 },
}

/// The end of the object slab's free list.
const NO_FREE_OBJECT: u32 = u32::MAX;

/// What a handle is, from this table's point of view.
///
/// The three arms get three different answers; see the module docs for why the
/// middle one is only separable because the numbering guarantees a real
/// process's handles cannot collide with this table's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleStatus {
    /// This table handed it out and it is still open.
    Live(ObjectKind),
    /// This table handed it out and has taken it back.
    Closed,
    /// This table never handed it out.
    Unknown,
}

/// What creating a named object did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateOutcome {
    /// A new object, and the handle to it.
    Created(u64),
    /// A name that was already taken by an object of the same kind: a second
    /// handle to the *same* object, and `ERROR_ALREADY_EXISTS` for the caller.
    Existing(u64),
    /// A name that is already taken by an object of a different kind. Windows
    /// answers `NULL` with `ERROR_INVALID_HANDLE`, because the name resolves
    /// and the object is not of the type asked for.
    KindMismatch,
    /// The table already holds [`PROCESS_HANDLE_TABLE_ENTRIES`] live handles
    /// (or the limit [`HandleTable::with_table_limit`] set): Windows answers
    /// `NULL` with [`ERROR_NO_SYSTEM_RESOURCES`], measured, and so does this.
    /// Nothing was created.
    TableFull,
    /// The handle *numbering* is exhausted; see [`LAST_OBJECT_HANDLE`]. Not a
    /// Windows answer — Windows reuses values and this table does not — so
    /// the run stops naming it.
    Exhausted,
}

/// Why a handle could not be issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueRefusal {
    /// The live-handle limit; see [`CreateOutcome::TableFull`].
    TableFull,
    /// The numbering; see [`CreateOutcome::Exhausted`].
    Exhausted,
}

impl IssueRefusal {
    /// The same answer as a [`CreateOutcome`], for a caller that reports both.
    pub fn outcome(self) -> CreateOutcome {
        match self {
            IssueRefusal::TableFull => CreateOutcome::TableFull,
            IssueRefusal::Exhausted => CreateOutcome::Exhausted,
        }
    }
}

/// What closing a handle did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseOutcome {
    /// It was live and is now closed.
    Closed,
    /// It carries [`HANDLE_FLAG_PROTECT_FROM_CLOSE`], so it is still open.
    Protected,
    /// It was already closed, or was never one of this table's.
    NotOpen,
}

/// The guest's kernel objects and the handles that name them.
///
/// Kept outside guest memory, like the heap's bookkeeping and
/// [`etw`](super::etw)'s registrations: a `HANDLE` is opaque on Windows too, so
/// there is no layout behind it a guest could read and nothing an invented one
/// would be faithful to.
///
/// # Sized by the live handles, not by the handles ever issued (task H2-D)
///
/// The table can be asked to hold [`PROCESS_HANDLE_TABLE_ENTRIES`] live
/// handles, because Windows lets a process hold that many. With a
/// `BTreeMap` of handles and one of objects that cost **148.6 host bytes per
/// live unnamed handle**, measured (`tests/guest_limits_host_oracle.rs`, D3,
/// a million events), about 2.5 GB at the limit. So:
///
/// - **handles** — a high-water mark, `next_index`, and a map from index
///   `(handle - FIRST_OBJECT_HANDLE) / 4` to the object, holding **live**
///   handles only. "Issued" is `index < next_index`, "live" is "in the map",
///   and "closed" is the one without the other: that is all the numbering's
///   closed-versus-never-issued split needs, so a closed handle costs
///   nothing. (Fix round 1 of H2-D: the first version kept a `u32` slot per
///   handle **ever issued**, which a create/close loop grew without limit —
///   67 MB after ten million cycles with nothing live, 4 GiB at the end of
///   the numbering's 1,040,187,391 values — and no default budget reaches
///   this table.) A `BTreeMap` rather than a hash map: the keys arrive in
///   order, so its leaves fill to a steady half and there is no rehash that
///   holds two tables at once at sixteen million entries; lookups are
///   deterministic and need no hasher.
/// - **objects** — a slab with a free list: object numbers are this table's
///   own, never shown to a guest, so they are reused and the slab is as long
///   as the most objects ever alive at once, which the live-handle limit
///   bounds.
///
/// Flags (`HANDLE_FLAG_*`) are kept only for handles that have any, and names
/// only for objects that have one. Handles seeded from a dump sit below
/// [`FIRST_OBJECT_HANDLE`], where the index does not reach, and keep a small
/// map of their own.
///
/// `Clone` (task R21): restored before every function probe, so a probe that
/// closes a handle the environment holds leaves it open for the next one.
#[derive(Debug, Clone)]
pub struct HandleTable {
    /// How many handle values the numbering has issued: the next handle is
    /// the one at this index, `FIRST_OBJECT_HANDLE + 4 * next_index`.
    next_index: u32,
    /// Every **live** issued handle, by index
    /// `(handle - FIRST_OBJECT_HANDLE) / OBJECT_HANDLE_STRIDE`: the object it
    /// names. A closed handle is removed, so the map is as large as the live
    /// handles and no larger.
    live: BTreeMap<u32, u32>,
    /// Live handles seeded from a dump: value → object.
    seeded: BTreeMap<u64, u32>,
    /// The `HANDLE_FLAG_*` bits of every live handle that has any.
    flags: BTreeMap<u64, u32>,
    /// The object slab.
    objects: Vec<ObjectSlot>,
    /// The first free entry of `objects`, or [`NO_FREE_OBJECT`].
    free_object: u32,
    /// How many objects are alive.
    live_objects: usize,
    /// How many handles are live, issued and seeded together: what the limit
    /// is held against.
    live_handles: usize,
    /// The live-handle limit: [`PROCESS_HANDLE_TABLE_ENTRIES`] unless a test
    /// set another with [`with_table_limit`](Self::with_table_limit).
    table_limit: usize,
    /// The object namespace, keyed by kind *and* name because two kinds may not
    /// share a name — that clash is [`CreateOutcome::KindMismatch`], and
    /// keying by name alone would lose the kind that makes it detectable.
    names: BTreeMap<(ObjectKind, String), u32>,
    /// The name each named object was created under, the other way round, so
    /// the last close takes it out of `names` in one lookup.
    object_names: BTreeMap<u32, (ObjectKind, String)>,
    /// The events that are timers, and when each is due by the emulated clock.
    timers: BTreeMap<u32, Option<u64>>,
    /// The objects that are threads, which are events too, and the threads' numbers.
    threads: BTreeMap<u32, usize>,
    /// The number of the current thread.
    thread: usize,
    /// Every handle value [`adopt`](Self::adopt) has taken from a dump, kept
    /// for the life of the table. A seeded handle sits below
    /// [`FIRST_OBJECT_HANDLE`], where the arithmetic that tells a closed
    /// handle from an unknown one cannot reach; this set is what lets a
    /// closed seeded handle still answer [`HandleStatus::Closed`] — the
    /// `ERROR_INVALID_HANDLE` a double `CloseHandle` deserves — rather than
    /// stopping the run as a handle from nowhere.
    adopted: BTreeSet<u64>,
}

impl Default for HandleTable {
    fn default() -> Self {
        Self::new()
    }
}

impl HandleTable {
    /// A table with no objects in it, which is where every run starts.
    pub fn new() -> Self {
        Self::with_table_limit(PROCESS_HANDLE_TABLE_ENTRIES)
    }

    /// A table whose live-handle limit is `limit` rather than
    /// [`PROCESS_HANDLE_TABLE_ENTRIES`] — so a test can reach the full-table
    /// answers without creating sixteen million objects.
    pub fn with_table_limit(limit: usize) -> Self {
        Self {
            next_index: 0,
            live: BTreeMap::new(),
            seeded: BTreeMap::new(),
            flags: BTreeMap::new(),
            objects: Vec::new(),
            free_object: NO_FREE_OBJECT,
            live_objects: 0,
            live_handles: 0,
            table_limit: limit,
            names: BTreeMap::new(),
            object_names: BTreeMap::new(),
            timers: BTreeMap::new(),
            threads: BTreeMap::new(),
            thread: 0,
            adopted: BTreeSet::new(),
        }
    }

    /// The live-handle limit this table holds calls to.
    pub fn table_limit(&self) -> usize {
        self.table_limit
    }

    /// The next handle value to issue.
    fn next_handle(&self) -> u64 {
        FIRST_OBJECT_HANDLE + u64::from(self.next_index) * OBJECT_HANDLE_STRIDE
    }

    /// A handle to a new object this table knows only the kind of, and the
    /// object. `None` when no more handles can be given out.
    pub(super) fn issue_foreign(&mut self, kind: &str) -> Option<(u64, u32)> {
        self.room().ok()?;
        let state = ObjectState::Foreign {
            type_name: kind.to_string(),
        };
        let object = self.new_object(state, None);
        self.issue(object).ok().map(|handle| (handle, object))
    }

    /// One more handle of a live object; `None` when the table is full.
    pub(super) fn issue_again(&mut self, object: u32) -> Option<u64> {
        self.issue(object).ok()
    }

    /// The object behind a live handle of such a kind.
    pub(super) fn foreign_object(&self, handle: u64) -> Option<u32> {
        self.foreign_type(handle)?;
        self.object_of(handle)
    }

    /// Make the event behind `handle` a timer.
    pub(super) fn make_timer(&mut self, handle: u64) {
        let id = self.object_of(handle);
        self.timers.extend(id.map(|id| (id, None)));
    }

    /// Set when the timer behind `handle` is due; `false` when it is none.
    pub(super) fn set_timer(&mut self, handle: u64, due: Option<u64>) -> bool {
        let id = self.object_of(handle);
        let Some(timer) = id.and_then(|id| self.timers.get_mut(&id)) else {
            return false;
        };
        *timer = due;
        if due.is_some() {
            self.set_event(handle, false);
        }
        true
    }

    /// Make the event behind `handle` a thread, which signals it when it ends.
    pub(super) fn make_thread(&mut self, handle: u64, number: usize) {
        let id = self.object_of(handle);
        self.threads.extend(id.map(|id| (id, number)));
    }

    /// The number of the thread behind `handle`.
    pub(super) fn thread(&self, handle: u64) -> Option<usize> {
        self.threads.get(&self.object_of(handle)?).copied()
    }

    /// What Windows calls the type of the object behind `handle`.
    pub(super) fn type_of(&self, handle: u64) -> Option<String> {
        if self.thread(handle).is_some() || handle == CURRENT_THREAD_HANDLE {
            return Some("Thread".into());
        }
        if handle == CURRENT_PROCESS_HANDLE {
            return Some("Process".into());
        }
        let HandleStatus::Live(kind) = self.status(handle) else {
            return None;
        };
        let name = match kind {
            ObjectKind::Event => "Event",
            ObjectKind::Mutex => "Mutant",
            ObjectKind::Semaphore => "Semaphore",
            ObjectKind::Foreign => self.foreign_type(handle)?,
        };
        Some(name.into())
    }

    pub(super) fn set_thread(&mut self, number: usize) {
        self.thread = number;
    }

    /// The number of the object behind `handle`.
    pub(super) fn id_of(&self, handle: u64) -> Option<u32> {
        self.object_of(handle)
    }

    /// Signal an event by its number.
    pub(super) fn signal(&mut self, id: u32) {
        if let ObjectState::Event { signalled, .. } = &mut self.live_object_mut(id).state {
            *signalled = true;
        }
    }

    /// Signal a thread that ends. Its mutexes are abandoned.
    pub(super) fn end_thread(&mut self, number: usize) {
        let ended = self.threads.iter().filter(|(_, own)| **own == number);
        for id in Vec::from_iter(ended.map(|(id, _)| *id)) {
            self.signal(id);
        }
        for slot in &mut self.objects {
            if let ObjectSlot::Live(KernelObject {
                state:
                    ObjectState::Mutex {
                        recursion: recursion @ 1..,
                        owner,
                        abandoned,
                    },
                ..
            }) = slot
                && *owner == number
            {
                (*recursion, *abandoned) = (0, true);
            }
        }
    }

    /// Take what thread `number` waits for, and say what its wait answers; `None` when it
    /// has to wait more.
    pub(super) fn take(
        &mut self,
        handles: &[u64],
        every: bool,
        number: usize,
        now: u64,
    ) -> Option<u64> {
        while self.ring(handles, now).is_some() {}
        let is_free = |handle: &u64| {
            let object = self.object(*handle);
            object.is_some_and(|object| object.state.signalled(number))
        };
        let first = match every {
            true => handles.iter().all(is_free).then_some(0)?,
            false => handles.iter().position(is_free)?,
        };
        let taken = if every {
            handles
        } else {
            &handles[first..=first]
        };
        let mut answer = u64::from(WAIT_OBJECT_0) + first as u64;
        for handle in taken {
            let state = &mut self.object_mut(*handle)?.state;
            state.acquire(number);
            if let ObjectState::Mutex { abandoned, .. } = state
                && std::mem::take(abandoned)
            {
                answer = WAIT_ABANDONED_0 + first as u64;
            }
        }
        Some(answer)
    }

    /// When the next timer among `handles` is due.
    pub(super) fn next_due(&self, handles: &[u64]) -> Option<u64> {
        let due = handles
            .iter()
            .filter_map(|handle| *self.timers.get(&self.object_of(*handle)?)?);
        due.min()
    }

    /// Signal the first timer among `handles` that is due by `until`, and say when
    /// it was.
    fn ring(&mut self, handles: &[u64], until: u64) -> Option<u64> {
        if self.timers.is_empty() {
            return None;
        }
        let due = handles.iter().filter_map(|handle| {
            let due = (*self.timers.get(&self.object_of(*handle)?)?)?;
            (due <= until).then_some((due, *handle))
        });
        let (due, handle) = due.min()?;
        let id = self.object_of(handle)?;
        self.timers.insert(id, None);
        self.set_event(handle, true);
        Some(due)
    }

    /// The index of a value this table's numbering has issued, live or
    /// closed: below the high-water mark `next_index`.
    fn issued_index(&self, handle: u64) -> Option<u32> {
        if handle < FIRST_OBJECT_HANDLE {
            return None;
        }
        let offset = handle - FIRST_OBJECT_HANDLE;
        if !offset.is_multiple_of(OBJECT_HANDLE_STRIDE) {
            return None;
        }
        let index = u32::try_from(offset / OBJECT_HANDLE_STRIDE).ok()?;
        (index < self.next_index).then_some(index)
    }

    /// The object a live handle names.
    fn object_of(&self, handle: u64) -> Option<u32> {
        match self.issued_index(handle) {
            Some(index) => self.live.get(&index).copied(),
            None => self.seeded.get(&handle).copied(),
        }
    }

    /// What `handle` is to this table.
    ///
    /// The `Closed` arm reads "at or above the first handle, below the next one
    /// to be handed out, and not live" — exact because handles are monotonic
    /// and never reused — **or** "adopted from a dump and not live", which is
    /// exact for the same reason: an adopted value is never given out again
    /// either.
    pub fn status(&self, handle: u64) -> HandleStatus {
        if let Some(object) = self.object_of(handle) {
            return HandleStatus::Live(self.live_object(object).state.kind());
        }
        if self.issued_index(handle).is_some() || self.adopted.contains(&handle) {
            return HandleStatus::Closed;
        }
        HandleStatus::Unknown
    }

    /// Bind the `HANDLE` value a dumped process held to an object of the kind
    /// its type name says, so that the value resolves here the way it did
    /// there. This is what seeds the table from a `HandleDataStream`;
    /// [`WindowsEnvironment::seed_handles_from`](super::WindowsEnvironment::seed_handles_from)
    /// is the loop over it.
    ///
    /// # Which kind, from which type name
    ///
    /// The type name is the kernel's (`NtQueryObject(ObjectTypeInformation)`
    /// spelling), and three of them are objects this table models:
    ///
    /// | dump type | kind | seeded state, and why |
    /// |---|---|---|
    /// | `Event` | [`ObjectKind::Event`] | **manual-reset, unsignalled.** Neither is in what the loader can read (see `MinidumpLoader::handles`), so both are choices. Unsignalled because a wait that returns `WAIT_OBJECT_0` on a state nobody recorded is the invented answer this module refuses everywhere else, while `WAIT_TIMEOUT` on a zero wait is what a guest sees for an event that has not fired. Manual-reset because it is the one whose later behaviour depends least on the unknown: every `SetEvent` leaves it signalled until a `ResetEvent`, and two reads see one answer. |
    /// | `Mutant` | [`ObjectKind::Mutex`] | **unowned.** The owner is not readable either; unowned is signalled to the one thread here, which is also what a mutex the dumped thread held *would* answer that same thread. |
    /// | `Semaphore` | [`ObjectKind::Semaphore`] | **count 0, maximum `LONG_MAX`.** Unsignalled, for the event's reason; the ceiling is the largest a `CreateSemaphoreW` could have asked for, so no `ReleaseSemaphore` the guest makes is refused on a maximum nobody knows. |
    /// | anything else | [`ObjectKind::Foreign`] | none: the type name is kept, `CloseHandle`/`NtClose` succeed, and every other operation refuses naming the type. |
    ///
    /// The kinds are pinned by `tests/winapi_test.rs`; the loader side by
    /// `tests/minidump_streams_host_oracle.rs`.
    ///
    /// # Which name
    ///
    /// The dump records the NT path; a guest names the same object the Win32
    /// way, through `OpenEventW`. So the session-local prefix
    /// `\Sessions\<n>\BaseNamedObjects\` is dropped and the bare name is what
    /// enters the namespace — `OpenEventW(L"x")` then finds the event the
    /// dumped process created as `x` — and `\BaseNamedObjects\x` becomes
    /// `Global\x`, which is the Win32 spelling of the global namespace. One
    /// edge is not handled: for a process in **session 0** (a service) a
    /// bare `OpenEventW(L"x")` names `\BaseNamedObjects\x` directly, so a
    /// guest lifted from a session-0 dump would have to say `Global\x` to
    /// find its own event here; the dump does not record which session the
    /// process ran in, and no test process runs there. Any other path (a
    /// `Key` under `\REGISTRY\…`, a `File` under `\Device\…`) is kept whole,
    /// and an empty name is an unnamed object. Two dump handles to one named
    /// event become two handles to one object here, as they were there; a
    /// foreign object never enters the namespace, because two `File` handles
    /// with one path are two file objects and nothing here can open a foreign
    /// object by name anyway.
    ///
    /// # The table limit
    ///
    /// A seeded handle counts toward [`PROCESS_HANDLE_TABLE_ENTRIES`] as it
    /// did in the dumped process, and seeding is **not** refused at the
    /// limit: the dump's table is a fact about that process, and a process
    /// cannot have held more than the limit. What the limit refuses is the
    /// guest's own next handle.
    ///
    /// # What is refused, by name
    ///
    /// A value this table cannot bind without contradicting itself is an
    /// [`AdoptError`] rather than a skip: `NULL`, `INVALID_HANDLE_VALUE` and
    /// the two pseudo-handles, which are sentinels; anything at or above
    /// [`FIRST_OBJECT_HANDLE`], which a real Windows handle table cannot
    /// produce (see the module docs) and which would break the closed/unknown
    /// split; and a value that is **live** here — a dump that lists one
    /// handle twice, or a table seeded a second time before anything was
    /// closed — which is named together with what already holds it. A value
    /// adopted, closed and adopted again is accepted: the dump's table never
    /// produces that sequence (the environment seeds once, at install), and
    /// the guest's own close is what freed the value.
    pub fn adopt(
        &mut self,
        entry: &crate::process_trait::HandleEntry,
    ) -> std::result::Result<ObjectKind, AdoptError> {
        let handle = entry.handle;
        if handle == 0 || handle == INVALID_HANDLE_VALUE || Self::is_pseudo_handle(handle) {
            return Err(AdoptError::Sentinel { handle });
        }
        if handle >= FIRST_OBJECT_HANDLE {
            return Err(AdoptError::AboveRealHandles { handle });
        }
        if let Some(&live) = self.seeded.get(&handle) {
            return Err(AdoptError::Taken {
                handle,
                kind: self.live_object(live).state.kind(),
                name: self.object_names.get(&live).map(|(_, name)| name.clone()),
            });
        }

        let state = match entry.type_name.as_str() {
            "Event" => ObjectState::Event {
                manual_reset: true,
                signalled: false,
            },
            "Mutant" => ObjectState::Mutex {
                recursion: 0,
                owner: 0,
                abandoned: false,
            },
            "Semaphore" => ObjectState::Semaphore {
                count: 0,
                maximum: i64::from(i32::MAX),
            },
            other => ObjectState::Foreign {
                type_name: other.to_string(),
            },
        };
        let kind = state.kind();
        let name = win32_name_of_nt_path(&entry.object_name);

        // A modelled kind with a name joins the object that already holds it,
        // exactly as `create` would; a foreign one never enters the namespace.
        let existing = match (kind, name.as_deref()) {
            (ObjectKind::Foreign, _) | (_, None) => None,
            (kind, Some(name)) => self.names.get(&(kind, name.to_string())).copied(),
        };
        let id = match existing {
            Some(id) => id,
            None => self.new_object(state, name),
        };

        self.seeded.insert(handle, id);
        self.adopted.insert(handle);
        self.live_handles += 1;
        self.live_object_mut(id).handles += 1;
        Ok(kind)
    }

    /// The kernel type name behind a [`ObjectKind::Foreign`] handle — `File`,
    /// `Key`, … — for the refusal that names it. `None` for a handle that is
    /// not live or names a modelled kind.
    pub fn foreign_type(&self, handle: u64) -> Option<&str> {
        match &self.object(handle)?.state {
            ObjectState::Foreign { type_name } => Some(type_name),
            _ => None,
        }
    }

    /// How many handles this table adopted from a dump, live or since closed.
    pub fn adopted_handles(&self) -> usize {
        self.adopted.len()
    }

    /// Whether `handle` is one of the two pseudo-handles, which are sentinels
    /// rather than table entries. See the module docs for the two operations
    /// that still have an exact answer for them.
    pub fn is_pseudo_handle(handle: u64) -> bool {
        handle == CURRENT_PROCESS_HANDLE || handle == CURRENT_THREAD_HANDLE
    }

    /// How many handles are open, the table's own and the seeded ones: the
    /// count the table limit is held against.
    pub fn live_handles(&self) -> usize {
        self.live_handles
    }

    /// How many objects exist. Differs from [`live_handles`](Self::live_handles)
    /// exactly when a handle has been duplicated or a name reopened.
    pub fn live_objects(&self) -> usize {
        self.live_objects
    }

    /// Which kinds of object currently exist, so a test can put a floor under
    /// how much of this table it actually exercised.
    pub fn kinds_in_use(&self) -> Vec<ObjectKind> {
        let mut kinds: Vec<ObjectKind> = self
            .objects
            .iter()
            .filter_map(|slot| match slot {
                ObjectSlot::Live(object) => Some(object.state.kind()),
                ObjectSlot::Free { .. } => None,
            })
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        kinds
    }

    /// The name `handle`'s object was created under, for a failure message.
    pub fn name_of(&self, handle: u64) -> Option<&str> {
        let object = self.object_of(handle)?;
        self.object_names
            .get(&object)
            .map(|(_, name)| name.as_str())
    }

    /// Whether one more handle may be issued: the live-handle limit first
    /// (the Windows answer), then the numbering.
    fn room(&self) -> std::result::Result<(), IssueRefusal> {
        if self.live_handles >= self.table_limit {
            return Err(IssueRefusal::TableFull);
        }
        if self.next_handle() > LAST_OBJECT_HANDLE {
            return Err(IssueRefusal::Exhausted);
        }
        Ok(())
    }

    /// A fresh handle naming `object`, or why there is none.
    fn issue(&mut self, object: u32) -> std::result::Result<u64, IssueRefusal> {
        self.room()?;
        let handle = self.next_handle();
        self.live.insert(self.next_index, object);
        self.next_index += 1;
        self.live_handles += 1;
        self.live_object_mut(object).handles += 1;
        Ok(handle)
    }

    /// Put `state` in the slab, reusing a free entry if there is one.
    fn new_object(&mut self, state: ObjectState, name: Option<String>) -> u32 {
        let object = KernelObject { state, handles: 0 };
        let kind = object.state.kind();
        let id = if self.free_object == NO_FREE_OBJECT {
            let id = u32::try_from(self.objects.len())
                .ok()
                .filter(|&id| id != NO_FREE_OBJECT)
                .expect("fewer live objects than live handles, and those are held under u32::MAX by the table limit");
            self.objects.push(ObjectSlot::Live(object));
            id
        } else {
            let id = self.free_object;
            let ObjectSlot::Free { next } = self.objects[id as usize] else {
                unreachable!("the free list names only free entries");
            };
            self.free_object = next;
            self.objects[id as usize] = ObjectSlot::Live(object);
            id
        };
        self.live_objects += 1;
        if let Some(name) = name {
            // A foreign object keeps its path for the failure messages and
            // never enters the namespace (see `adopt`).
            if kind != ObjectKind::Foreign {
                self.names.insert((kind, name.clone()), id);
            }
            self.object_names.insert(id, (kind, name));
        }
        id
    }

    /// Take an object out of the slab and, if it had a name, out of the
    /// namespace — so a later `CreateEventW` with the same name creates a new
    /// event rather than finding a dead one, which is what Windows does when
    /// the last handle to a named object closes.
    fn free(&mut self, id: u32) {
        self.timers.remove(&id);
        self.threads.remove(&id);
        if let Some(key) = self.object_names.remove(&id)
            && self.names.get(&key) == Some(&id)
        {
            self.names.remove(&key);
        }
        self.objects[id as usize] = ObjectSlot::Free {
            next: self.free_object,
        };
        self.free_object = id;
        self.live_objects -= 1;
    }

    /// Create an object, or find the one that already holds `name`.
    fn create(&mut self, state: ObjectState, name: Option<&str>) -> CreateOutcome {
        let kind = state.kind();
        if let Some(name) = name {
            let key = (kind, name.to_string());
            if let Some(&existing) = self.names.get(&key) {
                return match self.issue(existing) {
                    Ok(handle) => CreateOutcome::Existing(handle),
                    Err(refusal) => refusal.outcome(),
                };
            }
            // A name held by a *different* kind resolves and then fails the
            // type check, which is a different answer from "no such name".
            // It needs no handle, so it is answered before the table limit
            // is asked: the kernel resolves the name before it inserts a
            // handle (not measured on a full table).
            if [ObjectKind::Event, ObjectKind::Mutex, ObjectKind::Semaphore]
                .into_iter()
                .any(|other| other != kind && self.names.contains_key(&(other, name.to_string())))
            {
                return CreateOutcome::KindMismatch;
            }
        }
        if let Err(refusal) = self.room() {
            return refusal.outcome();
        }
        let id = self.new_object(state, name.map(str::to_string));
        match self.issue(id) {
            Ok(handle) => CreateOutcome::Created(handle),
            Err(refusal) => {
                // `room` said yes a moment ago and nothing changed since.
                self.free(id);
                refusal.outcome()
            }
        }
    }

    /// `CreateEventW`/`CreateEventA`/`CreateEventExW`.
    pub fn create_event(
        &mut self,
        manual_reset: bool,
        initial_state: bool,
        name: Option<&str>,
    ) -> CreateOutcome {
        self.create(
            ObjectState::Event {
                manual_reset,
                signalled: initial_state,
            },
            name,
        )
    }

    /// `CreateMutexW`/`CreateMutexA`/`CreateMutexExW`.
    ///
    /// With `initial_owner`, the current thread has taken it once.
    pub fn create_mutex(&mut self, initial_owner: bool, name: Option<&str>) -> CreateOutcome {
        self.create(
            ObjectState::Mutex {
                recursion: u32::from(initial_owner),
                owner: self.thread,
                abandoned: false,
            },
            name,
        )
    }

    /// `CreateSemaphoreW`/`CreateSemaphoreExW`. The caller has already checked
    /// the counts; see `create_semaphore_api`.
    pub fn create_semaphore(
        &mut self,
        initial: i64,
        maximum: i64,
        name: Option<&str>,
    ) -> CreateOutcome {
        self.create(
            ObjectState::Semaphore {
                count: initial,
                maximum,
            },
            name,
        )
    }

    /// A second handle to the object called `name`: `Ok(None)` when no
    /// object of that kind holds it, and the refusal when one does but no
    /// handle can be issued (a full table answers 1450 to `OpenEventW`,
    /// measured).
    pub fn open_named(
        &mut self,
        kind: ObjectKind,
        name: &str,
    ) -> std::result::Result<Option<u64>, IssueRefusal> {
        let Some(&id) = self.names.get(&(kind, name.to_string())) else {
            return Ok(None);
        };
        self.issue(id).map(Some)
    }

    /// What `NtQueryEvent`, `NtQueryMutant` and `NtQuerySemaphore` say of `handle`'s
    /// object, as two 32-bit words: an event's type (0 by hand, 1 by itself) and state; a
    /// mutant's count (1 free, 0 taken once, -1 twice …) and, in bytes, whether this
    /// thread holds it and whether it was abandoned; a semaphore's count and maximum.
    pub(super) fn basic_information(&self, handle: u64) -> Option<(ObjectKind, [u32; 2])> {
        let state = &self.object(handle)?.state;
        let words = match *state {
            ObjectState::Event {
                manual_reset,
                signalled,
            } => [u32::from(!manual_reset), u32::from(signalled)],
            ObjectState::Mutex {
                recursion,
                owner,
                abandoned,
            } => {
                let held = recursion > 0 && owner == self.thread;
                let count = 1 - i64::from(recursion);
                [count as u32, u32::from(held) | u32::from(abandoned) << 8]
            }
            ObjectState::Semaphore { count, maximum } => [count as u32, maximum as u32],
            ObjectState::Foreign { .. } => return None,
        };
        Some((state.kind(), words))
    }

    /// The kind of the object that holds `name`, if one does.
    pub(super) fn kind_named(&self, name: &str) -> Option<ObjectKind> {
        let mut names = self.names.keys();
        names.find(|(_, own)| own == name).map(|(kind, _)| *kind)
    }

    /// The name an object holds that is `name` but for the case of its letters
    /// (`OBJ_CASE_INSENSITIVE`); the same name first.
    pub(super) fn name_like(&self, name: &str) -> Option<String> {
        if self.kind_named(name).is_some() {
            return Some(name.to_string());
        }
        let upper = name.to_uppercase();
        let mut names = self.names.keys();
        let found = names.find(|(_, own)| own.to_uppercase() == upper);
        found.map(|(_, own)| own.clone())
    }

    /// A second handle to whatever `handle` names, which is `DuplicateHandle`:
    /// `Ok(None)` when `handle` is not live.
    ///
    /// With `close_source`, `handle` is closed **first** and the duplicate
    /// takes its slot — which is why the host's `DuplicateHandle` with
    /// `DUPLICATE_CLOSE_SOURCE` succeeds on a full table (measured) — unless
    /// it carries [`HANDLE_FLAG_PROTECT_FROM_CLOSE`], which keeps it open and
    /// leaves the duplicate to need a slot of its own. The object lives on
    /// through the move whatever else holds it. On a refusal the source has
    /// still been closed, as Windows documents for `DUPLICATE_CLOSE_SOURCE`
    /// ("regardless of any error status returned").
    pub fn duplicate(
        &mut self,
        handle: u64,
        close_source: bool,
    ) -> std::result::Result<Option<u64>, IssueRefusal> {
        let Some(object) = self.object_of(handle) else {
            return Ok(None);
        };
        if !close_source || self.flags(handle).unwrap_or(0) & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 {
            return self.issue(object).map(Some);
        }
        // Keep the object alive across the close: count the duplicate's
        // reference before the source's goes.
        self.live_object_mut(object).handles += 1;
        self.close(handle);
        let issued = self.issue(object);
        let holder = self.live_object_mut(object);
        holder.handles -= 1;
        if holder.handles == 0 {
            self.free(object);
        }
        issued.map(Some)
    }

    /// `SetEvent`/`ResetEvent`. `None` when the handle does not name an event.
    pub fn set_event(&mut self, handle: u64, signal: bool) -> Option<()> {
        match &mut self.object_mut(handle)?.state {
            ObjectState::Event { signalled, .. } => {
                *signalled = signal;
                Some(())
            }
            _ => None,
        }
    }

    /// Whether `handle`'s event is signalled. For tests and failure messages;
    /// no shim reads it.
    pub fn event_is_signalled(&self, handle: u64) -> Option<bool> {
        match &self.object(handle)?.state {
            ObjectState::Event { signalled, .. } => Some(*signalled),
            _ => None,
        }
    }

    /// `ReleaseMutex`. `Err(())` is `ERROR_NOT_OWNER`: this thread does not hold it.
    pub fn release_mutex(&mut self, handle: u64) -> Option<std::result::Result<(), ()>> {
        let thread = self.thread;
        match &mut self.object_mut(handle)?.state {
            ObjectState::Mutex {
                recursion, owner, ..
            } => {
                if *recursion == 0 || *owner != thread {
                    Some(Err(()))
                } else {
                    *recursion -= 1;
                    Some(Ok(()))
                }
            }
            _ => None,
        }
    }

    /// `ReleaseSemaphore`. `Ok(previous)` on success; `Err(())` when the
    /// release would take the count past the maximum, which is
    /// `ERROR_TOO_MANY_POSTS`.
    pub fn release_semaphore(
        &mut self,
        handle: u64,
        release: i64,
    ) -> Option<std::result::Result<i64, ()>> {
        match &mut self.object_mut(handle)?.state {
            ObjectState::Semaphore { count, maximum } => {
                let previous = *count;
                if previous + release > *maximum {
                    return Some(Err(()));
                }
                *count = previous + release;
                Some(Ok(previous))
            }
            _ => None,
        }
    }

    /// The count and maximum behind `handle`, for tests.
    pub fn semaphore_counts(&self, handle: u64) -> Option<(i64, i64)> {
        match &self.object(handle)?.state {
            ObjectState::Semaphore { count, maximum } => Some((*count, *maximum)),
            _ => None,
        }
    }

    /// How many times its owner holds the mutex behind `handle`.
    pub fn mutex_recursion(&self, handle: u64) -> Option<u32> {
        match &self.object(handle)?.state {
            ObjectState::Mutex { recursion, .. } => Some(*recursion),
            _ => None,
        }
    }

    /// Whether a wait on `handle` would be satisfied right now, without taking
    /// the object.
    pub fn is_signalled(&self, handle: u64) -> Option<bool> {
        Some(self.object(handle)?.state.signalled(self.thread))
    }

    /// Take the object `handle` names, which is the state change a satisfied
    /// wait makes. `None` when the handle is not live.
    pub fn acquire(&mut self, handle: u64) -> Option<()> {
        let thread = self.thread;
        self.object_mut(handle)?.state.acquire(thread);
        Some(())
    }

    /// This handle's `HANDLE_FLAG_*` bits.
    pub fn flags(&self, handle: u64) -> Option<u32> {
        self.object_of(handle)?;
        Some(self.flags.get(&handle).copied().unwrap_or(0))
    }

    /// `SetHandleInformation`: replace the bits named by `mask` with those in
    /// `flags`, leaving the rest alone.
    pub fn set_flags(&mut self, handle: u64, mask: u32, flags: u32) -> Option<()> {
        let old = self.flags(handle)?;
        let new = (old & !mask) | (flags & mask);
        if new == 0 {
            self.flags.remove(&handle);
        } else {
            self.flags.insert(handle, new);
        }
        Some(())
    }

    /// Close `handle`, dropping its object when the last handle to it goes.
    pub fn close(&mut self, handle: u64) -> CloseOutcome {
        let Some(object) = self.object_of(handle) else {
            return CloseOutcome::NotOpen;
        };
        if self.flags(handle).unwrap_or(0) & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 {
            return CloseOutcome::Protected;
        }
        match self.issued_index(handle) {
            Some(index) => {
                self.live.remove(&index);
            }
            None => {
                self.seeded.remove(&handle);
            }
        }
        self.flags.remove(&handle);
        self.live_handles -= 1;
        let holder = self.live_object_mut(object);
        holder.handles -= 1;
        if holder.handles == 0 {
            self.free(object);
        }
        CloseOutcome::Closed
    }

    fn live_object(&self, id: u32) -> &KernelObject {
        match &self.objects[id as usize] {
            ObjectSlot::Live(object) => object,
            ObjectSlot::Free { .. } => unreachable!("a live handle names a live object"),
        }
    }

    fn live_object_mut(&mut self, id: u32) -> &mut KernelObject {
        match &mut self.objects[id as usize] {
            ObjectSlot::Live(object) => object,
            ObjectSlot::Free { .. } => unreachable!("a live handle names a live object"),
        }
    }

    fn object(&self, handle: u64) -> Option<&KernelObject> {
        let id = self.object_of(handle)?;
        Some(self.live_object(id))
    }

    fn object_mut(&mut self, handle: u64) -> Option<&mut KernelObject> {
        let id = self.object_of(handle)?;
        Some(self.live_object_mut(id))
    }
}

/// Why [`HandleTable::adopt`] refused a dump's handle value. Each arm names
/// the value, and the last names what already holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdoptError {
    /// `NULL`, `INVALID_HANDLE_VALUE` or a pseudo-handle: sentinels, not
    /// table entries, on Windows as here.
    Sentinel {
        /// The value refused.
        handle: u64,
    },
    /// At or above [`FIRST_OBJECT_HANDLE`], which a real Windows handle table
    /// cannot produce and this table reserves for its own numbering.
    AboveRealHandles {
        /// The value refused.
        handle: u64,
    },
    /// Already live in this table.
    Taken {
        /// The value refused.
        handle: u64,
        /// What the live handle names.
        kind: ObjectKind,
        /// Its name, when it has one.
        name: Option<String>,
    },
}

impl std::fmt::Display for AdoptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdoptError::Sentinel { handle } => write!(
                f,
                "handle {handle:#x} from the dump's handle table is a sentinel value (NULL, INVALID_HANDLE_VALUE or a pseudo-handle), not a handle-table entry, and cannot name an object here"
            ),
            AdoptError::AboveRealHandles { handle } => write!(
                f,
                "handle {handle:#x} from the dump's handle table is at or above {FIRST_OBJECT_HANDLE:#x}, where this environment's own handles live; a real Windows handle table cannot produce that value, so the dump's table is not one this environment can seed from"
            ),
            AdoptError::Taken { handle, kind, name } => {
                write!(
                    f,
                    "handle {handle:#x} from the dump's handle table is already live in this environment as "
                )?;
                match name {
                    Some(name) => write!(f, "the {} `{name}`", kind.label()),
                    None => write!(f, "an unnamed {}", kind.label()),
                }?;
                write!(
                    f,
                    "; a dump that lists one handle value twice, or a table seeded twice, cannot be bound without one of the two objects losing its handle"
                )
            }
        }
    }
}

impl std::error::Error for AdoptError {}

/// The name a guest would use for an object the dump records under an NT
/// path — see [`HandleTable::adopt`], "Which name". `None` for an empty
/// path, which is an unnamed object.
fn win32_name_of_nt_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    // `\Sessions\<digits>\BaseNamedObjects\<name>`: the session-local
    // namespace, which is where a bare Win32 name lands.
    if let Some(rest) = path.strip_prefix("\\Sessions\\")
        && let Some((session, rest)) = rest.split_once('\\')
        && !session.is_empty()
        && session.bytes().all(|b| b.is_ascii_digit())
        && let Some(name) = rest.strip_prefix("BaseNamedObjects\\")
        && !name.is_empty()
    {
        return Some(name.to_string());
    }
    // `\BaseNamedObjects\<name>`: the global namespace, `Global\` in Win32.
    if let Some(name) = path.strip_prefix("\\BaseNamedObjects\\")
        && !name.is_empty()
    {
        return Some(format!("Global\\{name}"));
    }
    Some(path.to_string())
}

// ===========================================================================
// The handlers
// ===========================================================================

/// Read an optional object name: `NULL` is an unnamed object, not an error.
pub(super) fn optional_wide_name(call: &ApiCall<'_>, pointer: u64) -> Result<Option<String>> {
    if pointer == 0 {
        Ok(None)
    } else {
        Ok(Some(call.read_wide_string(pointer)?))
    }
}

/// The ANSI half of [`optional_wide_name`].
fn optional_ansi_name(call: &ApiCall<'_>, pointer: u64) -> Result<Option<String>> {
    if pointer == 0 {
        Ok(None)
    } else {
        Ok(Some(call.read_c_string(pointer)?))
    }
}

/// Turn a [`CreateOutcome`] into the `(HANDLE, GetLastError)` pair Windows
/// produces, in one place so every `Create*` below agrees.
///
/// The `Existing` arm is the interesting one: it **succeeds** and sets
/// `ERROR_ALREADY_EXISTS`, because that code is the only way a caller learns it
/// opened rather than created. A shim that cleared the error there would leave
/// a guest initialising a shared object twice.
pub(super) fn finish_create(call: &mut ApiCall<'_>, outcome: CreateOutcome) -> Result<u64> {
    match outcome {
        CreateOutcome::Created(handle) => Ok(handle),
        CreateOutcome::Existing(handle) => {
            call.set_last_error(ERROR_ALREADY_EXISTS)?;
            Ok(handle)
        }
        CreateOutcome::KindMismatch => {
            call.set_last_error(ERROR_INVALID_HANDLE)?;
            Ok(0)
        }
        CreateOutcome::TableFull => {
            call.set_last_error(ERROR_NO_SYSTEM_RESOURCES)?;
            Ok(0)
        }
        CreateOutcome::Exhausted => Err(numbering_exhausted(call)),
    }
}

/// The answer to a handle that could not be issued: a full table is the
/// host's `NULL`/`FALSE` with [`ERROR_NO_SYSTEM_RESOURCES`] (the caller
/// returns its own failure value), the end of the numbering stops the run.
fn refuse_issue(call: &mut ApiCall<'_>, refusal: IssueRefusal) -> Result<u64> {
    match refusal {
        IssueRefusal::TableFull => {
            call.set_last_error(ERROR_NO_SYSTEM_RESOURCES)?;
            Ok(0)
        }
        IssueRefusal::Exhausted => Err(numbering_exhausted(call)),
    }
}

/// The run's end when the numbering runs out. Not a Windows answer: Windows
/// reuses handle values, and this table does not (module docs).
fn numbering_exhausted(call: &ApiCall<'_>) -> remu64::EmulatorError {
    call.fail(format!(
        "the handle numbering is exhausted: this table hands out handles from {FIRST_OBJECT_HANDLE:#x} in steps of {OBJECT_HANDLE_STRIDE} and never reuses one, and it has reached {LAST_OBJECT_HANDLE:#x}, the largest value a 32-bit guest's HANDLE can hold. Wrapping would hand back a handle that is already live, or one closed earlier, where Windows would hand back a free value; the live-handle limit a guest can see is {PROCESS_HANDLE_TABLE_ENTRIES:#x}, and this is not it."
    ))
}

/// The failure for a handle this table never handed out.
///
/// One function so that every operation refuses in the same words, and so the
/// reason travels with it: the object it names has a state this environment
/// cannot know, and any answer would be an invention the guest acts on.
fn unknown_handle(call: &mut ApiCall<'_>, handle: u64) -> remu64::EmulatorError {
    call.refuse(
        super::ShimRefusalReason::UnknownObjectHandle,
        format!(
            "handle {:#x} was not produced by this environment: it names a kernel object that came \
         from an API this layer does not implement, or from the handle table of the process the \
         dump was taken of. Its state is not knowable here, so answering would invent one. \
         Handles this table hands out start at {:#x}.",
            handle, FIRST_OBJECT_HANDLE
        ),
    )
}

/// The failure for a wait on a handle seeded from the dump whose type this
/// table does not model.
///
/// Distinct from [`unknown_handle`] in what it can say: the handle *is*
/// known — the dump's handle table named it — and what is missing is the
/// object's state, which for a `File` or a `Section` is not in the dump and
/// not something one thread on no kernel could know. So the refusal names
/// the type, which is the fact that decides whether the guest's wait could
/// ever have an answer here.
fn foreign_wait(call: &ApiCall<'_>, handle: u64) -> remu64::EmulatorError {
    let type_name = call
        .state()
        .objects
        .foreign_type(handle)
        .unwrap_or("foreign")
        .to_string();
    call.fail(format!(
        "handle {handle:#x} is a {type_name} handle from the dump's handle table, and a {type_name} cannot be waited on here: this environment models events, mutexes and semaphores, whose whole state is knowable on one thread, and a {type_name}'s signalled state is neither in the dump nor knowable. CloseHandle on it succeeds; a wait has no answer, so the run stops rather than inventing one."
    ))
}

/// `HANDLE CreateEventW(LPSECURITY_ATTRIBUTES lpEventAttributes,
/// BOOL bManualReset, BOOL bInitialState, LPCWSTR lpName)` — four arguments.
///
/// The security attributes are read as a pointer and ignored, which is what
/// this environment can honestly do with them: there is one process, one
/// thread, and no security descriptor to apply. `bInheritHandle` inside the
/// structure would matter only across a `CreateProcess` this layer does not
/// have.
pub fn create_event_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let _attributes = call.arg(0)?;
    let manual_reset = call.arg_u32(1)? != 0;
    let initial_state = call.arg_u32(2)? != 0;
    let name_pointer = call.arg(3)?;
    let name = optional_wide_name(call, name_pointer)?;
    let outcome =
        call.state_mut()
            .objects
            .create_event(manual_reset, initial_state, name.as_deref());
    finish_create(call, outcome)
}

/// `HANDLE CreateEventA(LPSECURITY_ATTRIBUTES, BOOL bManualReset,
/// BOOL bInitialState, LPCSTR lpName)` — the same four, with an ANSI name.
pub fn create_event_a(call: &mut ApiCall<'_>) -> Result<u64> {
    let _attributes = call.arg(0)?;
    let manual_reset = call.arg_u32(1)? != 0;
    let initial_state = call.arg_u32(2)? != 0;
    let name_pointer = call.arg(3)?;
    let name = optional_ansi_name(call, name_pointer)?;
    let outcome =
        call.state_mut()
            .objects
            .create_event(manual_reset, initial_state, name.as_deref());
    finish_create(call, outcome)
}

/// `HANDLE CreateEventExW(LPSECURITY_ATTRIBUTES lpEventAttributes,
/// LPCWSTR lpName, DWORD dwFlags, DWORD dwDesiredAccess)` — four arguments,
/// and **the two booleans are now bits in `dwFlags`**.
///
/// That reordering is the whole reason this is a separate handler rather than
/// an alias: `CreateEventW`'s second argument is `bManualReset` and this one's
/// is the *name*. A shared body would read the name pointer as a boolean and
/// create an auto-reset event for every named request.
pub fn create_event_ex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let _attributes = call.arg(0)?;
    let name_pointer = call.arg(1)?;
    let flags = call.arg_u32(2)?;
    let _access = call.arg_u32(3)?;
    let name = optional_wide_name(call, name_pointer)?;
    let outcome = call.state_mut().objects.create_event(
        flags & CREATE_EVENT_MANUAL_RESET != 0,
        flags & CREATE_EVENT_INITIAL_SET != 0,
        name.as_deref(),
    );
    finish_create(call, outcome)
}

/// `HANDLE OpenEventW(DWORD dwDesiredAccess, BOOL bInheritHandle,
/// LPCWSTR lpName)` — three arguments.
///
/// A name no object holds answers `NULL` with `ERROR_FILE_NOT_FOUND`, which is
/// the host's answer and is *not* a plausible zero: this machine's object
/// namespace is exactly what this run created, so "no such object" is a fact
/// about it rather than a limitation being papered over. A `NULL` name is
/// `ERROR_INVALID_PARAMETER`; there is no such thing as opening the unnamed.
pub fn open_event_w(call: &mut ApiCall<'_>) -> Result<u64> {
    open_named(call, ObjectKind::Event)
}

/// `HANDLE OpenMutexW(DWORD, BOOL, LPCWSTR)` — see [`open_event_w`].
pub fn open_mutex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    open_named(call, ObjectKind::Mutex)
}

/// `HANDLE OpenSemaphoreW(DWORD, BOOL, LPCWSTR)` — see [`open_event_w`].
pub fn open_semaphore_w(call: &mut ApiCall<'_>) -> Result<u64> {
    open_named(call, ObjectKind::Semaphore)
}

/// The body all three `Open*W` shims share: they differ only in which kind of
/// object the name has to belong to.
fn open_named(call: &mut ApiCall<'_>, kind: ObjectKind) -> Result<u64> {
    let _access = call.arg_u32(0)?;
    let _inherit = call.arg_u32(1)?;
    let name_pointer = call.arg(2)?;
    if name_pointer == 0 {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    let name = call.read_wide_string(name_pointer)?;
    open_known(call, kind, &name)
}

fn open_known(call: &mut ApiCall<'_>, kind: ObjectKind, name: &str) -> Result<u64> {
    match call.state_mut().objects.open_named(kind, name) {
        Ok(Some(handle)) => Ok(handle),
        Ok(None) => {
            call.set_last_error(ERROR_FILE_NOT_FOUND)?;
            Ok(0)
        }
        // A full table: `NULL` with 1450, measured on the host.
        Err(refusal) => refuse_issue(call, refusal),
    }
}

/// `HANDLE CreateSemaphoreA(LPSECURITY_ATTRIBUTES, LONG, LONG, LPCSTR)`.
fn create_semaphore_a(call: &mut ApiCall<'_>) -> Result<u64> {
    let initial = i64::from(call.arg_u32(1)? as i32);
    let maximum = i64::from(call.arg_u32(2)? as i32);
    let name = call.arg(3)?;
    let name = optional_ansi_name(call, name)?;
    create_semaphore_named(call, initial, maximum, name)
}

/// The narrow names of `OpenEvent` and its like.
fn open_named_a(call: &mut ApiCall<'_>, kind: ObjectKind) -> Result<u64> {
    let name = call.arg(2)?;
    let Some(name) = optional_ansi_name(call, name)? else {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    };
    open_known(call, kind, &name)
}

pub(super) const HANDLERS: &[super::world::Row] = &[
    (
        "CreateSemaphoreA",
        super::ShimAbi::stdcall(4),
        create_semaphore_a,
    ),
    ("OpenSemaphoreA", super::ShimAbi::stdcall(3), |call| {
        open_named_a(call, ObjectKind::Semaphore)
    }),
    ("OpenEventA", super::ShimAbi::stdcall(3), |call| {
        open_named_a(call, ObjectKind::Event)
    }),
];

/// `BOOL SetEvent(HANDLE hEvent)` — one argument.
pub fn set_event(call: &mut ApiCall<'_>) -> Result<u64> {
    signal_event(call, true)
}

/// `BOOL ResetEvent(HANDLE hEvent)` — one argument.
pub fn reset_event(call: &mut ApiCall<'_>) -> Result<u64> {
    signal_event(call, false)
}

/// The body behind `SetEvent` and `ResetEvent`.
///
/// A handle of the wrong *kind* — a mutex passed to `SetEvent` — is
/// `ERROR_INVALID_HANDLE` rather than a loud failure: this table knows exactly
/// what the handle names, so the guest has made a type error Windows also
/// rejects, and there is an answer for it.
fn signal_event(call: &mut ApiCall<'_>, signal: bool) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    match call.state().objects.status(handle) {
        HandleStatus::Live(ObjectKind::Event) => {
            call.state_mut().objects.set_event(handle, signal);
            Ok(1)
        }
        HandleStatus::Live(_) | HandleStatus::Closed => {
            call.set_last_error(ERROR_INVALID_HANDLE)?;
            Ok(0)
        }
        HandleStatus::Unknown => Err(unknown_handle(call, handle)),
    }
}

/// `HANDLE CreateMutexW(LPSECURITY_ATTRIBUTES, BOOL bInitialOwner,
/// LPCWSTR lpName)` — three arguments.
pub fn create_mutex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let _attributes = call.arg(0)?;
    let initial_owner = call.arg_u32(1)? != 0;
    let name_pointer = call.arg(2)?;
    let name = optional_wide_name(call, name_pointer)?;
    let outcome = call
        .state_mut()
        .objects
        .create_mutex(initial_owner, name.as_deref());
    finish_create(call, outcome)
}

/// `HANDLE CreateMutexA(LPSECURITY_ATTRIBUTES, BOOL bInitialOwner,
/// LPCSTR lpName)` — three arguments, ANSI name.
pub fn create_mutex_a(call: &mut ApiCall<'_>) -> Result<u64> {
    let _attributes = call.arg(0)?;
    let initial_owner = call.arg_u32(1)? != 0;
    let name_pointer = call.arg(2)?;
    let name = optional_ansi_name(call, name_pointer)?;
    let outcome = call
        .state_mut()
        .objects
        .create_mutex(initial_owner, name.as_deref());
    finish_create(call, outcome)
}

/// `HANDLE CreateMutexExW(LPSECURITY_ATTRIBUTES, LPCWSTR lpName,
/// DWORD dwFlags, DWORD dwDesiredAccess)` — **four** arguments, one more than
/// `CreateMutexW`, with the owner flag moved into `dwFlags` exactly as
/// [`create_event_ex_w`] moves the event's two booleans.
pub fn create_mutex_ex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let _attributes = call.arg(0)?;
    let name_pointer = call.arg(1)?;
    let flags = call.arg_u32(2)?;
    let _access = call.arg_u32(3)?;
    let name = optional_wide_name(call, name_pointer)?;
    let outcome = call
        .state_mut()
        .objects
        .create_mutex(flags & CREATE_MUTEX_INITIAL_OWNER != 0, name.as_deref());
    finish_create(call, outcome)
}

/// `BOOL ReleaseMutex(HANDLE hMutex)` — one argument.
///
/// A mutex the thread does not hold answers `FALSE` with `ERROR_NOT_OWNER`.
pub fn release_mutex(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    match call.state().objects.status(handle) {
        HandleStatus::Live(ObjectKind::Mutex) => {
            match call.state_mut().objects.release_mutex(handle) {
                Some(Ok(())) => Ok(1),
                _ => {
                    call.set_last_error(ERROR_NOT_OWNER)?;
                    Ok(0)
                }
            }
        }
        HandleStatus::Live(_) | HandleStatus::Closed => {
            call.set_last_error(ERROR_INVALID_HANDLE)?;
            Ok(0)
        }
        HandleStatus::Unknown => Err(unknown_handle(call, handle)),
    }
}

/// `HANDLE CreateSemaphoreW(LPSECURITY_ATTRIBUTES, LONG lInitialCount,
/// LONG lMaximumCount, LPCWSTR lpName)` — four arguments.
pub fn create_semaphore_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let _attributes = call.arg(0)?;
    let initial = i64::from(call.arg_u32(1)? as i32);
    let maximum = i64::from(call.arg_u32(2)? as i32);
    let name_pointer = call.arg(3)?;
    create_semaphore_api(call, initial, maximum, name_pointer)
}

/// `HANDLE CreateSemaphoreExW(LPSECURITY_ATTRIBUTES, LONG lInitialCount,
/// LONG lMaximumCount, LPCWSTR lpName, DWORD dwFlags, DWORD dwDesiredAccess)`
/// — **six** arguments, `_CreateSemaphoreExW@24`.
///
/// Unlike the `Ex` forms of the event and the mutex, this one does *not* move
/// anything into its flags: the counts and the name keep their places and two
/// arguments are appended. `dwFlags` is documented reserved and must be zero,
/// so nothing here reads it for meaning.
pub fn create_semaphore_ex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let _attributes = call.arg(0)?;
    let initial = i64::from(call.arg_u32(1)? as i32);
    let maximum = i64::from(call.arg_u32(2)? as i32);
    let name_pointer = call.arg(3)?;
    let _flags = call.arg_u32(4)?;
    let _access = call.arg_u32(5)?;
    create_semaphore_api(call, initial, maximum, name_pointer)
}

/// The shared body, and the count validation both spellings need.
///
/// `lMaximumCount` must be positive and `lInitialCount` must be in
/// `0..=lMaximumCount`; anything else is `NULL` with
/// `ERROR_INVALID_PARAMETER`. The counts are `LONG`, so they are read as signed
/// 32-bit values — a negative one arrives as a very large `DWORD` if it is not,
/// and would pass a naive `initial <= maximum` test.
fn create_semaphore_api(
    call: &mut ApiCall<'_>,
    initial: i64,
    maximum: i64,
    name_pointer: u64,
) -> Result<u64> {
    let name = optional_wide_name(call, name_pointer)?;
    create_semaphore_named(call, initial, maximum, name)
}

fn create_semaphore_named(
    call: &mut ApiCall<'_>,
    initial: i64,
    maximum: i64,
    name: Option<String>,
) -> Result<u64> {
    if maximum <= 0 || initial < 0 || initial > maximum {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    let outcome = call
        .state_mut()
        .objects
        .create_semaphore(initial, maximum, name.as_deref());
    finish_create(call, outcome)
}

/// `BOOL ReleaseSemaphore(HANDLE hSemaphore, LONG lReleaseCount,
/// LPLONG lpPreviousCount)` — three arguments.
///
/// The previous count is written **only on success**, which is what the host
/// does and is the half a shim gets wrong: a guest that reads its out-parameter
/// after a failure must find what it put there, not a count the call did not
/// take.
pub fn release_semaphore(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    let release = i64::from(call.arg_u32(1)? as i32);
    let previous_out = call.arg(2)?;

    match call.state().objects.status(handle) {
        HandleStatus::Live(ObjectKind::Semaphore) => {}
        HandleStatus::Live(_) | HandleStatus::Closed => {
            call.set_last_error(ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        HandleStatus::Unknown => return Err(unknown_handle(call, handle)),
    }

    if release <= 0 {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }

    match call.state_mut().objects.release_semaphore(handle, release) {
        Some(Ok(previous)) => {
            if previous_out != 0 {
                // `LPLONG` is a pointer to a 32-bit LONG at both widths, so
                // this is an explicit 4-byte store rather than a pointer-width
                // one: writing eight bytes into a 32-bit guest's `LONG` would
                // overwrite the four bytes after it.
                call.engine()
                    .memory
                    .write_u32(previous_out, previous as u32)?;
            }
            Ok(1)
        }
        _ => {
            call.set_last_error(ERROR_TOO_MANY_POSTS)?;
            Ok(0)
        }
    }
}

/// What a wait that was not satisfied answers: cases 2, 3 and 4 of the module
/// docs, in one place so the two `WaitFor*` families cannot diverge.
///
/// `what` names the object in the refusal, because "this run stopped in an
/// infinite wait" is only actionable if it says *which*.
pub(super) fn unsatisfied_wait(call: &mut ApiCall<'_>, timeout: u32, what: &str) -> Result<u64> {
    if timeout == INFINITE {
        return Err(call.fail(format!(
            "an INFINITE wait on {} that is not signalled cannot return. This emulator runs one \
             instruction stream, so nothing can signal it while this call is blocked, and on \
             Windows this call does not return either. WAIT_OBJECT_0 would say the object was \
             signalled when it was not, and WAIT_TIMEOUT is a value INFINITE never produces — so \
             there is no answer, and the run stops here rather than inventing one.",
            what
        )));
    }
    // Provably the whole interval: the only code that could signal the object
    // is the code blocked in this call. The emulated clock moves by the full
    // timeout, as `Sleep` does, so a guest timing its own wait sees it.
    clock::sleep(call.engine(), timeout);
    Ok(u64::from(WAIT_TIMEOUT))
}

/// How to describe the object behind `handle` in an unsatisfied wait's
/// refusal.
///
/// Never reached for a foreign handle: both wait paths refuse one through
/// [`foreign_wait`], which names the type itself, before any wait is
/// unsatisfied. So there is no arm for it here, and `label()`'s generic
/// wording is what such a handle would get if that ever changed.
pub(super) fn describe(call: &ApiCall<'_>, handle: u64) -> String {
    if handle == CURRENT_PROCESS_HANDLE {
        return "the current process (which has not exited)".to_string();
    }
    if handle == CURRENT_THREAD_HANDLE {
        return "the current thread (which has not exited)".to_string();
    }
    let kind = match call.state().objects.status(handle) {
        HandleStatus::Live(kind) => kind.label(),
        _ => "object",
    };
    match call.state().objects.name_of(handle) {
        Some(name) => format!("the {} `{}` ({:#x})", kind, name, handle),
        None => format!("the unnamed {} {:#x}", kind, handle),
    }
}

/// `DWORD WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds)` — two
/// arguments.
pub fn wait_for_single_object(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    let timeout = call.arg_u32(1)?;
    wait_one(call, handle, timeout)
}

/// `DWORD WaitForSingleObjectEx(HANDLE hHandle, DWORD dwMilliseconds,
/// BOOL bAlertable)` — three arguments.
///
/// `bAlertable` is read and does not change the answer, and that is the same
/// call [`clock::sleep_ex`] makes: the other outcome it
/// enables is `WAIT_IO_COMPLETION`, which means an APC ran during the wait, and
/// this environment has no APC queue for anything to have been queued on.
pub fn wait_for_single_object_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    let timeout = call.arg_u32(1)?;
    let _alertable = call.arg_u32(2)?;
    wait_one(call, handle, timeout)
}

/// When a wait that starts now ends, by the emulated clock.
pub(super) fn deadline(call: &mut ApiCall<'_>, timeout: u32) -> u64 {
    if timeout == INFINITE {
        return u64::MAX;
    }
    let ticks = u64::from(timeout) * clock::TICKS_PER_MILLISECOND;
    call.engine().cpu.tsc.saturating_add(ticks)
}

/// Go to when the next timer among `handles` is due, unless the wait ends first.
pub(super) fn let_timer_ring(call: &mut ApiCall<'_>, handles: &[u64], until: u64) -> bool {
    let Some(due) = call.state_mut().objects.ring(handles, until) else {
        return false;
    };
    let now = &mut call.engine().cpu.tsc;
    *now = due.max(*now);
    true
}

/// Whether the handles of a wait can be waited on: `Some` is the answer that ends the
/// wait at once, `WAIT_FAILED` for a handle that was closed.
pub(super) fn check_wait(call: &mut ApiCall<'_>, handles: &[u64]) -> Result<Option<u64>> {
    for &handle in handles {
        if HandleTable::is_pseudo_handle(handle) {
            continue;
        }
        match call.state().objects.status(handle) {
            HandleStatus::Live(ObjectKind::Foreign) => return Err(foreign_wait(call, handle)),
            HandleStatus::Live(_) => {}
            HandleStatus::Closed => {
                call.set_last_error(ERROR_INVALID_HANDLE)?;
                return Ok(Some(u64::from(WAIT_FAILED)));
            }
            HandleStatus::Unknown => return Err(unknown_handle(call, handle)),
        }
    }
    Ok(None)
}

/// Take one of `handles`, or all, if they are signalled now.
pub(super) fn take_now(call: &mut ApiCall<'_>, handles: &[u64], every: bool) -> Option<u64> {
    let (engine, state) = call.split();
    let thread = state.objects.thread;
    state.objects.take(handles, every, thread, engine.cpu.tsc)
}

/// Read the `count` handles of a guest's array, at its pointer width.
pub(super) fn read_handles(call: &mut ApiCall<'_>, count: u32, array: u64) -> Result<Vec<u64>> {
    let stride = call.teb_layout().pointer_bytes();
    // Both callers bound `count` first: 64 objects, 63 with messages.
    let mut handles = Vec::with_capacity(count as usize);
    for index in 0..u64::from(count) {
        let handle = call.read_pointer(array + index * stride)?;
        handles.push(call.handle(handle));
    }
    Ok(handles)
}

/// The body both single-object waits share.
pub(super) fn wait_one(call: &mut ApiCall<'_>, handle: u64, timeout: u32) -> Result<u64> {
    wait_on(call, &[handle], false, timeout)
}

/// Wait for one of `handles`, or all.
///
/// A **closed** handle is `WAIT_FAILED` with `ERROR_INVALID_HANDLE`, not a
/// timeout: the guest is waiting on something it already released, and Windows
/// tells it so. The current process and thread have not ended, so neither is ever
/// signalled.
fn wait_on(call: &mut ApiCall<'_>, handles: &[u64], every: bool, timeout: u32) -> Result<u64> {
    if let Some(woken) = call.woken() {
        return Ok(woken.unwrap_or(u64::from(WAIT_TIMEOUT)));
    }
    if let Some(failed) = check_wait(call, handles)? {
        return Ok(failed);
    }
    let until = deadline(call, timeout);
    loop {
        if let Some(answer) = take_now(call, handles, every) {
            return Ok(answer);
        }
        if timeout != 0 && call.has_company() {
            let on = For::Objects(handles.to_vec(), every);
            return call.wait(on, until, None);
        }
        if !let_timer_ring(call, handles, until) {
            break;
        }
    }
    let what = match handles {
        [handle] => describe(call, *handle),
        _ if every => format!("all {} of the objects waited on", handles.len()),
        _ => format!("any of the {} objects waited on", handles.len()),
    };
    unsatisfied_wait(call, timeout, &what)
}

/// `DWORD WaitForMultipleObjects(DWORD nCount, const HANDLE *lpHandles,
/// BOOL bWaitAll, DWORD dwMilliseconds)` — four arguments.
pub fn wait_for_multiple_objects(call: &mut ApiCall<'_>) -> Result<u64> {
    let count = call.arg_u32(0)?;
    let handles = call.arg(1)?;
    let wait_all = call.arg_u32(2)? != 0;
    let timeout = call.arg_u32(3)?;
    wait_many(call, count, handles, wait_all, timeout)
}

/// `DWORD WaitForMultipleObjectsEx(DWORD nCount, const HANDLE *lpHandles,
/// BOOL bWaitAll, DWORD dwMilliseconds, BOOL bAlertable)` — five arguments.
pub fn wait_for_multiple_objects_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let count = call.arg_u32(0)?;
    let handles = call.arg(1)?;
    let wait_all = call.arg_u32(2)? != 0;
    let timeout = call.arg_u32(3)?;
    let _alertable = call.arg_u32(4)?;
    wait_many(call, count, handles, wait_all, timeout)
}

/// The body both array waits share.
///
/// The array is read at the **guest's** pointer width, which is the only place
/// in this module that distinction bites: a 32-bit guest's `HANDLE[]` has
/// four-byte elements, and reading eight would take each handle glued to the
/// one after it.
///
/// `bWaitAll` is all-or-nothing and the check comes before any acquisition, so
/// a wait that cannot be satisfied leaves every object exactly as it found
/// them. Taking three of four and then timing out would consume signals the
/// guest was never told it had.
pub(super) fn wait_many(
    call: &mut ApiCall<'_>,
    count: u32,
    array: u64,
    wait_all: bool,
    timeout: u32,
) -> Result<u64> {
    if count == 0 || count > MAXIMUM_WAIT_OBJECTS {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(u64::from(WAIT_FAILED));
    }

    // A null `lpHandles` is **not** checked, and that is measured rather than
    // an omission: the host dereferences it and faults. Reading it here faults
    // too, where Windows would, instead of turning an access violation into a
    // documented error code the real call never returns.

    let handles = read_handles(call, count, array)?;
    wait_on(call, &handles, wait_all, timeout)
}

/// `BOOL CloseHandle(HANDLE hObject)` — one argument.
///
/// See the module docs for the three-way split. In short: a live handle closes
/// and answers `TRUE`; a pseudo-handle answers `TRUE` and does nothing, which
/// is what Windows documents; a handle this table already closed answers
/// `FALSE` with `ERROR_INVALID_HANDLE`, because that is what a machine with no
/// debugger attached answers; and a handle from somewhere else stops the run.
pub fn close_handle(call: &mut ApiCall<'_>) -> Result<u64> {
    match close(call)? {
        CloseOutcome::Closed => Ok(1),
        CloseOutcome::Protected | CloseOutcome::NotOpen => {
            call.set_last_error(ERROR_INVALID_HANDLE)?;
            Ok(0)
        }
    }
}

/// `NTSTATUS NtClose(HANDLE Handle)` — one argument, `_NtClose@4`, and the same
/// object table under `ntdll`'s own name.
///
/// The *value* differs from [`close_handle`] and the behaviour does not: an
/// `NTSTATUS` is not a `BOOL`, so success is `STATUS_SUCCESS` (zero, where
/// `CloseHandle`'s success is one) and failure is [`STATUS_INVALID_HANDLE`].
/// It does not touch `GetLastError`, because a native API does not — it is
/// `RtlNtStatusToDosError` that turns its status into one, and
/// [`ntstatus`](super::ntstatus) already implements that mapping.
pub fn nt_close(call: &mut ApiCall<'_>) -> Result<u64> {
    match close(call)? {
        CloseOutcome::Closed => Ok(u64::from(STATUS_SUCCESS)),
        CloseOutcome::Protected | CloseOutcome::NotOpen => Ok(u64::from(STATUS_INVALID_HANDLE)),
    }
}

/// Close a handle; a simulated world's file or search goes with its last one.
pub(super) fn close_own(state: &mut WinEnvState, handle: u64) -> CloseOutcome {
    let object = state.objects.foreign_object(handle);
    let outcome = state.objects.close(handle);
    if let (Some(object), Some(world)) = (object, &mut state.run_records.world)
        && let ObjectSlot::Free { .. } = state.objects.objects[object as usize]
    {
        world.closed(object);
    }
    outcome
}

/// The close both spellings share, including the pseudo-handle case.
fn close(call: &mut ApiCall<'_>) -> Result<CloseOutcome> {
    let handle = call.arg_handle(0)?;
    if HandleTable::is_pseudo_handle(handle) {
        // Windows documents that closing a pseudo-handle has no effect and
        // succeeds. There is nothing here to release either, so the answer is
        // the same for the same reason rather than by coincidence.
        return Ok(CloseOutcome::Closed);
    }
    match call.state().objects.status(handle) {
        HandleStatus::Unknown => Err(unknown_handle(call, handle)),
        _ => Ok(close_own(call.state_mut(), handle)),
    }
}

/// `BOOL DuplicateHandle(HANDLE hSourceProcessHandle, HANDLE hSourceHandle,
/// HANDLE hTargetProcessHandle, LPHANDLE lpTargetHandle,
/// DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwOptions)` — **seven**
/// arguments, `_DuplicateHandle@28`, the widest signature in this module.
///
/// Two things are refused rather than approximated:
///
/// * **A source or target process that is not this one.** There is one process
///   here; a handle into another one names an object in an address space that
///   does not exist.
/// * **Duplicating a pseudo-handle.** See the module docs — the point of that
///   idiom is to get a handle that is *not* `-2` and that can be closed, and
///   this table has no thread object to hand one out for.
///
/// `DUPLICATE_CLOSE_SOURCE` is honoured, because it is a state change this
/// table can make exactly, and it is the option a guest is most likely to
/// notice: the source handle really is gone afterwards.
pub fn duplicate_handle(call: &mut ApiCall<'_>) -> Result<u64> {
    let source_process = call.arg_handle(0)?;
    let source = call.arg_handle(1)?;
    let target_process = call.arg_handle(2)?;
    let target_out = call.arg(3)?;
    let _access = call.arg_u32(4)?;
    let _inherit = call.arg_u32(5)?;
    let options = call.arg_u32(6)?;

    for (which, process) in [("source", source_process), ("target", target_process)] {
        if process != CURRENT_PROCESS_HANDLE {
            return Err(call.refuse(
                super::ShimRefusalReason::ForeignProcess,
                format!(
                    "the {} process handle is {:#x} rather than the current-process pseudo-handle \
                 {:#x}: this environment models one process, so a handle into another one names \
                 an object in an address space that does not exist here",
                    which, process, CURRENT_PROCESS_HANDLE
                ),
            ));
        }
    }

    duplicate_own(call, source, target_out, options)
}

/// `DuplicateHandle` within this process: `TRUE`, or `FALSE` with the last error.
pub(super) fn duplicate_own(
    call: &mut ApiCall<'_>,
    source: u64,
    target_out: u64,
    options: u32,
) -> Result<u64> {
    if HandleTable::is_pseudo_handle(source) {
        return Err(call.fail(format!(
            "cannot duplicate the pseudo-handle {:#x}: on Windows the duplicate is a real handle \
             to this thread or process — one that is not equal to GetCurrentThread() and that \
             CloseHandle really closes — and this object table models events, mutexes and \
             semaphores only. Handing the pseudo-handle back would make a guest comparing the two \
             find them equal where Windows finds them different.",
            source
        )));
    }

    match call.state().objects.status(source) {
        HandleStatus::Live(_) => {}
        HandleStatus::Closed => {
            call.set_last_error(ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        HandleStatus::Unknown => return Err(unknown_handle(call, source)),
    }

    // A null `lpTargetHandle` **succeeds** and writes nothing — measured, and
    // it is the documented way to spell "close the source and give me
    // nothing", which is `DUPLICATE_CLOSE_SOURCE` with nowhere to put the
    // duplicate. Returning `ERROR_INVALID_PARAMETER` there, which is what this
    // handler did first, would fail a call the host completes.
    let close_source = options & DUPLICATE_CLOSE_SOURCE != 0;
    if target_out != 0 {
        // With `DUPLICATE_CLOSE_SOURCE` the source is closed first and the
        // duplicate takes its slot, which is why the host succeeds here on a
        // full table (measured, O-H); without it, a full table is `FALSE`
        // with 1450 (measured), and nothing is written here.
        match call.state_mut().objects.duplicate(source, close_source) {
            Ok(Some(duplicate)) => call.write_pointer(target_out, duplicate)?,
            Ok(None) => {
                return Err(call.fail(format!(
                    "handle {source:#x} was live a moment ago and the table no longer has it; the object table is inconsistent"
                )));
            }
            Err(refusal) => return refuse_issue(call, refusal),
        }
    } else if close_source {
        close_own(call.state_mut(), source);
    }
    Ok(1)
}

/// `BOOL GetHandleInformation(HANDLE hObject, LPDWORD lpdwFlags)` — two
/// arguments.
pub fn get_handle_information(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    let out = call.arg(1)?;
    let Some(flags) = handle_flags(call, handle)? else {
        // Measured: the out-parameter is left exactly as the guest had it on
        // the failing path, so nothing is written before this returns.
        call.set_last_error(ERROR_INVALID_HANDLE)?;
        return Ok(0);
    };
    // `LPDWORD`, so four bytes at both widths. A null pointer is not checked:
    // the host dereferences it and faults, and so does this.
    call.engine().memory.write_u32(out, flags)?;
    Ok(1)
}

/// `BOOL SetHandleInformation(HANDLE hObject, DWORD dwMask, DWORD dwFlags)` —
/// three arguments.
///
/// [`HANDLE_FLAG_PROTECT_FROM_CLOSE`] is real state here rather than a stored
/// bit nothing reads: [`close_handle`] refuses a handle carrying it, which is
/// what the flag is for.
pub fn set_handle_information(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    let mask = call.arg_u32(1)?;
    let flags = call.arg_u32(2)?;
    if HandleTable::is_pseudo_handle(handle) {
        // Measured, and it is the one place the two halves of this pair
        // disagree: a pseudo-handle *reads* as zero flags and **refuses** the
        // write, with `ERROR_ACCESS_DENIED` rather than
        // `ERROR_INVALID_HANDLE`. A shim that answered the same code to both
        // would tell a guest the handle was bad when the host says it is fine
        // and unwritable.
        call.set_last_error(ERROR_ACCESS_DENIED)?;
        return Ok(0);
    }
    if handle_flags(call, handle)?.is_none() {
        call.set_last_error(ERROR_INVALID_HANDLE)?;
        return Ok(0);
    }
    call.state_mut().objects.set_flags(handle, mask, flags);
    Ok(1)
}

/// The per-handle flags, or `None` when this table has no flags to give, which
/// is a closed handle.
///
/// A pseudo-handle reads as **zero flags** rather than as a failure, which is
/// measured: `GetHandleInformation(GetCurrentThread(), &f)` succeeds on the
/// host and reports `0`. That is exact rather than convenient — a pseudo-handle
/// is neither inheritable nor protected from close, because it is not a handle
/// table entry at all.
///
/// An **unknown** handle still stops the run, so the `None` here never stands
/// in for "a handle from somewhere else".
fn handle_flags(call: &mut ApiCall<'_>, handle: u64) -> Result<Option<u32>> {
    if HandleTable::is_pseudo_handle(handle) {
        return Ok(Some(0));
    }
    match call.state().objects.status(handle) {
        HandleStatus::Live(_) => Ok(call.state().objects.flags(handle)),
        HandleStatus::Closed => Ok(None),
        HandleStatus::Unknown => Err(unknown_handle(call, handle)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four numeric properties the module docs claim, checked rather than
    /// asserted in prose. The last one is the load-bearing one: a real Windows
    /// handle table cannot reach this base, which is what makes
    /// [`HandleStatus::Unknown`] mean "not mine" rather than "not recorded".
    #[test]
    fn a_handle_is_a_multiple_of_four_that_is_neither_null_nor_invalid() {
        let mut table = HandleTable::new();
        let CreateOutcome::Created(first) = table.create_event(true, false, None) else {
            panic!("an unnamed event is always created");
        };
        let CreateOutcome::Created(second) = table.create_event(true, false, None) else {
            panic!("and so is the next one");
        };

        for handle in [first, second] {
            assert_ne!(handle, 0, "NULL is CreateEventW's failure value");
            assert_ne!(handle, INVALID_HANDLE_VALUE, "-1 is a different failure");
            assert_ne!(handle, CURRENT_PROCESS_HANDLE);
            assert_ne!(handle, CURRENT_THREAD_HANDLE);
            assert!(
                handle.is_multiple_of(4),
                "{handle:#x} is not a multiple of four"
            );
            assert!(
                handle <= u64::from(u32::MAX),
                "a 32-bit HANDLE holds four bytes"
            );
            assert!(
                handle > 0x0400_0000,
                "{handle:#x} is inside the range a real process's handle table can produce, so a \
                 dumped guest's own handle could collide with it"
            );
        }
        assert_eq!(second - first, OBJECT_HANDLE_STRIDE);
    }

    /// The three-way status split, which is the whole reason handles are never
    /// reused.
    #[test]
    fn a_closed_handle_is_distinguishable_from_one_this_table_never_issued() {
        let mut table = HandleTable::new();
        let CreateOutcome::Created(handle) = table.create_event(false, false, None) else {
            panic!("created");
        };
        assert_eq!(table.status(handle), HandleStatus::Live(ObjectKind::Event));
        assert_eq!(table.close(handle), CloseOutcome::Closed);
        assert_eq!(
            table.status(handle),
            HandleStatus::Closed,
            "a handle this table took back must stay recognisably its own"
        );
        assert_eq!(table.status(0x1234), HandleStatus::Unknown);
        assert_eq!(table.status(FIRST_OBJECT_HANDLE + 2), HandleStatus::Unknown);

        // And the next handle out is a *new* number, so a use-after-close can
        // never land on somebody else's object.
        let CreateOutcome::Created(next) = table.create_event(false, false, None) else {
            panic!("created");
        };
        assert_ne!(next, handle);
        assert_eq!(table.status(handle), HandleStatus::Closed);
    }

    /// An auto-reset event is consumed by the wait that takes it; a
    /// manual-reset one is not. This is the state change that makes case 1 of
    /// the wait rules a change rather than a read.
    #[test]
    fn taking_an_auto_reset_event_clears_it_and_a_manual_reset_one_survives() {
        let mut table = HandleTable::new();
        let CreateOutcome::Created(automatic) = table.create_event(false, true, None) else {
            panic!("created");
        };
        let CreateOutcome::Created(manual) = table.create_event(true, true, None) else {
            panic!("created");
        };

        assert_eq!(table.is_signalled(automatic), Some(true));
        table.acquire(automatic);
        assert_eq!(
            table.event_is_signalled(automatic),
            Some(false),
            "an auto-reset event is reset by the wait that satisfies it"
        );

        table.acquire(manual);
        assert_eq!(
            table.event_is_signalled(manual),
            Some(true),
            "a manual-reset event stays signalled until ResetEvent"
        );
    }

    /// With one thread, a mutex is always signalled — either it is free or this
    /// thread already holds it — and the recursion count is what a wait moves.
    #[test]
    fn a_mutex_is_recursive_because_the_only_thread_that_can_own_it_is_this_one() {
        let mut table = HandleTable::new();
        let CreateOutcome::Created(mutex) = table.create_mutex(false, None) else {
            panic!("created");
        };
        assert_eq!(table.mutex_recursion(mutex), Some(0));
        assert_eq!(table.release_mutex(mutex), Some(Err(())), "not owned");

        assert_eq!(table.is_signalled(mutex), Some(true));
        table.acquire(mutex);
        table.acquire(mutex);
        assert_eq!(table.mutex_recursion(mutex), Some(2));
        assert_eq!(table.release_mutex(mutex), Some(Ok(())));
        assert_eq!(table.release_mutex(mutex), Some(Ok(())));
        assert_eq!(
            table.release_mutex(mutex),
            Some(Err(())),
            "one release per acquisition, and the third has nothing to release"
        );
    }

    /// The semaphore's arithmetic, including the ceiling that is
    /// `ERROR_TOO_MANY_POSTS`.
    #[test]
    fn a_semaphore_counts_down_on_a_wait_and_refuses_to_go_past_its_maximum() {
        let mut table = HandleTable::new();
        let CreateOutcome::Created(semaphore) = table.create_semaphore(1, 2, None) else {
            panic!("created");
        };
        assert_eq!(table.semaphore_counts(semaphore), Some((1, 2)));
        table.acquire(semaphore);
        assert_eq!(table.semaphore_counts(semaphore), Some((0, 2)));
        assert_eq!(
            table.is_signalled(semaphore),
            Some(false),
            "a semaphore at zero is not signalled"
        );
        assert_eq!(table.release_semaphore(semaphore, 2), Some(Ok(0)));
        assert_eq!(
            table.release_semaphore(semaphore, 1),
            Some(Err(())),
            "the maximum is a ceiling, and going past it is refused rather than clamped"
        );
        assert_eq!(table.semaphore_counts(semaphore), Some((2, 2)));
    }

    /// The namespace: two creations of one name are one object, and the second
    /// handle is a different number.
    #[test]
    fn a_named_object_is_found_again_rather_than_created_twice() {
        let mut table = HandleTable::new();
        let CreateOutcome::Created(first) = table.create_event(true, false, Some("shared")) else {
            panic!("created");
        };
        let CreateOutcome::Existing(second) = table.create_event(true, false, Some("shared"))
        else {
            panic!("the second creation must find the first object");
        };
        assert_ne!(first, second, "two handles, one object");
        assert_eq!(table.live_objects(), 1);
        assert_eq!(table.live_handles(), 2);

        table.set_event(first, true);
        assert_eq!(
            table.event_is_signalled(second),
            Some(true),
            "the two handles must name the same event"
        );

        // A different kind cannot take a name an event holds.
        assert_eq!(
            table.create_mutex(false, Some("shared")),
            CreateOutcome::KindMismatch
        );

        // The name goes when the last handle does.
        table.close(first);
        assert_eq!(
            table.open_named(ObjectKind::Event, "shared"),
            Ok(Some(second + OBJECT_HANDLE_STRIDE))
        );
        table.close(second);
        table.close(second + OBJECT_HANDLE_STRIDE);
        assert_eq!(table.live_objects(), 0);
        assert_eq!(table.open_named(ObjectKind::Event, "shared"), Ok(None));
    }

    /// D1 (task H2-D): the live-handle limit, at a small one. Every call that
    /// would create a handle is refused as the table, not the numbering;
    /// one close frees one slot; `DUPLICATE_CLOSE_SOURCE` moves the source's
    /// slot to the duplicate; seeded handles count; and the default is the
    /// host's constant.
    #[test]
    fn a_full_table_refuses_every_new_handle_and_a_close_frees_one() {
        assert_eq!(
            HandleTable::new().table_limit(),
            PROCESS_HANDLE_TABLE_ENTRIES
        );
        assert_eq!(PROCESS_HANDLE_TABLE_ENTRIES, 0xFF_0000);

        let mut table = HandleTable::with_table_limit(4);
        table
            .adopt(&dumped(0x40, "Event", r"\Sessions\1\BaseNamedObjects\seed"))
            .unwrap();
        let CreateOutcome::Created(named) = table.create_event(true, false, Some("n")) else {
            panic!("room for the second");
        };
        let mut last = 0;
        for _ in 0..2 {
            let CreateOutcome::Created(handle) = table.create_event(false, false, None) else {
                panic!("room up to the limit");
            };
            last = handle;
        }
        assert_eq!(table.live_handles(), 4, "the seeded handle counts");
        // Counted before any refused call, so a refusal that left an object
        // behind moves it.
        let objects = table.live_objects();
        assert_eq!(
            table.create_event(false, false, None),
            CreateOutcome::TableFull
        );
        assert_eq!(
            table.create_event(true, false, Some("n")),
            CreateOutcome::TableFull,
            "an existing name needs a handle too"
        );
        assert_eq!(
            table.create_mutex(false, Some("n")),
            CreateOutcome::KindMismatch,
            "a kind clash needs no handle"
        );
        assert_eq!(
            table.open_named(ObjectKind::Event, "n"),
            Err(IssueRefusal::TableFull)
        );
        assert_eq!(
            table.open_named(ObjectKind::Event, "absent"),
            Ok(None),
            "no such name is still no such name"
        );
        assert_eq!(table.duplicate(named, false), Err(IssueRefusal::TableFull));
        assert_eq!(
            table.live_objects(),
            objects,
            "a refused create left no object"
        );

        // DUPLICATE_CLOSE_SOURCE: the source's slot goes to the duplicate.
        let moved = table
            .duplicate(last, true)
            .expect("the source's slot")
            .expect("live");
        assert_eq!(table.status(last), HandleStatus::Closed);
        assert_eq!(table.status(moved), HandleStatus::Live(ObjectKind::Event));
        assert_eq!(table.live_handles(), 4);
        assert_eq!(
            table.live_objects(),
            objects,
            "the object lived through the move"
        );

        // A protected source is not closed, so its duplicate needs a slot.
        table.set_flags(
            moved,
            HANDLE_FLAG_PROTECT_FROM_CLOSE,
            HANDLE_FLAG_PROTECT_FROM_CLOSE,
        );
        assert_eq!(table.duplicate(moved, true), Err(IssueRefusal::TableFull));
        assert_eq!(table.status(moved), HandleStatus::Live(ObjectKind::Event));

        // One close, one create, and full again.
        assert_eq!(table.close(named), CloseOutcome::Closed);
        assert!(matches!(
            table.create_event(false, false, None),
            CreateOutcome::Created(_)
        ));
        assert_eq!(
            table.create_event(false, false, None),
            CreateOutcome::TableFull
        );
        assert_eq!(IssueRefusal::TableFull.outcome(), CreateOutcome::TableFull);
        assert_eq!(IssueRefusal::Exhausted.outcome(), CreateOutcome::Exhausted);
    }

    /// The object slab reuses its entries and the namespace forgets a dead
    /// object's name in one lookup, so a create/close loop holds one object
    /// and a named object's name is free again after its last close.
    #[test]
    fn the_object_slab_reuses_entries_and_names_are_forgotten() {
        let mut table = HandleTable::new();
        for _ in 0..1000 {
            let CreateOutcome::Created(handle) = table.create_event(false, false, Some("loop"))
            else {
                panic!("a fresh name each time round: the last close forgot it");
            };
            table.close(handle);
        }
        assert_eq!(table.live_objects(), 0);
        assert_eq!(table.objects.len(), 1, "one slab entry, reused");
        assert!(table.names.is_empty() && table.object_names.is_empty());
    }

    /// A duplicate outlives the handle it was made from, which is the only
    /// observable difference between a reference-counted object table and a map
    /// from handle to state.
    #[test]
    fn a_duplicate_keeps_the_object_alive_after_its_source_closes() {
        let mut table = HandleTable::new();
        let CreateOutcome::Created(source) = table.create_event(true, true, None) else {
            panic!("created");
        };
        let duplicate = table
            .duplicate(source, false)
            .expect("room for a handle")
            .expect("the source is live");
        assert_ne!(duplicate, source);
        assert_eq!(table.live_objects(), 1);

        table.close(source);
        assert_eq!(
            table.event_is_signalled(duplicate),
            Some(true),
            "the object must survive its first handle"
        );
        table.close(duplicate);
        assert_eq!(table.live_objects(), 0);
    }

    /// `HANDLE_FLAG_PROTECT_FROM_CLOSE` is state a close honours, and the mask
    /// leaves the other bits alone.
    #[test]
    fn protect_from_close_refuses_the_close_and_the_mask_is_a_mask() {
        let mut table = HandleTable::new();
        let CreateOutcome::Created(handle) = table.create_event(true, false, None) else {
            panic!("created");
        };
        assert_eq!(table.flags(handle), Some(0));

        table.set_flags(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        assert_eq!(table.flags(handle), Some(HANDLE_FLAG_INHERIT));

        table.set_flags(
            handle,
            HANDLE_FLAG_PROTECT_FROM_CLOSE,
            HANDLE_FLAG_PROTECT_FROM_CLOSE,
        );
        assert_eq!(
            table.flags(handle),
            Some(HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE),
            "a mask that names one bit must not clear the other"
        );
        assert_eq!(table.close(handle), CloseOutcome::Protected);
        assert_eq!(table.status(handle), HandleStatus::Live(ObjectKind::Event));

        table.set_flags(handle, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        assert_eq!(table.close(handle), CloseOutcome::Closed);
    }

    /// The two spellings of a double close say the same thing in two
    /// vocabularies, and this is where that is checked rather than restated:
    /// `NtClose`'s status must map onto `CloseHandle`'s error code.
    #[test]
    fn the_native_status_for_a_bad_handle_maps_to_the_win32_error_for_one() {
        assert_eq!(
            super::super::ntstatus::to_dos_error(STATUS_INVALID_HANDLE),
            ERROR_INVALID_HANDLE,
            "NtClose and CloseHandle must give a guest the same reason"
        );
    }

    /// The kinds a test can put a floor under.
    #[test]
    fn the_table_reports_which_kinds_of_object_it_holds() {
        let mut table = HandleTable::new();
        assert!(table.kinds_in_use().is_empty());
        table.create_event(true, false, None);
        table.create_mutex(false, None);
        table.create_semaphore(1, 1, None);
        assert_eq!(
            table.kinds_in_use(),
            vec![ObjectKind::Event, ObjectKind::Mutex, ObjectKind::Semaphore]
        );
    }

    // -----------------------------------------------------------------------
    // Seeding from a dump's handle table
    // -----------------------------------------------------------------------

    use crate::process_trait::HandleEntry as DumpHandle;

    /// One entry as `MinidumpLoader::handles` would hand it over: the
    /// kernel's type name and the NT path.
    fn dumped(handle: u64, type_name: &str, object_name: &str) -> DumpHandle {
        DumpHandle {
            handle,
            type_name: type_name.to_string(),
            object_name: object_name.to_string(),
            attributes: 0,
            granted_access: 0x1f_0003,
        }
    }

    /// The type-name table in `adopt`'s doc, and the state each kind seeds
    /// with: an event unsignalled and manual-reset, a mutex unowned, a
    /// semaphore at zero with the widest ceiling, and everything else
    /// foreign under its own type name.
    #[test]
    fn a_dumped_handle_seeds_as_the_kind_its_type_name_says_at_the_value_the_process_held() {
        let mut table = HandleTable::new();
        assert_eq!(
            table.adopt(&dumped(
                0x118,
                "Event",
                "\\Sessions\\1\\BaseNamedObjects\\seeded-event"
            )),
            Ok(ObjectKind::Event)
        );
        assert_eq!(
            table.adopt(&dumped(0x11c, "Mutant", "")),
            Ok(ObjectKind::Mutex)
        );
        assert_eq!(
            table.adopt(&dumped(0x120, "Semaphore", "")),
            Ok(ObjectKind::Semaphore)
        );
        assert_eq!(
            table.adopt(&dumped(0x4, "File", "\\Device\\HarddiskVolume3\\x")),
            Ok(ObjectKind::Foreign)
        );

        // The values are the process's own, not the table's numbering.
        assert_eq!(table.status(0x118), HandleStatus::Live(ObjectKind::Event));
        assert_eq!(table.status(0x11c), HandleStatus::Live(ObjectKind::Mutex));
        assert_eq!(
            table.status(0x120),
            HandleStatus::Live(ObjectKind::Semaphore)
        );
        assert_eq!(table.status(0x4), HandleStatus::Live(ObjectKind::Foreign));
        assert_eq!(table.adopted_handles(), 4);

        // The chosen state, pinned: the doc table says what and why.
        assert_eq!(table.event_is_signalled(0x118), Some(false));
        assert_eq!(table.is_signalled(0x118), Some(false));
        table.set_event(0x118, true);
        table.acquire(0x118);
        assert_eq!(
            table.event_is_signalled(0x118),
            Some(true),
            "a seeded event is manual-reset: a wait that takes it does not clear it"
        );
        assert_eq!(table.mutex_recursion(0x11c), Some(0), "unowned");
        assert_eq!(
            table.semaphore_counts(0x120),
            Some((0, i64::from(i32::MAX)))
        );
        assert_eq!(table.foreign_type(0x4), Some("File"));
        assert_eq!(
            table.foreign_type(0x118),
            None,
            "a modelled kind has no foreign type name"
        );
    }

    /// The NT path becomes the name a guest opens the object by, and only
    /// the two namespace prefixes are rewritten.
    #[test]
    fn a_seeded_name_is_the_win32_spelling_of_the_nt_path() {
        assert_eq!(
            win32_name_of_nt_path("\\Sessions\\1\\BaseNamedObjects\\x"),
            Some("x".to_string())
        );
        assert_eq!(
            win32_name_of_nt_path("\\Sessions\\12\\BaseNamedObjects\\a\\b"),
            Some("a\\b".to_string()),
            "only the prefix goes; a name with its own separators is kept whole"
        );
        assert_eq!(
            win32_name_of_nt_path("\\BaseNamedObjects\\x"),
            Some("Global\\x".to_string())
        );
        assert_eq!(
            win32_name_of_nt_path("\\REGISTRY\\MACHINE\\SOFTWARE"),
            Some("\\REGISTRY\\MACHINE\\SOFTWARE".to_string())
        );
        assert_eq!(
            win32_name_of_nt_path("\\Sessions\\x\\BaseNamedObjects\\y"),
            Some("\\Sessions\\x\\BaseNamedObjects\\y".to_string()),
            "a session that is not a number is not the session-local namespace"
        );
        assert_eq!(
            win32_name_of_nt_path("\\Sessions\\1\\BaseNamedObjects\\"),
            Some("\\Sessions\\1\\BaseNamedObjects\\".to_string()),
            "the directory itself is not an object in it"
        );
        assert_eq!(win32_name_of_nt_path(""), None);

        // And the mapped name is what enters the namespace: `OpenEventW` on
        // the Win32 name finds the seeded event, and a second dump handle to
        // the same named object joins it rather than making a second one.
        let mut table = HandleTable::new();
        table
            .adopt(&dumped(
                0x118,
                "Event",
                "\\Sessions\\1\\BaseNamedObjects\\x",
            ))
            .unwrap();
        table
            .adopt(&dumped(
                0x11c,
                "Event",
                "\\Sessions\\1\\BaseNamedObjects\\x",
            ))
            .unwrap();
        assert_eq!(table.live_objects(), 1, "two handles, one event");
        assert_eq!(table.name_of(0x118), Some("x"));
        let opened = table
            .open_named(ObjectKind::Event, "x")
            .expect("room for a handle")
            .expect("found by name");
        table.set_event(opened, true);
        assert_eq!(table.event_is_signalled(0x11c), Some(true));
        assert_eq!(
            table.create_event(true, false, Some("x")),
            CreateOutcome::Existing(opened + OBJECT_HANDLE_STRIDE),
            "a guest CreateEventW of the seeded name opens it, as Windows would"
        );

        // A foreign object never enters the namespace: two File handles with
        // one path are two file objects, and nothing can open one by name.
        table
            .adopt(&dumped(0x4, "File", "\\Device\\HarddiskVolume3\\x"))
            .unwrap();
        table
            .adopt(&dumped(0x8, "File", "\\Device\\HarddiskVolume3\\x"))
            .unwrap();
        assert_eq!(table.live_objects(), 3);
        assert_eq!(
            table.name_of(0x4),
            Some("\\Device\\HarddiskVolume3\\x"),
            "the name is kept for the message"
        );
    }

    /// A closed seeded handle is `Closed`, not `Unknown`: the double-close
    /// answer stays `ERROR_INVALID_HANDLE` below `FIRST_OBJECT_HANDLE`, where
    /// the arithmetic that decides it for the table's own handles cannot
    /// reach.
    #[test]
    fn a_seeded_handle_closed_once_stays_recognisably_closed() {
        let mut table = HandleTable::new();
        table.adopt(&dumped(0x118, "Event", "")).unwrap();
        table.adopt(&dumped(0x4, "File", "")).unwrap();
        assert_eq!(table.close(0x118), CloseOutcome::Closed);
        assert_eq!(table.close(0x4), CloseOutcome::Closed, "closing is exact");
        assert_eq!(table.status(0x118), HandleStatus::Closed);
        assert_eq!(table.status(0x4), HandleStatus::Closed);
        assert_eq!(table.close(0x4), CloseOutcome::NotOpen);
        assert_eq!(
            table.status(0x11c),
            HandleStatus::Unknown,
            "a value the dump never listed is still from nowhere"
        );
        assert_eq!(table.live_objects(), 0);
        assert_eq!(
            table.adopted_handles(),
            2,
            "adopted values are remembered after their close, like issued ones"
        );
    }

    /// What `adopt` refuses, each by name.
    #[test]
    fn adopt_refuses_sentinels_the_tables_own_range_and_a_value_already_live() {
        let mut table = HandleTable::new();
        for sentinel in [
            0,
            INVALID_HANDLE_VALUE,
            CURRENT_PROCESS_HANDLE,
            CURRENT_THREAD_HANDLE,
        ] {
            assert_eq!(
                table.adopt(&dumped(sentinel, "Event", "")),
                Err(AdoptError::Sentinel { handle: sentinel })
            );
        }
        assert_eq!(
            table.adopt(&dumped(FIRST_OBJECT_HANDLE, "Event", "")),
            Err(AdoptError::AboveRealHandles {
                handle: FIRST_OBJECT_HANDLE
            })
        );
        assert_eq!(
            table.adopt(&dumped(0x0400_0000, "Event", "")),
            Ok(ObjectKind::Event),
            "the largest value a real handle table can produce is fine"
        );

        table
            .adopt(&dumped(
                0x118,
                "Mutant",
                "\\Sessions\\1\\BaseNamedObjects\\m",
            ))
            .unwrap();
        let collision = table
            .adopt(&dumped(0x118, "Event", ""))
            .expect_err("a value already live is refused");
        assert_eq!(
            collision,
            AdoptError::Taken {
                handle: 0x118,
                kind: ObjectKind::Mutex,
                name: Some("m".to_string()),
            }
        );
        let text = collision.to_string();
        assert!(
            text.contains("0x118") && text.contains("mutex `m`"),
            "the collision must name the value and what holds it: {text}"
        );
        assert_eq!(table.live_handles(), 2, "nothing was disturbed");
    }
}
