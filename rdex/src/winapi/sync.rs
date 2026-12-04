//! Critical sections and SRW locks, maintained as *structures* rather than
//! stubbed as no-ops.
//!
//! # Why these cannot be no-ops
//!
//! A single-threaded emulator can never contend, so the tempting shim is
//! `Enter`/`Leave` doing nothing at all. Three measured things break if it
//! does, and every one of them is the dangerous direction — the guest carries
//! on believing something the structure does not say:
//!
//! * `TryEnterCriticalSection` **returns a value derived from the structure**.
//!   A no-op has to invent a return, and inventing `TRUE` for a section a dump
//!   captured *held by another thread* walks the guest into a critical region
//!   it does not own.
//! * `InitializeCriticalSectionEx` and `InitializeCriticalSectionAndSpinCount`
//!   **return `BOOL`**, so a no-op that leaves RAX alone sends the caller down
//!   its initialisation-failed path on whatever happened to be in the register.
//! * `DeleteCriticalSection` is routinely paired with a re-`Initialize`, and a
//!   structure that is never written keeps whatever the dump had in it — a
//!   `RecursionCount` from another thread, an `OwningThread` that is not this
//!   one.
//!
//! And a guest can read all six `RTL_CRITICAL_SECTION` fields directly; the
//! CRT does exactly that. So the fields are maintained in **guest memory**,
//! for the same reason TLS values live in the TEB: the inline path and the
//! call path must not disagree.
//!
//! # The layout, and what "never block" means here
//!
//! `RTL_CRITICAL_SECTION` is 40 bytes on x64:
//!
//! | offset | field            | width |
//! |--------|------------------|-------|
//! | `0x00` | `DebugInfo`      | 8     |
//! | `0x08` | `LockCount`      | 4     |
//! | `0x0c` | `RecursionCount` | 4     |
//! | `0x10` | `OwningThread`   | 8     |
//! | `0x18` | `LockSemaphore`  | 8     |
//! | `0x20` | `SpinCount`      | 8     |
//!
//! A 32-bit program's is 24 bytes: the same fields in the same order, the
//! 8-byte ones 4 bytes wide.
//!
//! Every value below was **measured on a live Windows host** by
//! `rdex/tests/winapi_host_oracle.rs`, not read out of a header, and in one
//! place the measurement contradicted the plan that asked for this module:
//! `DebugInfo` after `InitializeCriticalSection` is **`-1`**, not `NULL`.
//! Modern `ntdll` writes `RTL_CRITICAL_SECTION_DEBUG_NOT_PRESENT` rather than
//! allocating a debug structure. The host won, as it always does here.
//!
//! *Unheld* is `LockCount == -1`, `RecursionCount == 0`, `OwningThread == 0`.
//! *Held* is `LockCount == -2` with `RecursionCount` the nesting depth and
//! `OwningThread` the current thread id. `LockCount` stays `-2` however deep
//! the nesting goes, because the extra bits count *waiters* and there is
//! exactly one thread here, so there are none. That is the whole reason this
//! module never blocks: contention is not merely unlikely, it is
//! unrepresentable.
//!
//! What *is* representable is a section a dump captured while **another**
//! thread held it. `Enter` there would block forever on Windows, so this
//! module fails the run naming the owner, and `TryEnter` answers `FALSE` — the
//! same answer Windows gives, and the one the guest's own contended path is
//! written for.
//!
//! # `SpinCount`, and the one field deliberately not modelled
//!
//! `SetCriticalSectionSpinCount` and the `…AndSpinCount`/`…Ex` initialisers
//! store the caller's spin count in the low 24 bits and the caller's flags in
//! the top 8, which is measured and reproduced exactly. `kernel32`'s
//! `InitializeCriticalSection`, and `…Ex` with a spin count of *zero*,
//! additionally substitute a default (`0x2000` flag, spin 2000 on the probe
//! host) — and that substitution is a function of the host's **processor
//! count**: a uniprocessor Windows stores zero, because spinning for a lock no
//! other processor can release is pure waste. This emulator has one logical
//! processor by construction, so zero is stored and the divergence is named
//! here rather than reproduced. The oracle pins the non-zero cases against the
//! host and leaves the substituted default unpinned, next to the other
//! host-policy answers it refuses to pin.
//!
//! # SRW locks
//!
//! One pointer-sized word, and the encoding is measured rather than assumed:
//! `0` free, `1` held exclusive, `(readers << 4) | 1` held shared — verified
//! against `ntdll` up to twenty readers. `TryAcquire…` answers from that word;
//! the blocking forms fail loudly rather than deadlocking, for the same reason
//! `EnterCriticalSection` does.

use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Result};

use crate::syscall::GuestEngine;

/// `sizeof(RTL_CRITICAL_SECTION)` on x64.
pub const CRITICAL_SECTION_SIZE: u64 = 0x28;

/// `RTL_CRITICAL_SECTION_DEBUG_NOT_PRESENT` — what a live `ntdll` writes into
/// `DebugInfo` when it does not allocate a debug structure. Measured; it is
/// *not* `NULL`.
pub const DEBUG_INFO_NOT_PRESENT: u64 = u64::MAX;

/// `LockCount` of a section nobody holds.
pub const LOCK_COUNT_UNHELD: i32 = -1;

/// `LockCount` of a section held with no thread waiting — which, with one
/// thread, is the only way it is ever held.
pub const LOCK_COUNT_HELD: i32 = -2;

/// The bits of `SpinCount` that hold the count itself; the top eight are
/// flags. Measured: `InitializeCriticalSectionEx(cs, 1234, 0x01000000)` stores
/// `0x010004d2`, and `SetCriticalSectionSpinCount` returns `0x000004d2`.
const SPIN_COUNT_MASK: u64 = 0x00ff_ffff;

/// A view of one `RTL_CRITICAL_SECTION` in guest memory.
///
/// Deliberately not cached anywhere: the guest may write these fields itself,
/// and a host-side copy would be the thing that disagrees.
#[derive(Debug, Clone, Copy)]
pub struct CriticalSection {
    address: u64,
    /// The guest's pointer size in bytes.
    pointer: u64,
}

impl CriticalSection {
    /// Point at the `RTL_CRITICAL_SECTION` the guest keeps at `address`.
    ///
    /// Nothing is read or validated here — a view is just an address, and
    /// every accessor goes back to guest memory each time it is asked. That
    /// is the whole design: see the type's own doc.
    pub fn at(address: u64) -> Self {
        Self {
            address,
            pointer: 8,
        }
    }

    /// The one a call is about, at the caller's width.
    fn of(call: &ApiCall<'_>, address: u64) -> Self {
        Self {
            address,
            pointer: pointer_bytes(call),
        }
    }

    fn lock_count(&self) -> u64 {
        self.address + self.pointer
    }

    fn recursion(&self) -> u64 {
        self.address + self.pointer + 4
    }

    /// `OwningThread`, `LockSemaphore` and `SpinCount` are 0, 1 and 2.
    fn word(&self, index: u64) -> u64 {
        self.address + self.pointer + 8 + index * self.pointer
    }

    /// Write the whole structure as `Initialize…` leaves it.
    pub fn initialize(&self, engine: &mut GuestEngine, spin_count: u64) -> Result<()> {
        write_word(engine, self.pointer, self.address, DEBUG_INFO_NOT_PRESENT)?;
        engine
            .memory
            .write_u32(self.lock_count(), LOCK_COUNT_UNHELD as u32)?;
        engine.memory.write_u32(self.recursion(), 0)?;
        write_word(engine, self.pointer, self.word(0), 0)?;
        write_word(engine, self.pointer, self.word(1), 0)?;
        write_word(engine, self.pointer, self.word(2), spin_count)?;
        Ok(())
    }

    /// Zero all six fields, which is what `DeleteCriticalSection` leaves
    /// behind — measured, and the reason a delete/re-initialise pair works.
    pub fn delete(&self, engine: &mut GuestEngine) -> Result<()> {
        write_word(engine, self.pointer, self.address, 0)?;
        engine.memory.write_u32(self.lock_count(), 0)?;
        engine.memory.write_u32(self.recursion(), 0)?;
        write_word(engine, self.pointer, self.word(0), 0)?;
        write_word(engine, self.pointer, self.word(1), 0)?;
        write_word(engine, self.pointer, self.word(2), 0)?;
        Ok(())
    }

    /// `RecursionCount`: how many times the owning thread has entered without
    /// leaving. Zero when the section is unheld, and the count a `Leave` must
    /// drive back to zero before the section is released.
    pub fn recursion_count(&self, engine: &GuestEngine) -> Result<i32> {
        Ok(engine.memory.read_u32(self.recursion())? as i32)
    }

    /// `OwningThread`, or zero when unheld. A thread *id* on Windows despite
    /// the `HANDLE` type; this layer models one thread, so it is that
    /// thread's id or nothing.
    pub fn owning_thread(&self, engine: &GuestEngine) -> Result<u64> {
        read_word(engine, self.pointer, self.word(0))
    }

    /// The raw `SpinCount` word, **flag bits and all**.
    ///
    /// The count itself is the low 24 bits — see
    /// [`set_spin_count`](Self::set_spin_count), which masks them and is what
    /// a caller wanting the number should compare against.
    pub fn spin_count(&self, engine: &GuestEngine) -> Result<u64> {
        read_word(engine, self.pointer, self.word(2))
    }

    /// Store a new spin count keeping the flag bits, and hand back the
    /// previous count *without* them — which is what
    /// `SetCriticalSectionSpinCount` returns.
    pub fn set_spin_count(&self, engine: &mut GuestEngine, requested: u32) -> Result<u32> {
        let current = self.spin_count(engine)?;
        let flags = current & !SPIN_COUNT_MASK;
        let stored = flags | (u64::from(requested) & SPIN_COUNT_MASK);
        write_word(engine, self.pointer, self.word(2), stored)?;
        Ok((current & SPIN_COUNT_MASK) as u32)
    }

    /// Who holds this section, if anyone.
    ///
    /// `RecursionCount` rather than `OwningThread` is the held flag, and that
    /// is not a stylistic choice: a thread id of zero is perfectly possible —
    /// a fixture TEB is zeroed, and so is a dump that did not capture
    /// `ClientId` — and keying on `OwningThread == current` would then read an
    /// *unheld* section as one this thread already owns and skip the
    /// acquisition entirely.
    fn holder(&self, engine: &GuestEngine) -> Result<Option<u64>> {
        if self.recursion_count(engine)? <= 0 {
            return Ok(None);
        }
        Ok(Some(self.owning_thread(engine)?))
    }

    /// Take the section for `thread`, or say why it cannot be taken.
    ///
    /// `Ok(true)` acquired (possibly recursively), `Ok(false)` held by someone
    /// else. The blocking `Enter` turns the second into an error; `TryEnter`
    /// turns it into `FALSE`.
    pub fn try_acquire(&self, engine: &mut GuestEngine, thread: u64) -> Result<bool> {
        match self.holder(engine)? {
            Some(owner) if owner != thread => return Ok(false),
            Some(_) => {
                let depth = self.recursion_count(engine)?;
                engine
                    .memory
                    .write_u32(self.recursion(), depth.wrapping_add(1) as u32)?;
                return Ok(true);
            }
            None => {}
        }
        engine
            .memory
            .write_u32(self.lock_count(), LOCK_COUNT_HELD as u32)?;
        engine.memory.write_u32(self.recursion(), 1)?;
        write_word(engine, self.pointer, self.word(0), thread)?;
        Ok(true)
    }

    /// Give the section back one level.
    ///
    /// `Ok(false)` means `thread` was not holding it, which the caller reports
    /// rather than papering over: on Windows leaving a section you do not own
    /// corrupts it, so there is no faithful answer to copy.
    pub fn release(&self, engine: &mut GuestEngine, thread: u64) -> Result<bool> {
        match self.holder(engine)? {
            None => return Ok(false),
            Some(owner) if owner != thread => return Ok(false),
            Some(_) => {}
        }
        let depth = self.recursion_count(engine)? - 1;
        engine.memory.write_u32(self.recursion(), depth as u32)?;
        if depth == 0 {
            engine
                .memory
                .write_u32(self.lock_count(), LOCK_COUNT_UNHELD as u32)?;
            write_word(engine, self.pointer, self.word(0), 0)?;
        }
        Ok(true)
    }
}

fn read_word(engine: &GuestEngine, pointer: u64, at: u64) -> Result<u64> {
    match pointer {
        4 => engine.memory.read_u32(at).map(u64::from),
        _ => engine.memory.read_u64(at),
    }
}

fn write_word(engine: &mut GuestEngine, pointer: u64, at: u64, value: u64) -> Result<()> {
    match pointer {
        4 => engine.memory.write_u32(at, value as u32),
        _ => engine.memory.write_u64(at, value),
    }
}

/// What an `SRWLOCK`'s single word says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrwState {
    /// The word is `0` — nobody holds it.
    Free,
    /// The word is exactly `1` — a writer holds it. A single *reader* is
    /// `0x11`, not `1`, because the shared count starts at bit 4; the two
    /// states are distinct in the word.
    Exclusive,
    /// Held by `readers` shared owners.
    Shared(u64),
}

/// The measured encoding: `0` free, `1` exclusive, `(readers << 4) | 1`
/// shared.
///
/// Any other word — the low bit clear with high bits set — is not a state this
/// module can produce, and is reported rather than guessed at. A dump can
/// contain one: `ntdll`'s contended path stores a *wait-block pointer* there
/// with the low bits as flags, and a guess about which reader count that
/// encodes would be a fabrication.
pub fn srw_state(word: u64) -> Option<SrwState> {
    match word {
        0 => Some(SrwState::Free),
        1 => Some(SrwState::Exclusive),
        _ if word & 1 == 1 && word & 0b1110 == 0 => Some(SrwState::Shared(word >> 4)),
        _ => None,
    }
}

/// The word for a lock held by `readers` shared owners.
pub fn srw_shared_word(readers: u64) -> u64 {
    (readers << 4) | 1
}

/// Read an `SRWLOCK` and decode it, naming the word if it decodes to nothing.
pub fn read_srw(engine: &GuestEngine, address: u64) -> Result<SrwState> {
    decode_srw(address, engine.memory.read_u64(address)?)
}

fn decode_srw(address: u64, word: u64) -> Result<SrwState> {
    srw_state(word).ok_or_else(|| {
        EmulatorError::HookError(format!(
            "the SRWLOCK at {:#x} holds {:#x}, which is neither free (0), exclusive (1) nor \
             shared ((readers << 4) | 1). ntdll stores a wait-block pointer there while threads \
             are queued, and this environment has one thread, so that word did not come from \
             here — it came out of the dump, and what it means for the guest cannot be guessed",
            address, word
        ))
    })
}

// ---------------------------------------------------------------------------
// The handlers.
// ---------------------------------------------------------------------------

use super::threads::{For, Woken};
use super::{ApiCall, environment};

fn pointer_bytes(call: &ApiCall<'_>) -> u64 {
    call.state().teb_layout.pointer_bytes()
}

/// The `SRWLOCK` at `address`, one pointer wide.
fn lock_state(call: &ApiCall<'_>, address: u64) -> Result<SrwState> {
    decode_srw(address, call.read_pointer(address)?)
}

fn write_lock(call: &mut ApiCall<'_>, address: u64, word: u64) -> Result<()> {
    call.write_pointer(address, word)
}

/// The thread id this run reports, which is what `OwningThread` is written
/// with. Out of the TEB — see [`environment`] for why not a counter.
fn current_thread(call: &mut ApiCall<'_>) -> Result<u64> {
    let teb = call.teb();
    let layout = call.teb_layout();
    environment::current_thread_id(call.engine_ref(), &layout, teb)
}

/// A lock at an address, and how it is taken.
#[derive(Clone, Copy)]
pub(super) enum Lock {
    Section(u64),
    Exclusive(u64),
    Shared(u64),
}

impl Lock {
    /// Take it, if it is free or the thread may have it too.
    pub fn take(self, call: &mut ApiCall<'_>) -> Result<bool> {
        let (at, word) = match self {
            Lock::Section(at) => {
                let thread = current_thread(call)?;
                return CriticalSection::of(call, at).try_acquire(call.engine(), thread);
            }
            Lock::Exclusive(at) => match lock_state(call, at)? {
                SrwState::Free => (at, 1),
                _ => return Ok(false),
            },
            Lock::Shared(at) => match lock_state(call, at)? {
                SrwState::Free => (at, srw_shared_word(1)),
                SrwState::Shared(readers) => (at, srw_shared_word(readers + 1)),
                SrwState::Exclusive => return Ok(false),
            },
        };
        write_lock(call, at, word)?;
        Ok(true)
    }

    pub fn release(self, call: &mut ApiCall<'_>) -> Result<()> {
        match self {
            Lock::Section(at) => {
                let thread = current_thread(call)?;
                CriticalSection::of(call, at).release(call.engine(), thread)?;
            }
            Lock::Exclusive(at) => write_lock(call, at, 0)?,
            Lock::Shared(at) => match lock_state(call, at)? {
                SrwState::Shared(readers @ 2..) => {
                    write_lock(call, at, srw_shared_word(readers - 1))?
                }
                _ => write_lock(call, at, 0)?,
            },
        }
        Ok(())
    }

    /// Wait until its owner releases it, and then go on with the call.
    pub fn wait(self, call: &mut ApiCall<'_>, keeps: Option<Woken>) -> Result<u64> {
        let at = match self {
            Lock::Section(at) => CriticalSection::of(call, at).word(0),
            Lock::Exclusive(at) | Lock::Shared(at) => at,
        };
        let word = call.read_pointer(at)?;
        call.wait(For::Change(at, word), u64::MAX, keeps)
    }
}

/// `void InitializeCriticalSection(LPCRITICAL_SECTION)`.
pub fn initialize_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    CriticalSection::of(call, address).initialize(call.engine(), 0)?;
    Ok(0)
}

/// `BOOL InitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION, DWORD)`.
///
/// The `BOOL` is the point: 43 binaries call this and take an
/// initialisation-failed path on a zero, so a handler that left RAX alone
/// would send them down it on whatever the caller happened to have there.
pub fn initialize_critical_section_and_spin_count(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    let spin = call.arg_u32(1)?;
    CriticalSection::of(call, address)
        .initialize(call.engine(), u64::from(spin) & SPIN_COUNT_MASK)?;
    Ok(1)
}

/// `BOOL InitializeCriticalSectionEx(LPCRITICAL_SECTION, DWORD SpinCount, DWORD Flags)`.
///
/// 60 binaries call it against 79 import tables that name it — the largest
/// table-versus-callers gap in the top thirty of the depth ranking, and the
/// reason the plan warns against ranking this one by 79.
pub fn initialize_critical_section_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    let spin = call.arg_u32(1)?;
    let flags = call.arg_u32(2)?;
    let stored = (u64::from(flags) & !SPIN_COUNT_MASK) | (u64::from(spin) & SPIN_COUNT_MASK);
    CriticalSection::of(call, address).initialize(call.engine(), stored)?;
    Ok(1)
}

/// `DWORD SetCriticalSectionSpinCount(LPCRITICAL_SECTION, DWORD)`.
pub fn set_critical_section_spin_count(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    let spin = call.arg_u32(1)?;
    let previous = CriticalSection::of(call, address).set_spin_count(call.engine(), spin)?;
    Ok(u64::from(previous))
}

/// `void EnterCriticalSection(LPCRITICAL_SECTION)`.
///
/// A section held by a thread that is not here cannot be waited for, so rather
/// than block forever or take it anyway, this ends the run naming the owner. Taking it anyway is the dangerous direction:
/// the guest would walk into a region the dump says is occupied.
pub fn enter_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    if Lock::Section(address).take(call)? {
        return Ok(0);
    }
    let thread = current_thread(call)?;
    let owner = CriticalSection::of(call, address).owning_thread(call.engine_ref())?;
    if call.has_company() && call.is_thread(owner) {
        return Lock::Section(address).wait(call, None);
    }
    Err(call.fail(format!(
        "the critical section at {:#x} is held by thread {:#x} and this run is thread {:#x}. On \
         Windows this call would block until that thread released it; this environment does not \
         run it, so it never would. The structure came out of the dump held.",
        address, owner, thread
    )))
}

/// `void LeaveCriticalSection(LPCRITICAL_SECTION)`.
///
/// Leaving a section this thread does not hold is undefined on Windows — it
/// decrements a count nobody incremented and the next acquisition corrupts —
/// so there is no host answer to copy and this refuses instead, the same call
/// the oracle already makes for `HeapFree` of a foreign pointer.
pub fn leave_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    let thread = current_thread(call)?;
    let section = CriticalSection::of(call, address);
    if section.release(call.engine(), thread)? {
        return Ok(0);
    }
    let depth = section.recursion_count(call.engine_ref())?;
    let owner = section.owning_thread(call.engine_ref())?;
    Err(call.fail(format!(
        "thread {:#x} left the critical section at {:#x}, which it does not hold \
         (RecursionCount = {}, OwningThread = {:#x}). Windows does not check this and corrupts \
         the structure; there is no answer to copy",
        thread, address, depth, owner
    )))
}

/// `BOOL TryEnterCriticalSection(LPCRITICAL_SECTION)`.
pub fn try_enter_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    let thread = current_thread(call)?;
    Ok(CriticalSection::of(call, address).try_acquire(call.engine(), thread)? as u64)
}

/// `void DeleteCriticalSection(LPCRITICAL_SECTION)`.
pub fn delete_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    CriticalSection::of(call, address).delete(call.engine())?;
    Ok(0)
}

/// `NTSTATUS RtlInitializeCriticalSection(PRTL_CRITICAL_SECTION)`.
///
/// The `Rtl` forms return `STATUS_SUCCESS` — **zero** — where the `kernel32`
/// forms return `TRUE`. Measured, because the two conventions collide exactly
/// here: a caller that writes `if (RtlEnterCriticalSection(cs))` reads the
/// opposite of what a caller of `InitializeCriticalSectionEx` reads, and
/// returning `1` from these would be a lie in the shape of a success.
pub fn rtl_initialize_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    initialize_critical_section(call)
}

/// `NTSTATUS RtlInitializeCriticalSectionEx(PRTL_CRITICAL_SECTION, ULONG, ULONG)`.
pub fn rtl_initialize_critical_section_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    initialize_critical_section_ex(call)?;
    Ok(0)
}

/// `NTSTATUS RtlInitializeCriticalSectionAndSpinCount(PRTL_CRITICAL_SECTION, ULONG)`.
pub fn rtl_initialize_critical_section_and_spin_count(call: &mut ApiCall<'_>) -> Result<u64> {
    initialize_critical_section_and_spin_count(call)?;
    Ok(0)
}

/// `NTSTATUS RtlEnterCriticalSection(PRTL_CRITICAL_SECTION)`.
pub fn rtl_enter_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    enter_critical_section(call)
}

/// `NTSTATUS RtlLeaveCriticalSection(PRTL_CRITICAL_SECTION)`.
pub fn rtl_leave_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    leave_critical_section(call)
}

/// `NTSTATUS RtlDeleteCriticalSection(PRTL_CRITICAL_SECTION)`.
pub fn rtl_delete_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    delete_critical_section(call)
}

/// `BOOLEAN RtlTryEnterCriticalSection(PRTL_CRITICAL_SECTION)` — the one `Rtl`
/// form that really does return a boolean. Measured: `1`, not `0`, on success.
pub fn rtl_try_enter_critical_section(call: &mut ApiCall<'_>) -> Result<u64> {
    try_enter_critical_section(call)
}

/// `void InitializeSRWLock(PSRWLOCK)`.
pub fn initialize_srw_lock(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    write_lock(call, address, 0)?;
    Ok(0)
}

/// `void AcquireSRWLockExclusive(PSRWLOCK)`.
pub fn acquire_srw_lock_exclusive(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    if Lock::Exclusive(address).take(call)? {
        return Ok(0);
    }
    if call.has_company() {
        return Lock::Exclusive(address).wait(call, None);
    }
    let held = lock_state(call, address)?;
    Err(call.fail(format!(
        "the SRW lock at {:#x} is already held ({:?}) and this environment has one thread, so \
         nothing will ever release it. On Windows this call blocks; here it would be a deadlock \
         reported as a hang",
        address, held
    )))
}

/// `BOOLEAN TryAcquireSRWLockExclusive(PSRWLOCK)`.
pub fn try_acquire_srw_lock_exclusive(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    Ok(Lock::Exclusive(address).take(call)?.into())
}

/// `void ReleaseSRWLockExclusive(PSRWLOCK)`.
pub fn release_srw_lock_exclusive(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    match lock_state(call, address)? {
        SrwState::Exclusive => {
            write_lock(call, address, 0)?;
            Ok(0)
        }
        other => Err(call.fail(format!(
            "the SRW lock at {:#x} is {:?}, not held exclusively, so this release does not \
             match an acquire. Windows does not check and leaves the word wrong",
            address, other
        ))),
    }
}

/// `void AcquireSRWLockShared(PSRWLOCK)`.
pub fn acquire_srw_lock_shared(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    if Lock::Shared(address).take(call)? {
        return Ok(0);
    }
    if call.has_company() {
        return Lock::Shared(address).wait(call, None);
    }
    Err(call.fail(format!(
        "the SRW lock at {:#x} is held exclusively and this environment has one thread, so \
         nothing will ever release it. On Windows this call blocks",
        address
    )))
}

/// `BOOLEAN TryAcquireSRWLockShared(PSRWLOCK)`.
pub fn try_acquire_srw_lock_shared(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    Ok(Lock::Shared(address).take(call)?.into())
}

/// `void ReleaseSRWLockShared(PSRWLOCK)`.
pub fn release_srw_lock_shared(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    match lock_state(call, address)? {
        SrwState::Shared(readers) if readers > 0 => {
            let word = if readers == 1 {
                0
            } else {
                srw_shared_word(readers - 1)
            };
            write_lock(call, address, word)?;
            Ok(0)
        }
        other => Err(call.fail(format!(
            "the SRW lock at {:#x} is {:?}, so this shared release does not match an acquire",
            address, other
        ))),
    }
}

/// `void InitializeSListHead(PSLIST_HEADER)`.
///
/// Sixteen zeroed bytes, and eight in a 32-bit program, which is exactly what the host's
/// `InitializeSListHead` leaves behind — measured, byte for byte.
pub fn initialize_slist_head(call: &mut ApiCall<'_>) -> Result<u64> {
    let address = call.arg(0)?;
    let bytes = 2 * pointer_bytes(call) as usize;
    call.engine().memory.write(address, &[0; 16][..bytes])?;
    Ok(0)
}

/// The fields of an `SLIST_HEADER`: where its first entry is, and where its
/// count is, whose low 16 bits are the depth.
fn slist_fields(call: &mut ApiCall<'_>) -> Result<(u64, u64)> {
    let head = call.arg(0)?;
    Ok(match pointer_bytes(call) {
        4 => (head, head + 4),
        _ => (head + 8, head),
    })
}

/// `PSLIST_ENTRY InterlockedPushEntrySList(PSLIST_HEADER, PSLIST_ENTRY)`.
pub fn push_entry_slist(call: &mut ApiCall<'_>) -> Result<u64> {
    let (first, count) = slist_fields(call)?;
    let entry = call.arg(1)?;
    // A 64-bit header counts pushes above the depth: measured.
    let step = if pointer_bytes(call) == 4 {
        1
    } else {
        0x2_0001
    };
    let (old, counted) = (call.read_pointer(first)?, call.read_pointer(count)?);
    call.write_pointer(entry, old)?;
    call.write_pointer(first, entry)?;
    call.write_pointer(count, counted.wrapping_add(step))?;
    Ok(old)
}

/// `PSLIST_ENTRY InterlockedPopEntrySList(PSLIST_HEADER)`.
pub fn pop_entry_slist(call: &mut ApiCall<'_>) -> Result<u64> {
    let (first, count) = slist_fields(call)?;
    let old = call.read_pointer(first)?;
    if old != 0 {
        let next = call.read_pointer(old)?;
        let counted = call.read_pointer(count)?;
        call.write_pointer(first, next)?;
        call.write_pointer(count, counted.wrapping_sub(1))?;
    }
    Ok(old)
}

/// `PSLIST_ENTRY InterlockedFlushSList(PSLIST_HEADER)`.
pub fn flush_slist(call: &mut ApiCall<'_>) -> Result<u64> {
    let (first, count) = slist_fields(call)?;
    let (old, counted) = (call.read_pointer(first)?, call.read_pointer(count)?);
    call.write_pointer(first, 0)?;
    call.write_pointer(count, counted & !0xffff)?;
    Ok(old)
}

/// `USHORT QueryDepthSList(PSLIST_HEADER)`.
pub fn query_depth_slist(call: &mut ApiCall<'_>) -> Result<u64> {
    let (_, count) = slist_fields(call)?;
    Ok(call.read_pointer(count)? & 0xffff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srw_words_decode_the_way_the_host_encodes_them() {
        assert_eq!(srw_state(0), Some(SrwState::Free));
        assert_eq!(srw_state(1), Some(SrwState::Exclusive));
        assert_eq!(srw_state(0x11), Some(SrwState::Shared(1)));
        assert_eq!(srw_state(0x21), Some(SrwState::Shared(2)));
        assert_eq!(srw_state(0x141), Some(SrwState::Shared(20)));
        for readers in 1..64u64 {
            assert_eq!(
                srw_state(srw_shared_word(readers)),
                Some(SrwState::Shared(readers))
            );
        }
    }

    #[test]
    fn a_word_this_module_cannot_produce_is_refused_rather_than_decoded() {
        // Low bit clear with something above it: a wait-block pointer.
        assert_eq!(srw_state(0x1234_5678_0000_0000), None);
        assert_eq!(srw_state(2), None);
        // The three flag bits above the low one are ntdll's, not a count.
        assert_eq!(srw_state(0b0011), None);
        assert_eq!(srw_state(0b0101), None);
        assert_eq!(srw_state(0b1001), None);
    }

    #[test]
    fn the_spin_count_mask_splits_where_the_host_splits_it() {
        // Measured: Ex(1234, 0x01000000) stores 0x010004d2 and
        // SetCriticalSectionSpinCount then reports 0x4d2.
        let stored = 0x0100_04d2u64;
        assert_eq!(stored & SPIN_COUNT_MASK, 1234);
        assert_eq!(stored & !SPIN_COUNT_MASK, 0x0100_0000);
    }
}
