//! The fault net: a vectored exception handler that turns an exception raised
//! inside the oracle's stub from a process death into a value.
//!
//! # What this replaces
//!
//! Until this file existed, `oracle.rs`'s header said — and `main.rs` and the
//! census's "faults inside the stub" exemption repeated — that *a fault inside
//! the stub takes the whole test process down, so faulting cases must be
//! excluded by the generator rather than caught*. That sentence was true of
//! the harness as built. It was never true of the machine: Windows offers a
//! handler that runs **before** the process dies, on the faulting thread, with
//! the exception record and a writable `CONTEXT`, and returning
//! `EXCEPTION_CONTINUE_EXECUTION` from it resumes at whatever `Rip` the
//! handler leaves behind.
//!
//! So the fault becomes a [`HostFault`] — an exception code and the offset it
//! happened at, relative to the stub's code page — and the run continues at
//! the stub's recovery pad, which restores the host context out of memory and
//! returns to `NativeOracle::run` as if nothing had happened.
//!
//! # Two things this buys, and the second is the larger one
//!
//! 1. **A comparison that could not be written before.** `UD2` and the three
//!    `IRET` widths refuse on both sides — `#UD` and `#GP` on silicon,
//!    `InvalidOpcode` and `FaultsInUserMode` in remu64 — and `differential/
//!    faults.rs` is the roster that now says so. Four rows leave the census's
//!    exemption because of it.
//! 2. **Every other fault, in every other case, stops being a process death.**
//!    A crashing test binary reports as a failure and says almost nothing: no
//!    case name, no iteration, no seed, and — worst — no other test's result,
//!    because the process carrying them all is gone. The net is armed around
//!    *every* stub call, not only the faulting cases, so an unexpected fault
//!    in any of the three hundred-odd rosters now arrives at `Harness` as a
//!    named failure carrying the case, the iteration, the seed, the exception
//!    code and the byte offset inside the blob. Nothing is swallowed: an
//!    unexpected fault is still a failure, it is merely a legible one.
//!
//! # What it costs
//!
//! Measured on this host with a standalone probe before any of it was written
//! here, at 20,000 faulting calls per subject: **~3.7-4.6 microseconds per
//! round trip that actually faults**, against ~9 ns for the same call that
//! does not. That is Windows' exception dispatch; the handler's own work is a
//! thread-local read and two stores. It is ~75x the Mode32 excursion's ~53 ns,
//! and it is charged **only to a call that faults** — a case that never faults
//! pays one thread-local store to arm and one to disarm. At `DEFAULT_ITERS`
//! that is about a millisecond for a whole faulting case, so `faults.rs` runs
//! at the same iteration count as every other roster and needs no exception;
//! at `REMU64_DIFF_ITERS=200000` it is about a second per case, which is the
//! number to know before adding a hundred of them.
//!
//! It also cost something once, in a place worth naming because the symptom
//! was indistinguishable from the mechanism not working at all: the exception
//! dispatch needs about 4 KiB of stack **below the faulting RSP**, and the
//! stub runs on the scratch page. See `oracle.rs`'s `DISPATCH_HEADROOM`.
//!
//! # Why thread-local, and why that is not a compromise
//!
//! A VEH is process-wide, and this binary is libtest: several rosters run
//! their stubs on several threads at once, each with its own
//! `NativeOracle` and its own code page. A handler holding one global armed
//! window would be reading another thread's. But **a VEH runs on the thread
//! that raised the exception**, so a thread-local window is not an
//! approximation of the right answer — it is the right answer, and it needs no
//! lock on the hot path.
//!
//! The cells are `const`-initialised and hold no `Drop` type, so reading one
//! from inside an exception handler is a TLS load and nothing else: no lazy
//! initialisation, no allocation, no destructor registration. A handler that
//! allocated could deadlock against the very fault it was called for.
//!
//! # The refusals, which are what keeps it honest
//!
//! * **Outside an armed window, the handler does nothing.** It compares the
//!   faulting address against the arming thread's code page and returns
//!   `EXCEPTION_CONTINUE_SEARCH` for anything else, so a genuine crash
//!   anywhere in the harness, the engine or libtest still dies exactly as
//!   loudly as it did before.
//! * **A second fault inside one armed window is not caught.** The recovery
//!   pad only reads memory the prologue wrote and cannot fault; if it somehow
//!   did, catching it would set `Rip` back to the pad and spin forever. So the
//!   window disarms itself on the first catch and the second exception goes to
//!   the process. A hang is the one failure mode worse than a crash.

use std::cell::Cell;
use std::ffi::c_void;
use std::sync::OnceLock;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn AddVectoredExceptionHandler(first: u32, handler: *const c_void) -> *mut c_void;
}

/// Offset of `Rip` inside the x86-64 `CONTEXT`.
///
/// `CONTEXT` is 1,232 bytes of documented layout and this file needs one field
/// of it, so the field is named by its offset rather than by transcribing the
/// whole structure and its unions. `a_caught_fault_resumes_at_the_landing_pad`
/// below is what checks the number: it resumes through it, and a wrong offset
/// would corrupt an unrelated field instead of redirecting execution — which
/// on this path means the test either faults again or returns to nowhere.
const CONTEXT_RIP: usize = 0xF8;

/// What the host did instead of finishing the stub.
///
/// `offset` is relative to the base of the code page the window was armed
/// with, which is the same base the blob under test was assembled at — so it
/// names a byte of the stub, and for a single-instruction case it names the
/// instruction under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFault {
    pub code: u32,
    pub offset: u64,
}

impl HostFault {
    /// The exception codes this suite has a reason to name, and nothing else.
    ///
    /// Deliberately short: a name for a code nobody has seen would be a claim
    /// about this host that nothing checked. Everything else prints as its
    /// number, which is what a reader can look up.
    pub fn name(&self) -> &'static str {
        match self.code {
            0xC000_0005 => "ACCESS_VIOLATION (a #GP or #PF reaches user mode as this)",
            0xC000_001D => "ILLEGAL_INSTRUCTION (#UD)",
            0x8000_0003 => "BREAKPOINT (INT3)",
            0xC000_0094 => "INTEGER_DIVIDE_BY_ZERO (#DE)",
            0xC000_0095 => "INTEGER_OVERFLOW (#DE on a quotient that does not fit)",
            0xC000_008E => "FLOAT_DIVIDE_BY_ZERO",
            0xC000_0090 => "FLOAT_INVALID_OPERATION",
            _ => "unnamed",
        }
    }
}

#[derive(Clone, Copy)]
struct Window {
    lo: u64,
    hi: u64,
    landing: u64,
}

thread_local! {
    static ARMED: Cell<Option<Window>> = const { Cell::new(None) };
    static CAUGHT: Cell<Option<HostFault>> = const { Cell::new(None) };
}

#[repr(C)]
struct ExceptionPointers {
    record: *mut ExceptionRecord,
    context: *mut u8,
}

#[repr(C)]
struct ExceptionRecord {
    code: u32,
    _flags: u32,
    _inner: *mut ExceptionRecord,
    address: *mut c_void,
    _n_params: u32,
    _params: [u64; 15],
}

const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

unsafe extern "system" fn handler(info: *mut ExceptionPointers) -> i32 {
    let Some(window) = ARMED.with(Cell::get) else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    // Disarm before doing anything else: see this file's header on why a
    // second fault inside one window must reach the process.
    ARMED.with(|c| c.set(None));

    unsafe {
        let record = &*(*info).record;
        let address = record.address as u64;
        if !(window.lo..window.hi).contains(&address) {
            // Not ours. Put the window back — the stub has not run yet, or is
            // still running, and the next fault inside it is still the one
            // this arming is for.
            ARMED.with(|c| c.set(Some(window)));
            return EXCEPTION_CONTINUE_SEARCH;
        }
        CAUGHT.with(|c| {
            c.set(Some(HostFault {
                code: record.code,
                offset: address - window.lo,
            }))
        });
        ((*info).context.add(CONTEXT_RIP) as *mut u64).write(window.landing);
    }
    EXCEPTION_CONTINUE_EXECUTION
}

/// Install the handler, once per process. Idempotent and cheap to call.
///
/// `first = 1` puts it ahead of any other vectored handler, which matters
/// because a handler that resumes must be reached before one that reports.
fn install() {
    static INSTALLED: OnceLock<usize> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let h = unsafe { AddVectoredExceptionHandler(1, handler as *const c_void) };
        assert!(
            !h.is_null(),
            "AddVectoredExceptionHandler refused; without it a faulting stub \
             takes this process down instead of failing a case"
        );
        h as usize
    });
}

/// Arm this thread's window over `[lo, hi)`, resuming at `landing` if anything
/// inside it faults. Clears any fault left over from a previous arming.
pub fn arm(lo: u64, hi: u64, landing: u64) {
    install();
    debug_assert!(lo < hi && (lo..hi).contains(&landing));
    CAUGHT.with(|c| c.set(None));
    ARMED.with(|c| c.set(Some(Window { lo, hi, landing })));
}

/// Disarm, and report what — if anything — was caught while armed.
pub fn disarm() -> Option<HostFault> {
    ARMED.with(|c| c.set(None));
    CAUGHT.with(Cell::take)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(a: *mut c_void, n: usize, t: u32, p: u32) -> *mut c_void;
    }

    /// The claim this whole file rests on, run rather than argued: a `#UD`
    /// inside an armed window is caught, named, located, and **resumed past**,
    /// with the caller getting control back.
    ///
    /// Stub: `ud2` at +0, then a landing pad at +16 that is a bare `ret`. No
    /// host context to restore because none was disturbed — the real recovery
    /// pad is `NativeOracle::recovery_stub`, and what is being checked here is
    /// the redirect, which is the part that could be silently wrong.
    ///
    /// Guard the guard: change [`CONTEXT_RIP`] and this test does not fail
    /// politely, it takes the process down — which is the pre-net behaviour and
    /// is exactly what the number is protecting against.
    #[test]
    fn a_caught_fault_resumes_at_the_landing_pad() {
        const LANDING: usize = 16;
        let page =
            unsafe { VirtualAlloc(std::ptr::null_mut(), 0x1000, 0x1000 | 0x2000, 0x40) as *mut u8 };
        assert!(!page.is_null(), "no RWX page for the probe stub");
        unsafe {
            page.write_bytes(0x90, 0x1000);
            page.write(0x0F);
            page.add(1).write(0x0B); // ud2
            page.add(LANDING).write(0xC3); // ret
        }

        let base = page as u64;
        // Twice, because the handler disarms itself on a catch and the second
        // pass is what says `arm` puts the window back rather than leaving the
        // net dead after its first use. One faulting case runs this path
        // `REMU64_DIFF_ITERS` times.
        for pass in 0..2 {
            arm(base, base + 0x1000, base + LANDING as u64);
            let stub: extern "C" fn() = unsafe { std::mem::transmute(page) };
            stub();
            let fault = disarm().unwrap_or_else(|| panic!("pass {pass}: the #UD was not caught"));
            assert_eq!(fault.code, 0xC000_001D, "a #UD reaches user mode as this");
            assert_eq!(fault.offset, 0, "at the UD2's own byte");
            assert_eq!(fault.name(), "ILLEGAL_INSTRUCTION (#UD)");
        }

        // And a window that was never armed reports nothing rather than the
        // previous catch.
        assert!(disarm().is_none(), "disarm() is not sticky");
    }
}
