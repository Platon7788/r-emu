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

//! * **A compatibility-mode fault resumes at 64-bit code.** Measured, not
//!   guessed: `HostFault::cs` is [`crate::mode32::COMPAT32_CS`] (`0x23`) at a
//!   `#UD` inside the excursion, but `CONTINUE_EXECUTION` with only `Rip`
//!   rewritten successfully runs the 64-bit trampoline. A 32-bit `retf`
//!   gadget at the same site — the sequence the excursion uses on a
//!   *successful* run — dies `#GP` (`STATUS_ACCESS_VIOLATION`). Writing
//!   `SegCs` to long-mode `0x33` in the CONTEXT also dies. So the Mode32
//!   landing is the trampoline, the same pad NativeOracle uses, and the
//!   selector in the fault record is information, not the resume path.
//!
//! * **A truncated EIP is ours.** 16-bit near branches clear the upper half
//!   of EIP; the fetch address is below `0x10000`, outside every window
//!   `VirtualAlloc` can arm. The handler therefore also claims faults whose
//!   address is below `0x10000` or whose `SegCs` is `COMPAT32_CS`.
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
/// Offsets of `Rcx`, `Rsi` and `Rdi` in the x64 `CONTEXT`, which are what a
/// fault in the middle of a REP string instruction is *about*: the SDM says
/// the interrupted instruction leaves the count in (E)CX and the pointers in
/// (E)SI/(E)DI naming the element that faulted, so that the instruction can be
/// restarted. Reading them here is what lets the `rep_state_at_a_fault`
/// module below compare that state against remu64's instead of asserting it
/// from the manual.
///
/// Guarded the same way [`CONTEXT_SEGCS`] is: a wrong offset reports a
/// neighbouring register, and every case in that module would then disagree
/// with the emulator about a value neither of them computed. The cheap check
/// is `the_context_offsets_name_the_registers_they_claim_to` below, which
/// faults with three known values in those three registers.
const CONTEXT_RAX: usize = 0x78;
const CONTEXT_RCX: usize = 0x80;
const CONTEXT_RSP: usize = 0x98;
const CONTEXT_RSI: usize = 0xA8;
const CONTEXT_RDI: usize = 0xB0;
/// Offset of `EFlags` (DWORD) in the x64 `CONTEXT`, immediately above the six
/// segment selectors this file already reads at `0x38`–`0x42`.
///
/// It is here for the conditional string families: `REPE`/`REPNE`
/// `SCAS`/`CMPS` update the flags on every iteration, so "what does the
/// hardware leave when one of those iterations faults" is a question about a
/// register, and a case that does not ask it is a case that assumes the
/// answer. `the_context_offsets_name_the_registers_they_claim_to` is the
/// guard: it faults with `CF` deliberately set and would report a neighbouring
/// word if this number were wrong.
const CONTEXT_EFLAGS: usize = 0x44;
/// Offset of `SegCs` (WORD) in the x64 `CONTEXT`. Guarded by
/// [`tests::a_caught_fault_resumes_at_the_landing_pad`]: that test now also
/// asserts the selector is the long-mode CS this process uses (`0x33`). A
/// wrong offset would report a neighbour WORD and fail that assertion
/// without taking the process down.
const CONTEXT_SEGCS: usize = 0x38;
/// `CONTEXT.FltSave`, the `XSAVE_FORMAT` legacy area: `StatusWord` at +2 and
/// the abridged `TagWord` at +4. Read for the x87 state at a fault, which is
/// what says whether an instruction changed it before it faulted.
const CONTEXT_FLTSAVE: usize = 0x100;
const CONTEXT_SEGSS: usize = 0x42;

/// What the host did instead of finishing the stub.
///
/// `offset` is relative to the base of the code page the window was armed
/// with, which is the same base the blob under test was assembled at — so it
/// names a byte of the stub, and for a single-instruction case it names the
/// instruction under test.
/// The two parameters an access violation carries: what the access was doing
/// and the address it was doing it to.
///
/// `EXCEPTION_RECORD.ExceptionInformation[0]` is the kernel's own numbering —
/// 0 read, 1 write, 8 an instruction fetch on a no-execute page — and it is
/// kept raw rather than folded into a bool, because a case that names the
/// wrong one should report the number it actually got. `[1]` is the linear
/// address of the faulting byte, which is the one value in this record that a
/// data fault has and an instruction fault does not: `offset` and `address`
/// name the *instruction*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostAccess {
    pub kind: u64,
    pub address: u64,
}

impl HostAccess {
    pub fn name(&self) -> &'static str {
        match self.kind {
            0 => "read",
            1 => "write",
            8 => "execute",
            _ => "unnamed access kind",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFault {
    pub code: u32,
    /// Whether offset is relative to the armed window rather than an external address.
    pub in_stub: bool,
    pub offset: u64,
    /// `EXCEPTION_RECORD.ExceptionAddress`: the same byte [`Self::offset`]
    /// names, unrelocated. Kept beside the offset because the claim "the
    /// context's RIP is on the faulting instruction" is a comparison between
    /// two absolute numbers, and subtracting a window base from one of them
    /// first would be a comparison against arithmetic rather than against the
    /// machine.
    pub address: u64,
    /// `CONTEXT.Rip` at the fault — where the thread would resume if the
    /// handler changed nothing.
    pub rip: u64,
    /// `CONTEXT.Rcx`, `.Rsi` and `.Rdi` at the fault. For a REP string
    /// instruction these are the architectural state the SDM promises: the
    /// iterations still to do, and the pointers to the element that faulted.
    pub rcx: u64,
    pub rsi: u64,
    pub rdi: u64,
    /// `CONTEXT.Rax` at the fault. `LODS` commits its work nowhere else, so
    /// without this a case for it would compare nothing that the iterations
    /// before the fault actually did.
    pub rax: u64,
    /// Saved stack pointer from the native x64 CONTEXT. The fixed PE32 REP
    /// witness does not transmit this field, so its value remains unknown.
    pub rsp: Option<u64>,
    /// `CONTEXT.EFlags` at the fault, including `RF` (`0x10000`), which the
    /// dispatch sets and which no comparison should look at. Compare the
    /// status bits and `DF`, which is what `state::STATE_FLAGS` names.
    pub eflags: u32,
    /// The access-violation parameters, when the record carries them. `None`
    /// for an exception that has none — a `#UD` has no address it was reading.
    pub access: Option<HostAccess>,
    /// `CONTEXT.SegCs` at the fault. Named because the Mode32 net has to
    /// decide whether a fetch below 0x10000 is ours, and the only honest
    /// discriminator is the selector the CPU was in — see the handler.
    pub cs: u16,
    /// `CONTEXT.SegSs` at the fault. A 32-bit `push`/`retf` landing needs a
    /// writable stack segment; if this is zero the gadget AVs on the first push.
    pub ss: u16,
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
            0xC000_0096 => {
                "STATUS_PRIVILEGED_INSTRUCTION (the #GP(0) of an IOPL-gated or privileged encoding at CPL 3 -- cli and sti are the rows that raise it -- reaches user mode as this, not as ACCESS_VIOLATION)"
            }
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
    static CAUGHT_X87: Cell<Option<(u16, u8)>> = const { Cell::new(None) };
}

/// The x87 status word and abridged tag word (one bit per physical register,
/// set when in use) the last caught fault on this thread left in its
/// `CONTEXT`. Kept beside [`HostFault`] rather than in it, because only the
/// MMX ordering cases read it.
pub fn last_x87() -> Option<(u16, u8)> {
    CAUGHT_X87.with(Cell::get)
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
    n_params: u32,
    params: [u64; 15],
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
        let cs = ((*info).context.add(CONTEXT_SEGCS) as *const u16).read();
        let ss = ((*info).context.add(CONTEXT_SEGSS) as *const u16).read();
        let in_window = (window.lo..window.hi).contains(&address);
        // A 16-bit near branch truncates EIP below 0x10000, which no
        // VirtualAlloc window can contain. The CPU is still in the
        // excursion: CS is COMPAT32_CS, and nothing else in this process
        // runs with that selector. Either signal is enough; both are
        // recorded so a test can say which one actually fired.
        let truncated = address < 0x1_0000;
        let compat = cs == crate::mode32::COMPAT32_CS;
        if !in_window && !truncated && !compat {
            ARMED.with(|c| c.set(Some(window)));
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let offset = if in_window {
            address - window.lo
        } else {
            address
        };
        let reg = |at: usize| ((*info).context.add(at) as *const u64).read();
        let access = if record.n_params >= 2 {
            Some(HostAccess {
                kind: record.params[0],
                address: record.params[1],
            })
        } else {
            None
        };
        let flt = (*info).context.add(CONTEXT_FLTSAVE);
        CAUGHT_X87.with(|c| c.set(Some(((flt.add(2) as *const u16).read(), flt.add(4).read()))));
        CAUGHT.with(|c| {
            c.set(Some(HostFault {
                code: record.code,
                in_stub: in_window,
                offset,
                address,
                rip: reg(CONTEXT_RIP),
                rax: reg(CONTEXT_RAX),
                rsp: Some(reg(CONTEXT_RSP)),
                eflags: ((*info).context.add(CONTEXT_EFLAGS) as *const u32).read(),
                rcx: reg(CONTEXT_RCX),
                rsi: reg(CONTEXT_RSI),
                rdi: reg(CONTEXT_RDI),
                access,
                cs,
                ss,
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
            // Long-mode CS on this host is 0x33 — the same selector the
            // Mode32 excursion's `retf` pushes. CONTEXT_SEGCS is wrong if
            // this is not that word.
            assert_eq!(
                fault.cs,
                0x33,
                "long-mode #UD must report CS=0x33, got {cs:#x}",
                cs = fault.cs
            );
            assert_ne!(fault.ss, 0, "long-mode #UD must have a stack segment");
        }

        // And a window that was never armed reports nothing rather than the
        // previous catch.
        assert!(disarm().is_none(), "disarm() is not sticky");
    }

    /// The three register offsets this file added for the REP cases name the
    /// registers they claim to, checked the only way an offset into an opaque
    /// structure can be: put three values nothing else in the process holds
    /// into RCX, RSI and RDI, fault on purpose, and read them back out of the
    /// `CONTEXT`.
    ///
    /// It also pins the two access-violation parameters, because a case that
    /// compares a faulting address against remu64's is worthless if the
    /// address it compares is a neighbouring word: the load is from address
    /// zero, so `kind` must be a read and `address` must be zero.
    ///
    /// Guard the guard, as with [`CONTEXT_RIP`]: a wrong `CONTEXT_RIP` takes
    /// the process down here, and a wrong RCX/RSI/RDI offset fails this
    /// assertion instead of quietly moving every REP comparison onto a
    /// register the instruction never wrote.
    #[test]
    fn the_context_offsets_name_the_registers_they_claim_to() {
        use iced_x86::code_asm::*;

        const LANDING: usize = 0x800;
        const MARK_RCX: u64 = 0x0BAD_0000_0000_C001;
        const MARK_RSI: u64 = 0x0BAD_0000_0000_5151;
        const MARK_RDI: u64 = 0x0BAD_0000_0000_D1D1;

        let page =
            unsafe { VirtualAlloc(std::ptr::null_mut(), 0x1000, 0x1000 | 0x2000, 0x40) as *mut u8 };
        assert!(!page.is_null(), "no RWX page for the probe stub");
        let base = page as u64;

        let mut body = CodeAssembler::new(64).unwrap();
        body.push(rsi).unwrap();
        body.push(rdi).unwrap();
        body.mov(rcx, MARK_RCX).unwrap();
        body.mov(rsi, MARK_RSI).unwrap();
        body.mov(rdi, MARK_RDI).unwrap();
        // A flag the fault must carry out, so that `CONTEXT_EFLAGS` is a
        // measured offset rather than a transcribed one — and so that the
        // conditional-string comparison below rests on a capture this file has
        // seen work. `STC` is the smallest thing that sets one.
        body.stc().unwrap();
        // The fault: a byte read of address zero, which no process can map.
        body.mov(al, byte_ptr(0u64)).unwrap();
        body.pop(rdi).unwrap();
        body.pop(rsi).unwrap();
        body.ret().unwrap();
        let body = body.assemble(base).unwrap();

        // The landing pad undoes the two pushes the faulting body had already
        // made — RSP is untouched by the dispatch, so the frame is still
        // exactly as the fault left it — and returns to this test.
        let mut pad = CodeAssembler::new(64).unwrap();
        pad.pop(rdi).unwrap();
        pad.pop(rsi).unwrap();
        pad.ret().unwrap();
        let pad = pad.assemble(base + LANDING as u64).unwrap();

        assert!(body.len() <= LANDING, "the body ran into the landing pad");
        unsafe {
            page.write_bytes(0xCC, 0x1000);
            std::ptr::copy_nonoverlapping(body.as_ptr(), page, body.len());
            std::ptr::copy_nonoverlapping(pad.as_ptr(), page.add(LANDING), pad.len());
        }

        arm(base, base + 0x1000, base + LANDING as u64);
        let stub: extern "C" fn() = unsafe { std::mem::transmute(page) };
        stub();
        let fault = disarm().expect("the read of address zero was not caught");

        assert_eq!(fault.code, 0xC000_0005, "a #PF reaches user mode as this");
        assert_eq!(fault.rcx, MARK_RCX, "CONTEXT_RCX names another register");
        assert_eq!(fault.rsi, MARK_RSI, "CONTEXT_RSI names another register");
        assert_eq!(fault.rdi, MARK_RDI, "CONTEXT_RDI names another register");
        assert_eq!(
            fault.access,
            Some(HostAccess {
                kind: 0,
                address: 0
            }),
            "a byte read of address zero, as the record's two parameters"
        );
        assert_eq!(
            fault.eflags & 0x1,
            1,
            "the CF the body set must come out of CONTEXT_EFLAGS, or the conditional-string flag comparison is reading a neighbouring word; got {flags:#x}",
            flags = fault.eflags
        );
        assert_eq!(
            fault.rip, fault.address,
            "the context's RIP is on the faulting instruction, which is what every REP case compares remu64's against"
        );
        assert_eq!(
            fault.address,
            base + fault.offset,
            "offset and address name the same byte"
        );
    }

    /// A `#UD` inside the compatibility-mode excursion is a value, not a
    /// process death. ESP is pinned to the scratch stack so the dispatch has
    /// the headroom `Mode32Oracle` now pays; a zeroed ESP dies with the
    /// original `#UD` and looks like the net never ran.
    ///
    /// `HostFault::cs` is the measurement that decides the landing: this test
    /// prints it, and asserts the catch. If resume at the 64-bit trampoline
    /// is illegal, the process dies here and the next landing is the body's
    /// 32-bit `retf` tail.
    #[test]
    fn a_ud2_inside_the_excursion_is_caught_and_resumes() {
        if !crate::mode32::host_supports_mode32() {
            eprintln!("skipping: host has no compatibility-mode CS");
            return;
        }
        let mut oracle = crate::oracle::Mode32Oracle::new();
        oracle.compile(&[0x0F, 0x0B]).expect("UD2 assembles");
        let mut state = crate::state::X86State::zeroed();
        state.gpr[4] = oracle.stack_pointer();
        let stack = vec![0u8; crate::oracle::STACK_HI - crate::oracle::STACK_LO];
        let _ = oracle.run(&state, &stack);
        let fault = oracle
            .last_fault()
            .expect("UD2 in the excursion must come back as a value");
        assert_eq!(fault.code, 0xC000_001D, "a #UD reaches user mode as this");
        assert_eq!(fault.name(), "ILLEGAL_INSTRUCTION (#UD)");
        eprintln!(
            "Mode32 UD2: cs={:#x} ss={:#x} offset={:#x}",
            fault.cs, fault.ss, fault.offset
        );
        assert_eq!(
            fault.cs,
            crate::mode32::COMPAT32_CS,
            "excursion #UD must report COMPAT32_CS, got {cs:#x}",
            cs = fault.cs
        );
        assert!(
            (0x400..0xFE0).contains(&fault.offset),
            "UD2 should sit in the 32-bit body slot, offset={:#x}",
            fault.offset
        );
    }
    /// A fetch below `0x10000` is claimed even though it is outside the
    /// armed window. `jmp dword ptr [0]` loads the new EIP from address 0,
    /// which `#PF`s; that is the same class of address a 16-bit near branch
    /// produces by truncating EIP, and it is the path the window-only net
    /// used to miss.
    #[test]
    fn a_fetch_below_64k_inside_the_excursion_is_caught() {
        if !crate::mode32::host_supports_mode32() {
            eprintln!("skipping: host has no compatibility-mode CS");
            return;
        }
        let mut oracle = crate::oracle::Mode32Oracle::new();
        // 32-bit `FF /4` with ModRM `[disp32]`, displacement 0: JMP [0].
        oracle
            .compile(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00])
            .expect("jmp [0] assembles");
        let mut state = crate::state::X86State::zeroed();
        state.gpr[4] = oracle.stack_pointer();
        let stack = vec![0u8; crate::oracle::STACK_HI - crate::oracle::STACK_LO];
        let _ = oracle.run(&state, &stack);
        let fault = oracle
            .last_fault()
            .expect("a fetch at 0 must come back as a value, not a process death");
        assert_eq!(fault.code, 0xC000_0005, "a #PF reaches user mode as this");
        assert_eq!(fault.cs, crate::mode32::COMPAT32_CS);
        assert!(
            fault.offset < 0x1_0000 || (0x400..0x1000).contains(&fault.offset),
            "expected a truncated address or the jmp itself, got offset={:#x}",
            fault.offset
        );
    }

    /// Arming the net around every Mode32 run must not change a run that
    /// finishes. `NOP` is the smallest such run.
    #[test]
    fn a_nop_inside_the_excursion_still_finishes() {
        if !crate::mode32::host_supports_mode32() {
            eprintln!("skipping: host has no compatibility-mode CS");
            return;
        }
        let mut oracle = crate::oracle::Mode32Oracle::new();
        oracle.compile(&[0x90]).expect("NOP assembles");
        let mut state = crate::state::X86State::zeroed();
        state.gpr[4] = oracle.stack_pointer();
        let stack = vec![0u8; crate::oracle::STACK_HI - crate::oracle::STACK_LO];
        let _ = oracle.run(&state, &stack);
        assert!(
            oracle.last_fault().is_none(),
            "NOP must finish, got {:?}",
            oracle.last_fault()
        );
    }
}

/// What a fault in the *middle* of a REP string instruction leaves behind,
/// asked of the host and then asked of remu64.
///
/// # The claim, and why it needed a case rather than a reading
///
/// The SDM (Vol. 2, "REP/REPE/REPNE", and Vol. 3's interrupt rules) makes a
/// REP string instruction **restartable**: it may be interrupted between
/// iterations, and when it is, the architectural state names where to resume —
/// (E)CX holds the iterations still to do, (E)SI/(E)DI point at the element
/// that faulted, and the instruction pointer is still on the instruction, so
/// re-executing it finishes the job. A page fault partway through a
/// `rep movsb` is exactly that interruption, which is why a Windows guest can
/// fault a page in under one and carry on.
///
/// remu64 executed the whole REP inside one `execute_instruction`, and
/// `MOVS`, `STOS` and `LODS` wrote RCX **once, after the loop**. So a fault
/// three bytes into a six-byte `rep movsb` left RSI and RDI advanced by three
/// with RCX still holding six: a handler that continued would copy six more
/// bytes from the wrong place. Nothing in the suite could see it, because
/// every other string case in `strings.rs` runs to completion, and a REP that
/// completes ends with RCX at zero either way.
///
/// # The shape of a case
///
/// Three pages, allocated low so a `0x67` address-size-32 form can name them
/// at all: one `PAGE_READWRITE` page with a `PAGE_NOACCESS` page on each side
/// — or, for the permission case, a `PAGE_READONLY` upper guard.
/// The count is [`COUNT`] and the pointer under test starts [`GOODS`] elements
/// away from a guard page: at `GOOD` four iterations commit and the fifth
/// faults with two still to do, and at zero the **first** element faults with
/// nothing committed at all. Forwards it walks into the upper guard, backwards
/// (DF = 1) into the lower one, and the faulting element either lies wholly
/// inside the guard page or is cut by it at one of [`splits`]'s offsets.
///
/// The host runs it through `NativeOracle` — the same stub every other roster
/// uses, with the same fault net armed around it — and the `CONTEXT` the
/// handler captured is the answer. remu64 runs the identical bytes over the
/// identical buffer with only the middle page mapped, so its `UnmappedMemory`
/// names the same byte the hardware's access violation did. Then: RCX, RSI,
/// RDI, the whole accumulator, the flags (from a nonzero seed — [`ENTRY_SEEDS`]),
/// the faulting address, the access kind, the instruction pointer,
/// and **the page itself** — because for `STOS` and `MOVS` the committed work
/// is in memory, and registers alone would not see an iteration too many.
///
/// # What is deliberately not here
///
/// * **16-bit address size.** A `67` in 32-bit mode selects CX/SI/DI, whose
///   addresses are below `0x10000` — an address range no Windows process can
///   map, so the host cannot be asked.
/// * **Anything about how the fault is delivered.** remu64 does not deliver
///   exceptions, it stops and says why — `faults.rs`'s header makes that
///   distinction and it is unchanged here.
///
/// # What used to be here under that heading, and was wrong
///
/// Until wave 6 task H2R2 this list also excluded **a REP that faults on its
/// first iteration**, on the grounds that it is "an ordinary faulting access
/// that `mem_fault_test.rs` already covers" and that this module is about the
/// state *between* iterations. Both halves were true and the conclusion was
/// not: at address size 32 the hardware has already written the count back —
/// and, for `MOVS` and `STOS`, the pointers — before the first access, so a
/// first-iteration fault leaves state that no other row could see, and remu64
/// left dirt there instead (re-review finding I-1). The exclusion was not a
/// scoping decision that turned out to be inconvenient; it was the sentence
/// that kept a divergence invisible, and it is recorded here rather than
/// silently deleted because a "deliberately not here" list is exactly where
/// the next blind spot will be written down as a reason.
#[cfg(test)]
mod rep_state_at_a_fault {
    use super::{HostAccess, HostFault};
    #[cfg(not(target_env = "msvc"))]
    use crate::mode32::host_supports_mode32;
    #[cfg(not(target_env = "msvc"))]
    use crate::oracle::Mode32Oracle;
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
    use crate::state::{DF, RFLAGS_BASE, STATE_FLAGS, X86State};
    use remu64::memory::MemoryTrait as _;
    use remu64::{
        AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register,
    };
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(a: *mut c_void, n: usize, t: u32, p: u32) -> *mut c_void;
        fn VirtualProtect(a: *mut c_void, n: usize, new: u32, old: *mut u32) -> i32;
    }

    const MEM_COMMIT_RESERVE: u32 = 0x1000 | 0x2000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE: u64 = 0x1000;

    /// Where the emulated copy of the blob is assembled. Low memory, which
    /// `VirtualAlloc` never hands out, so it cannot collide with the buffer
    /// both engines share — the same reasoning, and the same address, as
    /// `remu::CODE_BASE`.
    const CODE: u64 = 0x1_0000;

    /// Iterations asked for, and iterations that can succeed before the
    /// pointer walks into a guard page. The gap between them is what the
    /// hardware leaves in RCX, and it is two rather than one so that an
    /// off-by-one in either direction is a different number.
    const COUNT: u64 = 6;
    const GOOD: u64 = 4;

    /// How many iterations are allowed to succeed before the fault, as an axis.
    ///
    /// [`GOOD`] is the state *between* iterations, which is what the matrix was
    /// built for. **Zero** is the row the matrix could not express until wave 6
    /// task H2R2: a REP that faults on its **first** element. Re-review finding
    /// I-1 is that the two are different questions — with no iteration behind
    /// it there is nothing the engine has written back, so whatever the host
    /// writes back anyway is the answer, and at address size 32 the host writes
    /// back a *zero-extension* the engine was not performing. A constant `GOOD`
    /// made every row of the old matrix blind to it.
    const GOODS: [u64; 2] = [GOOD, 0];

    /// The six status flags, by name, so a row can seed them.
    ///
    /// `state::STATE_FLAGS` is the mask the comparison uses and `ARITH_FLAGS`
    /// is its arithmetic half; neither names the individual bits, and a seed
    /// has to.
    const CF: u64 = 0x001;
    const PF: u64 = 0x004;
    const AF: u64 = 0x010;
    const ZF: u64 = 0x040;
    const SF: u64 = 0x080;
    const OF: u64 = 0x800;

    /// The status flags a row starts with.
    ///
    /// Re-review finding M-3: every row used to start at `RFLAGS_BASE` with
    /// all six status flags clear, so "the engine restores the entry flags"
    /// and "the engine clears the status flags" were the *same prediction* on
    /// all 532 rows — measured, by clearing them in `string_restartable` and
    /// watching the whole matrix stay green. A nonzero seed tells the two
    /// apart, and four different seeds spread over the matrix mean no single
    /// bit pattern is doing all the work.
    ///
    /// `ZF` is safe to seed: `REPE`/`REPNE` test it *after* the iteration's own
    /// comparison has written it, so a seeded value cannot decide whether the
    /// loop runs at all. On a first-iteration row nothing writes it and the
    /// seed is what both engines must still be holding.
    const ENTRY_SEEDS: [u64; 4] = [CF | AF | SF | OF, ZF | PF, CF | ZF | SF | PF, AF | OF];

    /// The byte `STOS` stores and the register `LODS` loads into, distinct
    /// from anything the seeded buffer holds so a comparison naming it cannot
    /// be confused with a comparison naming the buffer.
    const AL_VALUE: u64 = 0xA7;

    /// The buffer both engines start from: deterministic, and not a constant
    /// byte, so a `MOVS` that copied the right number of elements from the
    /// wrong offset does not look like a copy that worked.
    fn seed_byte(i: u64) -> u8 {
        (i.wrapping_mul(37) ^ 0x5A) as u8
    }

    fn seed_page() -> Vec<u8> {
        (0..PAGE).map(seed_byte).collect()
    }

    /// The buffer the *conditional* forms start from, and the byte their
    /// accumulator holds. `REPE SCAS` and `REPE CMPS` repeat only while the
    /// comparison is equal, so a case that wants them to reach the guard page
    /// has to guarantee equality for every iteration before it — which a
    /// pattern cannot and one repeated byte can.
    const UNIFORM: u8 = 0x3C;

    /// The byte a `REPNE` row compares *against*, so that "not equal" holds
    /// for every iteration before the fault. A `REPNE SCAS` over a page of
    /// [`UNIFORM`] with `AL = UNIFORM` stops on its first element, which is a
    /// row that proves nothing — and did, loudly, the first time the matrix
    /// was asked for both prefixes.
    const OTHER: u8 = 0xC3;

    fn uniform_page() -> Vec<u8> {
        vec![UNIFORM; PAGE as usize]
    }

    /// One readable, writable page with a `PAGE_NOACCESS` page on either side,
    /// placed below 4 GiB.
    ///
    /// Low because an address-size-32 form names its buffer through ESI/EDI,
    /// which zero-extend into the full address: a buffer above 4 GiB cannot be
    /// named by one at all. The same reason `oracle::alloc_low` exists, and
    /// the search is the same shape — first free allocation granule in a
    /// window — because every test function builds its own region and a fixed
    /// shortlist of bases would run out.
    struct Guarded {
        base: *mut u8,
    }

    trait PageLayout {
        fn mid(&self) -> u64;
        fn end(&self) -> u64 {
            self.mid() + PAGE
        }
    }
    impl PageLayout for Guarded {
        fn mid(&self) -> u64 {
            self.base as u64 + PAGE
        }
    }
    #[cfg(target_env = "msvc")]
    struct WorkerPage(u64);
    #[cfg(target_env = "msvc")]
    impl PageLayout for WorkerPage {
        fn mid(&self) -> u64 {
            self.0 + PAGE
        }
    }

    impl Guarded {
        fn new() -> Self {
            const SEARCH_START: usize = 0x1000_0000;
            const SEARCH_END: usize = 0x2000_0000;
            const GRANULARITY: usize = 0x1_0000;
            let base = (SEARCH_START..SEARCH_END)
                .step_by(GRANULARITY)
                .map(|at| unsafe {
                    VirtualAlloc(
                        at as *mut c_void,
                        3 * PAGE as usize,
                        MEM_COMMIT_RESERVE,
                        PAGE_NOACCESS,
                    ) as *mut u8
                })
                .find(|p| !p.is_null())
                .expect("no free three-page region below 4 GiB for the guarded buffer; an address-size-32 REP form cannot name a buffer above it");
            let mut old = 0u32;
            let ok = unsafe {
                VirtualProtect(
                    base.add(PAGE as usize) as *mut c_void,
                    PAGE as usize,
                    PAGE_READWRITE,
                    &mut old,
                )
            };
            assert!(ok != 0, "the middle page would not become readable");
            let region = Self { base };
            region.install(&seed_page());
            region
        }

        /// The same three pages with the **upper** guard made `PAGE_READONLY`
        /// instead of `PAGE_NOACCESS`.
        ///
        /// Re-review finding M-6: `MemoryTrait::write`'s doc says the
        /// all-or-nothing rule was measured on this host, and half of it was
        /// not — `PAGE_NOACCESS` is what the engine models as *unmapped*, so
        /// every host-backed straddling row produced `UnmappedMemory` and the
        /// `PermissionDenied` half rested on a hand-written test alone. A page
        /// the host will read but not write is the shape that asks it, and the
        /// oracle can express it after all.
        fn with_read_only_upper_guard() -> Self {
            let region = Self::new();
            let mut old = 0u32;
            let ok = unsafe {
                VirtualProtect(
                    region.base.add(2 * PAGE as usize) as *mut c_void,
                    PAGE as usize,
                    PAGE_READONLY,
                    &mut old,
                )
            };
            assert!(ok != 0, "the upper guard would not become read-only");
            region
        }

        fn install(&self, page: &[u8]) {
            assert_eq!(page.len(), PAGE as usize);
            unsafe {
                std::ptr::copy_nonoverlapping(
                    page.as_ptr(),
                    self.base.add(PAGE as usize),
                    PAGE as usize,
                );
            }
        }

        fn snapshot(&self) -> Vec<u8> {
            let mut out = vec![0u8; PAGE as usize];
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.base.add(PAGE as usize),
                    out.as_mut_ptr(),
                    PAGE as usize,
                );
            }
            out
        }
    }

    /// A false CMOV condition suppresses the move, not the memory read. On
    /// fault even the upper half of RAX survives; on success EAX writes back
    /// and clears that half whether or not it took the source value.
    #[test]
    fn cmovcc_reads_its_memory_source_even_when_false() {
        use crate::ZF;
        use crate::state::{RAX_INDEX, RSI_INDEX, RSP_INDEX};
        use iced_x86::code_asm::{dword_ptr, eax, rsi};

        const ENTRY_RAX: u64 = 0xAABB_CCDD_1122_3344;
        const SOURCE: u32 = 0x5566_7788;

        let region = Guarded::new();
        let mut page = seed_page();
        page[..4].copy_from_slice(&SOURCE.to_le_bytes());
        region.install(&page);

        let bytes = crate::asm(|a| a.cmovne(eax, dword_ptr(rsi)));
        let mut oracle = NativeOracle::new();
        oracle.compile(&bytes, false).unwrap();
        let stack = vec![0u8; STACK_HI - STACK_LO];

        for (name, source, zf, expected) in [
            ("false, unreadable source", region.end(), ZF, None),
            (
                "false, readable source",
                region.mid(),
                ZF,
                Some(ENTRY_RAX & u64::from(u32::MAX)),
            ),
            (
                "true, readable source",
                region.mid(),
                0,
                Some(SOURCE.into()),
            ),
        ] {
            let mut input = X86State::zeroed();
            input.gpr[RAX_INDEX] = ENTRY_RAX;
            input.gpr[RSI_INDEX] = source;
            input.gpr[RSP_INDEX] = oracle.stack_pointer();
            input.rflags = RFLAGS_BASE | zf;
            let (host, _) = oracle.run(&input, &stack);

            let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
            engine
                .memory
                .map(CODE, PAGE as usize, Permission::ALL)
                .unwrap();
            engine
                .memory
                .map(
                    region.mid(),
                    PAGE as usize,
                    Permission::READ | Permission::WRITE,
                )
                .unwrap();
            engine.memory.write(CODE, &bytes).unwrap();
            engine.memory.write(region.mid(), &page).unwrap();
            engine.reg_write(Register::RAX, ENTRY_RAX);
            engine.reg_write(Register::RSI, source);
            engine.reg_write(Register::RFLAGS, input.rflags);
            let result = engine.emu_start(CODE, CODE + bytes.len() as u64, 0, 1);
            let rax = engine.reg_read(Register::RAX);

            if let Some(expected) = expected {
                assert!(oracle.last_fault().is_none(), "{name}: host faulted");
                assert_eq!(host.gpr[RAX_INDEX], expected, "{name}: host RAX");
                result.unwrap_or_else(|error| panic!("{name}: remu64 faulted: {error}"));
                assert_eq!(rax, host.gpr[RAX_INDEX], "{name}: remu64 RAX");
            } else {
                let fault = oracle
                    .last_fault()
                    .expect("the host skipped the source read");
                // The fixed CMOV memory read does not adjust the guest stack.
                // This checks the saved x64 CONTEXT slot with a known input.
                assert_eq!(fault.rsp, Some(input.gpr[RSP_INDEX]), "{name}: fault RSP");
                assert_eq!(fault.code, 0xC000_0005);
                assert_eq!(
                    fault.access,
                    Some(HostAccess {
                        kind: 0,
                        address: source
                    })
                );
                assert_eq!(fault.rip, fault.address);
                assert_eq!(
                    u64::from(fault.eflags) & ZF,
                    ZF,
                    "{name}: CMOVNE must be false"
                );
                assert_eq!(fault.rax, ENTRY_RAX, "{name}: host fault must preserve RAX");
                match result {
                    Err(EmulatorError::UnmappedMemory {
                        address,
                        size: 4,
                        kind: AccessKind::Read,
                    }) => assert_eq!(address, source, "{name}: remu64 read address"),
                    other => {
                        panic!("{name}: expected a four-byte source read fault, got {other:?}")
                    }
                }
                assert_eq!(rax, fault.rax, "{name}: remu64 RAX at fault");
            }
        }
    }

    /// A masked store whose selected elements run into a guard page, asked of
    /// the host and then of remu64.
    ///
    /// The SDM describes VMASKMOV, VPMASKMOV and MASKMOVDQU element by element,
    /// and remu64 used to store them that way: one write per selected element,
    /// so a fault on element k left elements 0..k-1 in memory. These rows ask
    /// the host what a fault leaves behind, at an element edge and in the
    /// middle of an element, under masks that select the in-page elements, the
    /// guard elements, both, or none, and with the guard both `PAGE_NOACCESS`
    /// (remu64's unmapped) and `PAGE_READONLY`. Each row compares the faulting
    /// data address the kernel reports and the whole writable page afterwards.
    /// Every row is collected before anything is asserted, so a failure prints
    /// the complete host table rather than its first disagreement.
    #[test]
    fn masked_stores_at_a_guard_page() {
        use crate::state::{RDI_INDEX, RSP_INDEX};
        use iced_x86::code_asm::{rdi, xmm1, xmm2, xmmword_ptr, ymm1, ymm2, ymmword_ptr};

        if !crate::avx::host_has_avx() {
            return;
        }
        let avx2 = std::arch::is_x86_feature_detected!("avx2");
        assert!(
            avx2 || std::env::var("REMU64_REQUIRE_AVX2").as_deref() != Ok("1"),
            "REMU64_REQUIRE_AVX2=1 but this host reports no AVX2: the VPMASKMOV rows cannot run"
        );

        struct Form {
            name: &'static str,
            bytes: Vec<u8>,
            width: usize,
            elem: usize,
            vex: bool,
            needs_avx2: bool,
        }
        let form = |name, width, elem, vex, needs_avx2, bytes| Form {
            name,
            bytes,
            width,
            elem,
            vex,
            needs_avx2,
        };
        let forms = [
            form(
                "vmaskmovps x",
                16,
                4,
                true,
                false,
                crate::asm(|a| a.vmaskmovps(xmmword_ptr(rdi), xmm1, xmm2)),
            ),
            form(
                "vmaskmovps y",
                32,
                4,
                true,
                false,
                crate::asm(|a| a.vmaskmovps(ymmword_ptr(rdi), ymm1, ymm2)),
            ),
            form(
                "vmaskmovpd x",
                16,
                8,
                true,
                false,
                crate::asm(|a| a.vmaskmovpd(xmmword_ptr(rdi), xmm1, xmm2)),
            ),
            form(
                "vmaskmovpd y",
                32,
                8,
                true,
                false,
                crate::asm(|a| a.vmaskmovpd(ymmword_ptr(rdi), ymm1, ymm2)),
            ),
            form(
                "vpmaskmovd x",
                16,
                4,
                true,
                true,
                crate::asm(|a| a.vpmaskmovd(xmmword_ptr(rdi), xmm1, xmm2)),
            ),
            form(
                "vpmaskmovd y",
                32,
                4,
                true,
                true,
                crate::asm(|a| a.vpmaskmovd(ymmword_ptr(rdi), ymm1, ymm2)),
            ),
            form(
                "vpmaskmovq x",
                16,
                8,
                true,
                true,
                crate::asm(|a| a.vpmaskmovq(xmmword_ptr(rdi), xmm1, xmm2)),
            ),
            form(
                "vpmaskmovq y",
                32,
                8,
                true,
                true,
                crate::asm(|a| a.vpmaskmovq(ymmword_ptr(rdi), ymm1, ymm2)),
            ),
            form(
                "maskmovdqu",
                16,
                1,
                false,
                false,
                crate::asm(|a| a.maskmovdqu(xmm2, xmm1)),
            ),
            form(
                "vmaskmovdqu",
                16,
                1,
                true,
                false,
                crate::asm(|a| a.vmaskmovdqu(xmm2, xmm1)),
            ),
        ];

        let stack = vec![0u8; STACK_HI - STACK_LO];
        let guards = [
            ("noaccess", Guarded::new(), false),
            ("readonly", Guarded::with_read_only_upper_guard(), true),
        ];
        let lo = |b: &[u8; 32]| u128::from_le_bytes(b[..16].try_into().unwrap());
        let hi = |b: &[u8; 32]| u128::from_le_bytes(b[16..].try_into().unwrap());
        let seed = seed_page();
        let changed = |page: &[u8]| page.iter().zip(&seed).filter(|(a, b)| a != b).count();
        let mut table = Vec::new();
        let mut mismatches = Vec::new();
        let mut host_faults = 0usize;
        // MASKMOVDQU rows that have a masked-off byte in the guard page are
        // vendor-conditional. The SDM (MASKMOVDQU, "Exceptions associated
        // with addressing memory and page faults may still be signaled
        // (implementation dependent)" for an all-zero mask, and #PF listed as
        // "implementation specific") does not say whether a byte the mask
        // clears may fault. The AuthenticAMD reference host faults on such
        // bytes and remu64 follows it, so those rows are compared in full
        // only there. Elsewhere only the architectural part is compared: a
        // selected guard byte faults, nothing is committed, and the address
        // is checked when the first guard byte is selected. A row in which
        // only masked-off bytes reach the guard is excluded and counted.
        let amd = host_is_authentic_amd();
        let mut vendor_conditional = 0usize;
        let mut excluded = 0usize;
        for form in forms.iter().filter(|f| avx2 || !f.needs_avx2) {
            let mut oracle = NativeOracle::new();
            oracle.compile(&form.bytes, form.vex).unwrap();
            let n = form.width / form.elem;
            // An element edge, then the middle of an element (or an odd byte).
            let in_pages = if form.elem == 1 {
                [8, 5]
            } else {
                [form.width / 2, form.width / 2 + form.elem / 2]
            };
            for in_page in in_pages {
                let fits = move |i: usize| (i + 1) * form.elem <= in_page;
                type Selects<'a> = Box<dyn Fn(usize) -> bool + 'a>;
                let masks: [(&str, Selects<'_>); 6] = [
                    ("all", Box::new(|_| true)),
                    ("page", Box::new(fits)),
                    ("guard", Box::new(move |i| !fits(i))),
                    ("even", Box::new(|i| i % 2 == 0)),
                    ("last", Box::new(move |i| i == n - 1)),
                    ("none", Box::new(|_| false)),
                ];
                for (mask_name, selected) in &masks {
                    let mut mask = [0u8; 32];
                    let mut data = [0u8; 32];
                    for i in 0..n {
                        let fill = if selected(i) { 0x80 } else { 0x7F };
                        mask[i * form.elem..(i + 1) * form.elem].fill(fill);
                    }
                    for (j, b) in data.iter_mut().enumerate().take(form.width) {
                        *b = 0xC0 ^ (j as u8).wrapping_mul(29);
                    }
                    for (guard_name, region, read_only) in &guards {
                        let at = region.end() - in_page as u64;
                        region.install(&seed);
                        let mut input = X86State::zeroed();
                        input.gpr[RDI_INDEX] = at;
                        input.gpr[RSP_INDEX] = oracle.stack_pointer();
                        input.xmm[1] = lo(&mask);
                        input.xmm[2] = lo(&data);
                        if form.width == 32 {
                            input.ymm_hi[1] = hi(&mask);
                            input.ymm_hi[2] = hi(&data);
                        }
                        let _ = oracle.run(&input, &stack);
                        let host_page = region.snapshot();
                        let host_fault = oracle.last_fault().map(|f| {
                            f.access
                                .expect("a masked store fault carries a data access")
                        });

                        let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
                        let rw = Permission::READ | Permission::WRITE;
                        engine
                            .memory
                            .map(CODE, PAGE as usize, Permission::ALL)
                            .unwrap();
                        engine.memory.map(region.mid(), PAGE as usize, rw).unwrap();
                        if *read_only {
                            let ro = Permission::READ;
                            engine.memory.map(region.end(), PAGE as usize, ro).unwrap();
                        }
                        engine.memory.write(CODE, &form.bytes).unwrap();
                        engine.memory.write(region.mid(), &seed).unwrap();
                        engine.reg_write(Register::RDI, at);
                        engine.ymm_write(Register::YMM1, [lo(&mask), hi(&mask)]);
                        engine.ymm_write(Register::YMM2, [lo(&data), hi(&data)]);
                        let result = engine.emu_start(CODE, CODE + form.bytes.len() as u64, 0, 1);
                        let engine_fault = match &result {
                            Ok(()) => Ok(None),
                            Err(EmulatorError::UnmappedMemory {
                                address,
                                kind: AccessKind::Write,
                                ..
                            }) if !read_only => Ok(Some(*address)),
                            Err(EmulatorError::PermissionDenied {
                                address,
                                kind: AccessKind::Write,
                                ..
                            }) if *read_only => Ok(Some(*address)),
                            Err(other) => Err(other.to_string()),
                        };
                        let mut engine_page = vec![0u8; PAGE as usize];
                        engine.memory.read(region.mid(), &mut engine_page).unwrap();

                        let rel = |a: Option<u64>| match a {
                            None => "none".to_string(),
                            Some(a) => format!("end{:+}", a as i64 - region.end() as i64),
                        };
                        let remu_fault = match &engine_fault {
                            Ok(a) => rel(*a),
                            Err(e) => e.clone(),
                        };
                        let row = format!(
                            "{:12} {guard_name:8} in_page={in_page:2} mask={mask_name:5} host: fault={:7} changed={:2} | remu64: fault={remu_fault:7} changed={:2}",
                            form.name,
                            rel(host_fault.map(|f| f.address)),
                            changed(&host_page),
                            changed(&engine_page),
                        );
                        host_faults += usize::from(host_fault.is_some());
                        let host_answer = host_fault.map(|f| (f.kind, f.address));
                        // A MASKMOVDQU byte in the guard page whose mask bit is
                        // clear: whether it faults is the vendor's choice.
                        let guard_bytes = in_page..form.width;
                        let masked_off_in_guard =
                            form.elem == 1 && guard_bytes.clone().any(|i| !selected(i));
                        vendor_conditional += usize::from(masked_off_in_guard);
                        let agrees = if masked_off_in_guard && !amd {
                            if !guard_bytes.clone().any(&**selected) {
                                // Only a masked-off byte could fault: nothing
                                // architectural is left to compare.
                                excluded += 1;
                                table.push(format!("{row}  [excluded: not AuthenticAMD]"));
                                continue;
                            }
                            // A selected byte must fault, and nothing may be
                            // committed. The reported address is defined only
                            // when the first guard byte is itself selected.
                            let address_defined = selected(in_page);
                            host_fault.is_some_and(|f| f.kind == 1)
                                && engine_fault.as_ref().is_ok_and(|a| a.is_some())
                                && host_page == seed
                                && engine_page == seed
                                && (!address_defined
                                    || engine_fault
                                        .as_ref()
                                        .is_ok_and(|a| *a == host_fault.map(|f| f.address)))
                        } else {
                            engine_fault.is_ok_and(|a| host_answer == a.map(|a| (1, a)))
                                && host_page == engine_page
                        };
                        if !agrees {
                            mismatches.push(row.clone());
                        }
                        table.push(row);
                    }
                }
            }
        }
        for row in &table {
            println!("{row}");
        }
        println!(
            "masked stores: {} rows, {vendor_conditional} vendor-conditional MASKMOVDQU rows ({}), {excluded} excluded",
            table.len(),
            if amd {
                "compared in full on AuthenticAMD"
            } else {
                "architectural part only"
            },
        );
        assert!(
            host_faults > 0,
            "no row faulted on the host; the guard pages are not guarding"
        );
        assert!(
            mismatches.is_empty(),
            "{} of {} masked-store rows disagree with the host:\n{}",
            mismatches.len(),
            table.len(),
            mismatches.join("\n")
        );
    }

    /// A single data access refused in the middle of an ordinary instruction,
    /// asked of the host and then of remu64.
    ///
    /// The host reports such a fault *on* the instruction with nothing
    /// committed. Each row compares everything the captured `CONTEXT` carries
    /// (RAX, RCX, RSI, RDI, RSP, the status flags), the faulting access and the
    /// writable page, and reports where each engine left the instruction
    /// pointer. Every row is collected before anything is asserted.
    ///
    /// A refused access *to the stack itself* is not here: the kernel writes
    /// its exception record below RSP, so such a fault ends this process
    /// instead of reaching the handler.
    #[test]
    fn scalar_accesses_at_a_guard_page() {
        use crate::state::{RAX_INDEX, RCX_INDEX, RDI_INDEX, RSI_INDEX, RSP_INDEX};
        use iced_x86::code_asm::*;

        let forms: Vec<(&str, u64, Vec<u8>)> = vec![
            ("mov r32,m", 4, crate::asm(|a| a.mov(eax, dword_ptr(rdi)))),
            ("mov m,r32", 4, crate::asm(|a| a.mov(dword_ptr(rdi), eax))),
            ("mov m,r64", 8, crate::asm(|a| a.mov(qword_ptr(rdi), rax))),
            (
                "mov m,imm",
                4,
                crate::asm(|a| a.mov(dword_ptr(rdi), 0x1234)),
            ),
            ("movzx", 2, crate::asm(|a| a.movzx(eax, word_ptr(rdi)))),
            ("add r,m", 4, crate::asm(|a| a.add(eax, dword_ptr(rdi)))),
            ("add m,r", 4, crate::asm(|a| a.add(dword_ptr(rdi), eax))),
            ("adc m,r", 8, crate::asm(|a| a.adc(qword_ptr(rdi), rax))),
            ("cmp m,r", 4, crate::asm(|a| a.cmp(dword_ptr(rdi), eax))),
            ("inc m", 4, crate::asm(|a| a.inc(dword_ptr(rdi)))),
            ("neg m", 4, crate::asm(|a| a.neg(dword_ptr(rdi)))),
            ("not m", 4, crate::asm(|a| a.not(dword_ptr(rdi)))),
            ("shl m,cl", 4, crate::asm(|a| a.shl(dword_ptr(rdi), cl))),
            ("shl m,0", 4, crate::asm(|a| a.shl(dword_ptr(rdi), 0))),
            (
                "shld m,0",
                4,
                crate::asm(|a| a.shld(dword_ptr(rdi), eax, 0)),
            ),
            (
                "shld m,cl",
                4,
                crate::asm(|a| a.shld(dword_ptr(rdi), eax, cl)),
            ),
            ("btc m,r", 4, crate::asm(|a| a.btc(dword_ptr(rdi), ecx))),
            ("bt m,imm", 4, crate::asm(|a| a.bt(dword_ptr(rdi), 3))),
            (
                "lock add",
                4,
                crate::asm(|a| a.lock().add(dword_ptr(rdi), eax)),
            ),
            ("cmpxchg8b", 8, crate::asm(|a| a.cmpxchg8b(qword_ptr(rdi)))),
            ("rcr m,cl", 4, crate::asm(|a| a.rcr(dword_ptr(rdi), cl))),
            ("bts m,imm", 4, crate::asm(|a| a.bts(dword_ptr(rdi), 3))),
            ("setc m", 1, crate::asm(|a| a.setc(byte_ptr(rdi)))),
            ("xchg m,r", 8, crate::asm(|a| a.xchg(qword_ptr(rdi), rax))),
            ("xadd m,r", 8, crate::asm(|a| a.xadd(qword_ptr(rdi), rax))),
            ("cmpxchg", 4, crate::asm(|a| a.cmpxchg(dword_ptr(rdi), ecx))),
            ("mul m", 4, crate::asm(|a| a.mul(dword_ptr(rdi)))),
            ("div m", 4, crate::asm(|a| a.div(dword_ptr(rdi)))),
            ("push m", 8, crate::asm(|a| a.push(qword_ptr(rdi)))),
            ("pop m", 8, crate::asm(|a| a.pop(qword_ptr(rdi)))),
            ("call m", 8, crate::asm(|a| a.call(qword_ptr(rdi)))),
            ("jmp m", 8, crate::asm(|a| a.jmp(qword_ptr(rdi)))),
            ("stosd", 4, crate::asm(|a| a.stosd())),
            ("movsd", 4, crate::asm(|a| a.movsd())),
            ("scasd", 4, crate::asm(|a| a.scasd())),
            ("cmpsd", 4, crate::asm(|a| a.cmpsd())),
        ];
        let stack = vec![0u8; STACK_HI - STACK_LO];
        let guards = [
            ("noaccess", Guarded::new(), false),
            ("readonly", Guarded::with_read_only_upper_guard(), true),
        ];
        let seed = seed_page();
        let mut table = Vec::new();
        let mut state_mismatches = Vec::new();
        let mut rip_mismatches = Vec::new();
        let mut host_faults = 0usize;
        for (name, width, bytes) in &forms {
            let mut oracle = NativeOracle::new();
            oracle.compile(bytes, false).unwrap();
            for (guard_name, region, read_only) in &guards {
                // A readable target would be branched to, not refused.
                if *read_only && matches!(*name, "call m" | "jmp m") {
                    continue;
                }
                // Wholly in the guard, then cut by it when it can be.
                for in_page in [0, width / 2]
                    .into_iter()
                    .take(if *width == 1 { 1 } else { 2 })
                {
                    region.install(&seed);
                    let mut input = X86State::zeroed();
                    input.gpr[RAX_INDEX] = 0xAABB_CCDD_1122_3344;
                    input.gpr[RCX_INDEX] = 0x5566_7788_99AA_BB03;
                    input.gpr[RSI_INDEX] = region.mid() + 0x40;
                    input.gpr[RDI_INDEX] = region.end() - in_page;
                    input.gpr[RSP_INDEX] = oracle.stack_pointer();
                    input.rflags = RFLAGS_BASE | CF | AF | SF | OF;
                    let _ = oracle.run(&input, &stack);
                    let host_page = region.snapshot();
                    let Some(host) = oracle.last_fault() else {
                        // A read of the read-only guard succeeds.
                        continue;
                    };
                    // The read-only guard satisfies the read, and then DIV
                    // faults on the quotient: not a refused access.
                    let Some(access) = host.access else {
                        continue;
                    };
                    host_faults += 1;

                    let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
                    let rw = Permission::READ | Permission::WRITE;
                    let page = PAGE as usize;
                    let stack_top = input.gpr[RSP_INDEX];
                    engine.memory.map(CODE, page, Permission::ALL).unwrap();
                    engine.memory.map(region.mid(), page, rw).unwrap();
                    if *read_only {
                        engine
                            .memory
                            .map(region.end(), page, Permission::READ)
                            .unwrap();
                    }
                    engine
                        .memory
                        .map((stack_top & !(PAGE - 1)) - PAGE, 3 * page, rw)
                        .unwrap();
                    engine.memory.write(CODE, bytes).unwrap();
                    engine.memory.write(region.mid(), &seed).unwrap();
                    engine.reg_write(Register::RAX, input.gpr[RAX_INDEX]);
                    engine.reg_write(Register::RCX, input.gpr[RCX_INDEX]);
                    engine.reg_write(Register::RSI, input.gpr[RSI_INDEX]);
                    engine.reg_write(Register::RDI, input.gpr[RDI_INDEX]);
                    engine.reg_write(Register::RSP, stack_top);
                    engine.reg_write(Register::RFLAGS, input.rflags);
                    let result = engine.emu_start(CODE, CODE + bytes.len() as u64, 0, 1);
                    let remu_access = match &result {
                        Err(
                            EmulatorError::UnmappedMemory { address, kind, .. }
                            | EmulatorError::PermissionDenied { address, kind, .. },
                        ) => Some((u64::from(*kind == AccessKind::Write), *address)),
                        _ => None,
                    };
                    let mut engine_page = vec![0u8; page];
                    engine.memory.read(region.mid(), &mut engine_page).unwrap();

                    let mut wrong = Vec::new();
                    let flags = engine.reg_read(Register::RFLAGS) & STATE_FLAGS;
                    for (what, h, r) in [
                        ("rax", host.rax, engine.reg_read(Register::RAX)),
                        ("rcx", host.rcx, engine.reg_read(Register::RCX)),
                        ("rsi", host.rsi, engine.reg_read(Register::RSI)),
                        ("rdi", host.rdi, engine.reg_read(Register::RDI)),
                        ("rsp", host.rsp.unwrap(), engine.reg_read(Register::RSP)),
                        ("flags", u64::from(host.eflags) & STATE_FLAGS, flags),
                    ] {
                        if h != r {
                            wrong.push(format!("{what} host {h:#x} remu64 {r:#x}"));
                        }
                    }
                    if host_page != engine_page {
                        wrong.push("page".into());
                    }
                    if remu_access != Some((access.kind, access.address)) {
                        wrong.push(format!(
                            "access host {} {:#x} remu64 {result:?}",
                            access.name(),
                            access.address
                        ));
                    }
                    assert_eq!(host.rip, host.address, "the host is on the instruction");
                    let rip = engine.reg_read(Register::RIP).wrapping_sub(CODE);
                    let row = format!(
                        "{name:10} {guard_name:8} in_page={in_page} rip=+{rip} {}",
                        if wrong.is_empty() {
                            "state agrees".to_string()
                        } else {
                            wrong.join("; ")
                        }
                    );
                    if !wrong.is_empty() {
                        state_mismatches.push(row.clone());
                    }
                    if rip != 0 {
                        rip_mismatches.push(row.clone());
                    }
                    table.push(row);
                }
            }
        }
        for row in &table {
            println!("{row}");
        }
        println!(
            "scalar faults: {} rows, {host_faults} host faults, {} differ beyond RIP, {} leave RIP off the instruction",
            table.len(),
            state_mismatches.len(),
            rip_mismatches.len()
        );
        assert!(host_faults > 0, "the guard pages are not guarding");
        assert!(
            rip_mismatches.is_empty(),
            "{} of {} rows leave RIP off the refused instruction:
{}",
            rip_mismatches.len(),
            table.len(),
            rip_mismatches.join(
                "
"
            )
        );
        assert!(
            state_mismatches.is_empty(),
            "{} of {} rows disagree with the host beyond RIP:\n{}",
            state_mismatches.len(),
            table.len(),
            state_mismatches.join("\n")
        );
    }

    /// Whether the host's CPUID vendor string is `AuthenticAMD`, read the way
    /// `alignment_rule.rs` reads it.
    fn host_is_authentic_amd() -> bool {
        let id = std::arch::x86_64::__cpuid(0);
        id.ebx.to_le_bytes() == *b"Auth"
            && id.edx.to_le_bytes() == *b"enti"
            && id.ecx.to_le_bytes() == *b"cAMD"
    }

    /// Which pointer the case aims at a guard page. `MovsSrc` and `Movs` are
    /// the same instruction: one faults on the load, the other on the store,
    /// and the pair is what says the two-pointer form leaves *both* pointers
    /// where the SDM says rather than only the one that faulted.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Form {
        Movs,
        MovsSrc,
        Stos,
        Lods,
        Scas,
        Cmps,
        CmpsSrc,
    }

    impl Form {
        /// The family, and which of its pointers this row aims at the guard.
        ///
        /// No repeat prefix here, although three of these once carried one:
        /// the prefix is a separate axis and the row's name appends it, so a
        /// `REPNE` row printed itself as `repe scas … repne` — a
        /// self-contradiction in the one string a failing row hands the reader
        /// (re-review finding M-4).
        fn label(self) -> &'static str {
            match self {
                Form::Movs => "movs (store faults)",
                Form::MovsSrc => "movs (load faults)",
                Form::Stos => "stos",
                Form::Lods => "lods",
                Form::Scas => "scas",
                Form::Cmps => "cmps (di faults)",
                Form::CmpsSrc => "cmps (si faults)",
            }
        }

        /// What the faulting access was doing, in the kernel's own numbering.
        fn access_kind(self) -> u64 {
            match self {
                Form::Movs | Form::Stos => 1,
                _ => 0,
            }
        }

        /// Whether the form stops early on a comparison. The conditional ones
        /// need a buffer that keeps the comparison true, or they would stop on
        /// their own condition and never reach the guard page — which would
        /// look exactly like a pass.
        fn conditional(self) -> bool {
            matches!(self, Form::Scas | Form::Cmps | Form::CmpsSrc)
        }
    }

    /// Every family a REP prefix can repeat, with both pointers of the
    /// two-pointer ones aimed at the guard in turn. `SCAS` and `CMPS` are here
    /// although they were never wrong about the count: the same case measures
    /// that they are not, and their instruction pointer was wrong for the same
    /// reason the others' was.
    const ALL_FORMS: [Form; 7] = [
        Form::Movs,
        Form::MovsSrc,
        Form::Stos,
        Form::Lods,
        Form::Scas,
        Form::Cmps,
        Form::CmpsSrc,
    ];

    /// One row of the matrix, before it is turned into bytes and registers.
    ///
    /// A struct rather than six positional arguments because the matrix grew
    /// two axes in fix round 1 — the repeat prefix and whether the faulting
    /// element straddles the boundary — and a row is read far more often than
    /// it is built.
    #[derive(Clone, Copy)]
    struct Shape {
        form: Form,
        /// Element width in bytes.
        elem: u64,
        /// A `0x67` address-size override (64-bit mode only).
        addr32: bool,
        /// DF = 1: the pointers walk down into the *lower* guard page.
        back: bool,
        /// How many bytes of the faulting element sit **below the boundary**,
        /// which is the guard page's lower edge walking up and the readable
        /// page's lower edge walking down.
        ///
        /// `0` is the aligned geometry: the element lies wholly inside the
        /// guard page. Anything in `1..elem` splits it, and *which* value
        /// matters — until re-review finding M-5 the only split ever asked for
        /// was `elem / 2`, so at width 8 the matrix knew about 4/4 and nothing
        /// about 1/7 or 7/1. See [`splits`].
        split: u64,
        /// How many iterations complete before the fault: [`GOODS`].
        good: u64,
        /// `0xF2` instead of `0xF3`. On `MOVS`/`STOS`/`LODS` the two prefixes
        /// mean the same thing; on `SCAS`/`CMPS` they are opposite exit
        /// conditions, which is why the matrix needs both.
        repne: bool,
    }

    /// Every displacement of the faulting element across the boundary this
    /// width can express: wholly inside the guard page, one byte below it, one
    /// byte above it, and cut in half.
    ///
    /// Deduplicated rather than listed, because at width 2 all three splits are
    /// the same byte and at width 4 the half-split is neither edge. A one-byte
    /// element cannot be split by anything, so it has only the aligned row.
    fn splits(elem: u64) -> Vec<u64> {
        let mut out = vec![0];
        for candidate in [1, elem - 1, elem / 2] {
            if candidate > 0 && candidate < elem && !out.contains(&candidate) {
                out.push(candidate);
            }
        }
        out
    }

    /// Which entry-flag seed this row carries. Deterministic in the row, so a
    /// failure names a state that can be rebuilt, and spread across the four
    /// seeds so that neighbouring rows differ.
    fn entry_flags(shape: &Shape) -> u64 {
        let spread = shape.form as usize
            + shape.elem.trailing_zeros() as usize
            + usize::from(shape.addr32)
            + usize::from(shape.back)
            + usize::from(shape.repne)
            + shape.split as usize
            + usize::from(shape.good == 0);
        ENTRY_SEEDS[spread % ENTRY_SEEDS.len()]
    }

    struct Plan {
        addr32: bool,
        name: String,
        bytes: Vec<u8>,
        rax: u64,
        rcx: u64,
        rsi: u64,
        rdi: u64,
        back: bool,
        form: Form,
        fault_address: u64,
        /// The status flags both engines start the row with — see
        /// [`ENTRY_SEEDS`]. Not masked into [`Plan::rax`]: it goes into RFLAGS
        /// on both sides and is what the comparison expects to come back.
        entry_flags: u64,
        /// Iterations this row expects to complete before the fault, which is
        /// also `COUNT - good` iterations left in the count register.
        good: u64,
        /// What the readable page holds when the run starts. Both engines are
        /// given this same page, and both are read back from it afterwards.
        page: Vec<u8>,
    }

    /// Bits of dirt put in the upper half of every register whose *low* half
    /// the address size selects.
    ///
    /// Review finding F4: without it the `0x67` rows are unfalsifiable. Every
    /// pointer this module hands out is a low `VirtualAlloc` address and the
    /// count is six, so with clean upper halves an engine that *preserved*
    /// bits 63:32 of ECX/ESI/EDI and one that zero-extended them would produce
    /// the same answer, and the rows would pass either way. With dirt they
    /// cannot: the host zero-extends what it writes and leaves what it does
    /// not touch, and the comparison is against the host.
    const DIRT: u64 = 0xDEAD_BEEF_0000_0000;

    /// Assemble one form by hand. Four bytes at most, and written out rather
    /// than assembled, because the prefix a case carries *is* the case: a
    /// `CodeAssembler` asked for `rep movsd` would pick its own address size
    /// and the `0x67` rows would silently become the `0x48` ones.
    fn build(shape: Shape, region: &dyn PageLayout) -> Plan {
        let Shape {
            form,
            elem,
            addr32,
            back,
            split,
            good,
            repne,
        } = shape;
        assert!(
            split < elem,
            "a split has to leave the boundary inside the element"
        );
        let straddle = split > 0;
        let opcode = match (form, elem) {
            (Form::Movs | Form::MovsSrc, 1) => 0xA4,
            (Form::Movs | Form::MovsSrc, _) => 0xA5,
            (Form::Stos, 1) => 0xAA,
            (Form::Stos, _) => 0xAB,
            (Form::Lods, 1) => 0xAC,
            (Form::Lods, _) => 0xAD,
            (Form::Scas, 1) => 0xAE,
            (Form::Scas, _) => 0xAF,
            (Form::Cmps | Form::CmpsSrc, 1) => 0xA6,
            (Form::Cmps | Form::CmpsSrc, _) => 0xA7,
        };
        let mut bytes = Vec::new();
        if addr32 {
            bytes.push(0x67);
        }
        if elem == 2 {
            bytes.push(0x66);
        }
        bytes.push(if repne { 0xF2 } else { 0xF3 });
        if elem == 8 {
            bytes.push(0x48);
        }
        bytes.push(opcode);

        // Where the faulting element sits relative to the boundary.
        //
        // Aligned rows put it wholly inside the guard page — the geometry this
        // matrix had before fix round 1. Straddling rows cut it at `split`, so
        // that part of the element is in memory the access may touch and part
        // is not. That is the shape review finding F1 is about: the host
        // commits neither part, and an emulator whose memory walks region by
        // region commits the first.
        let (crossing, fault_address) = if back {
            // Walking down: `below` bytes of the faulting element lie under
            // the lower guard boundary, and the access starts on one of them,
            // so the address the fault names is the element's own.
            let below = if straddle { split } else { elem };
            let faulting = region.mid() - below;
            (faulting + good * elem, faulting)
        } else {
            // Walking up: `split` bytes of the faulting element are still
            // inside the readable page, and the first byte the access cannot
            // have is the boundary itself.
            let faulting = region.end() - split;
            (faulting - good * elem, region.end())
        };
        let safe = if back {
            region.mid() + 0x800
        } else {
            region.mid() + 0x400
        };
        let (rsi, rdi) = match form {
            Form::Movs | Form::Stos | Form::Cmps | Form::Scas => (safe, crossing),
            Form::MovsSrc | Form::Lods | Form::CmpsSrc => (crossing, safe),
        };

        // The `0x67` rows name their buffers through ESI/EDI and repeat on
        // ECX, so the halves above those are the engine's to zero — see
        // [`DIRT`]. The 64-bit rows must not get it: there the whole register
        // is the address.
        let dirt = if addr32 { DIRT } else { 0 };

        Plan {
            addr32,
            name: format!(
                "{} elem={elem} addr={} df={} {} done={good}{}",
                form.label(),
                if addr32 { 32 } else { 64 },
                u8::from(back),
                if repne { "repne" } else { "rep" },
                if straddle {
                    format!(" straddling {split}+{}", elem - split)
                } else {
                    String::new()
                }
            ),
            bytes,
            rax: if form.conditional() {
                // The accumulator a `SCAS` compares against: equal to the page
                // for `REPE` (repeat while equal) and different from it for
                // `REPNE`, so that either prefix runs until the guard page
                // rather than until the data. No dirt: at width 8 the whole
                // register *is* the compared operand.
                let byte = if repne && form == Form::Scas {
                    OTHER
                } else {
                    UNIFORM
                };
                u64::from_le_bytes([byte; 8])
            } else {
                // Dirt above the byte STOS stores and LODS loads into, which
                // is what makes the accumulator comparison say something about
                // the merge width rather than only about the low byte.
                DIRT | AL_VALUE
            },
            rcx: COUNT | dirt,
            rsi: rsi | dirt,
            rdi: rdi | dirt,
            back,
            form,
            fault_address,
            entry_flags: entry_flags(&shape),
            good,
            page: match (form, repne) {
                // `REPNE CMPS` needs its two operands to differ every
                // iteration, and both of its pointers read this one page. The
                // window the *safe* pointer walks is painted with the other
                // byte; the crossing pointer's window is far enough away in
                // either direction that the two never meet, which the
                // assertion below is what keeps true.
                (Form::Cmps | Form::CmpsSrc, true) => {
                    let mut page = uniform_page();
                    let reach = (COUNT as usize + 1) * elem as usize;
                    let middle = (safe - region.mid()) as usize;
                    assert!(
                        middle > reach && middle + reach < PAGE as usize,
                        "the painted window must stay inside the page"
                    );
                    page[middle - reach..middle + reach].fill(OTHER);
                    page
                }
                (form, _) if form.conditional() => uniform_page(),
                _ => seed_page(),
            },
        }
    }

    impl Plan {
        /// The RFLAGS both engines are handed: the harness's base, the row's
        /// direction, and the row's status-flag seed.
        fn rflags(&self) -> u64 {
            RFLAGS_BASE | if self.back { DF } else { 0 } | self.entry_flags
        }
    }

    /// Mode32's plans: the same builder, with the address size the mode makes
    /// the default and no REX to widen an element with.
    fn build32(shape: Shape, region: &dyn PageLayout) -> Plan {
        assert!(!shape.addr32, "Mode32's default address size is 32 already");
        let mut plan = build(shape, region);
        plan.name = format!("{} (mode32)", plan.name);
        // A 32-bit excursion carries 32 bits of each register, and the oracle
        // refuses a state that holds more. The accumulator keeps the dirt in
        // bits 31:8, which is the half that makes the LODS merge falsifiable
        // here too.
        plan.rax &= 0xFFFF_FFFF;
        plan
    }
    fn host_state(plan: &Plan, rsp: u64) -> X86State {
        let mut state = X86State::zeroed();
        state.gpr[0] = plan.rax;
        state.gpr[1] = plan.rcx;
        state.gpr[4] = rsp;
        state.gpr[6] = plan.rsi;
        state.gpr[7] = plan.rdi;
        state.rflags = plan.rflags();
        state
    }

    /// Run the plan on the host and hand back the fault and the buffer the
    /// iterations that succeeded left behind.
    fn on_the_host(
        oracle: &mut NativeOracle,
        plan: &Plan,
        region: &Guarded,
    ) -> (HostFault, Vec<u8>) {
        oracle
            .compile(&plan.bytes, false)
            .unwrap_or_else(|e| panic!("{}: the stub would not assemble: {e}", plan.name));
        region.install(&plan.page);
        let state = host_state(plan, oracle.stack_pointer());
        let stack = vec![0u8; STACK_HI - STACK_LO];
        let _ = oracle.run(&state, &stack);
        let fault = oracle.last_fault().unwrap_or_else(|| {
            panic!(
                "{}: the host finished a REP aimed into a PAGE_NOACCESS page; the case proves nothing unless it faults",
                plan.name
            )
        });
        (fault, region.snapshot())
    }

    #[cfg(target_env = "msvc")]
    pub(super) mod fixed_worker {
        use super::{HostAccess, HostFault, PAGE, Plan};
        include!("rep32_fixed.rs");
    }

    #[cfg(not(target_env = "msvc"))]
    fn on_the_host32(
        oracle: &mut Mode32Oracle,
        plan: &Plan,
        region: &Guarded,
    ) -> (HostFault, Vec<u8>) {
        oracle
            .compile(&plan.bytes)
            .unwrap_or_else(|e| panic!("{}: the excursion would not assemble: {e}", plan.name));
        region.install(&plan.page);
        let state = host_state(plan, oracle.stack_pointer());
        let stack = vec![0u8; STACK_HI - STACK_LO];
        let _ = oracle.run(&state, &stack);
        let fault = oracle.last_fault().unwrap_or_else(|| {
            panic!(
                "{}: the excursion finished a REP aimed into a PAGE_NOACCESS page; the case proves nothing unless it faults",
                plan.name
            )
        });
        (fault, region.snapshot())
    }

    fn rep_engine(mode: EngineMode, addr32: bool) -> Engine<OwnedMemory> {
        let engine = Engine::new(mode);
        if mode == EngineMode::Mode64 && addr32 {
            engine.with_rep_entry_writeback(crate::remu::rep_profile::measured())
        } else {
            engine
        }
    }

    // Two host-only, unscored SCASB inputs. Neither completion count occurs
    // in the scored matrix. The guest engine never supplies a calibration value.
    const ENTRY_SIGNATURE: [u64; 2] = [CF | AF | SF | OF, CF | ZF];
    // 0x3c - 0x3c = 0 (ZF, even parity); 0x3d - 0x3c = 1 (no status bits).
    const LAST_SIGNATURE: [u64; 2] = [ZF | PF, 0];

    fn read_flag_profile(rows: [u64; 2]) -> Option<remu64::RepReadFaultFlags> {
        use remu64::RepReadFaultFlags::{InstructionEntry, LastComparison};
        match rows {
            ENTRY_SIGNATURE => Some(InstructionEntry),
            LAST_SIGNATURE => Some(LastComparison),
            _ => None,
        }
    }

    fn measure_read_flags(
        region: &dyn PageLayout,
        build: fn(Shape, &dyn PageLayout) -> Plan,
        mut run: impl FnMut(&Plan) -> (HostFault, Vec<u8>),
    ) -> remu64::RepReadFaultFlags {
        let rows = [0, 1].map(|i| {
            let good = [1, 3][i];
            assert!(!GOODS.contains(&good));
            let mut p = build(
                Shape {
                    form: Form::Scas,
                    elem: 1,
                    addr32: false,
                    back: false,
                    split: 0,
                    good,
                    repne: i == 1,
                },
                region,
            );
            p.entry_flags = ENTRY_SIGNATURE[i];
            p.rax = u64::from(UNIFORM) + i as u64;
            let (host, page) = run(&p);
            assert_eq!(host.code, 0xc0000005);
            assert_eq!(
                host.access,
                Some(HostAccess {
                    kind: 0,
                    address: region.end()
                })
            );
            assert_eq!(host.rip, host.address);
            assert_eq!(
                (host.rcx, host.rdi, host.rsi, host.rax),
                (COUNT - good, region.end(), p.rsi, p.rax)
            );
            assert_eq!(page, p.page);
            u64::from(host.eflags) & STATE_FLAGS
        });
        read_flag_profile(rows)
            .unwrap_or_else(|| panic!("unsupported REP read-flags signature: {rows:x?}"))
    }

    #[test]
    fn read_flags_require_a_consistent_independent_signature() {
        for (rows, expected) in [
            (ENTRY_SIGNATURE, remu64::RepReadFaultFlags::InstructionEntry),
            (LAST_SIGNATURE, remu64::RepReadFaultFlags::LastComparison),
        ] {
            assert_eq!(read_flag_profile(rows), Some(expected));
            for i in 0..2 {
                for bit in [CF, PF, AF, ZF, SF, DF, OF] {
                    let mut wrong = rows;
                    wrong[i] ^= bit;
                    assert_eq!(read_flag_profile(wrong), None);
                }
            }
        }
        assert_eq!(
            read_flag_profile([ENTRY_SIGNATURE[0], LAST_SIGNATURE[1]]),
            None
        );
        assert_eq!(
            read_flag_profile([LAST_SIGNATURE[0], ENTRY_SIGNATURE[1]]),
            None
        );
    }

    struct EngineOut {
        rax: u64,
        rcx: u64,
        rsi: u64,
        rdi: u64,
        rip: u64,
        /// RFLAGS as the engine left them. Compared against the host through
        /// `STATE_FLAGS`, which is the harness's own notion of the bits two
        /// engines can be held to: the six status flags and DF.
        rflags: u64,
        address: u64,
        kind: AccessKind,
        page: Vec<u8>,
    }

    /// Run the plan with only the middle page mapped, or with an upper guard
    /// **mapped read-only** instead of left unmapped — the engine's side of
    /// [`Guarded::with_read_only_upper_guard`]. The stop is then
    /// `PermissionDenied` rather than `UnmappedMemory`, and that is the half
    /// of the all-or-nothing rule re-review finding M-6 says no host row
    /// reached.
    fn in_remu64_guarded(
        plan: &Plan,
        mut engine: Engine<OwnedMemory>,
        region: &dyn PageLayout,
        upper_guard: Option<Permission>,
    ) -> EngineOut {
        engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        engine
            .memory
            .map(region.mid(), 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        if let Some(permission) = upper_guard {
            engine.memory.map(region.end(), 0x1000, permission).unwrap();
        }
        engine.memory.write(CODE, &plan.bytes).unwrap();
        engine.memory.write(region.mid(), &plan.page).unwrap();

        engine.reg_write(Register::RAX, plan.rax);
        engine.reg_write(Register::RCX, plan.rcx);
        engine.reg_write(Register::RSI, plan.rsi);
        engine.reg_write(Register::RDI, plan.rdi);
        engine.reg_write(Register::RFLAGS, plan.rflags());

        let end = CODE + plan.bytes.len() as u64;
        let error = engine
            .emu_start(CODE, end, 0, 1)
            .expect_err("a REP aimed into unmapped memory must stop");
        // Which refusal is the right one is a property of how the guard page
        // was built, so it is asserted rather than accepted: an unmapped guard
        // must produce `UnmappedMemory` and a read-only one `PermissionDenied`.
        // A row that quietly got the other refusal would still compare its
        // address and its buffer and look like a pass.
        let (address, kind) = match (error, upper_guard) {
            (EmulatorError::UnmappedMemory { address, kind, .. }, None) => (address, kind),
            (EmulatorError::PermissionDenied { address, kind, .. }, Some(_)) => (address, kind),
            (other, None) => panic!(
                "{}: expected an unmapped-memory stop, got {other:?}",
                plan.name
            ),
            (other, Some(_)) => panic!(
                "{}: expected a permission-denied stop from the read-only guard page, got {other:?}",
                plan.name
            ),
        };

        let mut page = vec![0u8; PAGE as usize];
        engine.memory.read(region.mid(), &mut page).unwrap();
        EngineOut {
            rax: engine.reg_read(Register::RAX),
            rcx: engine.reg_read(Register::RCX),
            rsi: engine.reg_read(Register::RSI),
            rdi: engine.reg_read(Register::RDI),
            rip: engine.reg_read(Register::RIP),
            rflags: engine.flags_read().bits(),
            address,
            kind,
            page,
        }
    }

    /// The host's answer, checked for being the answer the case was built to
    /// produce, and then compared with remu64's.
    fn compare(plan: &Plan, host: &HostFault, host_page: &[u8], out: &EngineOut) {
        let name = &plan.name;
        assert_eq!(
            host.code,
            0xC000_0005,
            "{name}: expected an access violation, got {} ({:#x})",
            host.name(),
            host.code
        );
        assert_eq!(
            host.access,
            Some(HostAccess {
                kind: plan.form.access_kind(),
                address: plan.fault_address
            }),
            "{name}: the host faulted somewhere other than the element this case aimed at the guard page"
        );
        // The geometry check, on the *count slice* rather than the whole
        // register: this asks how many iterations the host had left, and at
        // address size 32 the question is about ECX. Whether the bits above it
        // are the dirt the row seeded or a zero-extension is a different
        // question, and the whole-register comparison below is the one that
        // asks it.
        assert_eq!(
            host.rcx & 0xFFFF_FFFF,
            COUNT - plan.good,
            "{name}: the host leaves the iterations still to do in the count register, and this row asked for {good} of {COUNT} to complete first; another number means the geometry is wrong and the comparison below proves nothing",
            good = plan.good
        );
        assert_eq!(
            host.rip, host.address,
            "{name}: the host's context resumes on the instruction, which is what makes a REP restartable"
        );

        assert_eq!(
            out.rcx,
            host.rcx,
            "{name}: RCX at the fault. The host left {host_rcx} iterations to do; remu64 left {emu_rcx}",
            host_rcx = host.rcx,
            emu_rcx = out.rcx
        );
        assert_eq!(
            out.rsi,
            host.rsi,
            "{name}: RSI at the fault. Host {host_rsi:#x}, remu64 {emu_rsi:#x}",
            host_rsi = host.rsi,
            emu_rsi = out.rsi
        );
        assert_eq!(
            out.rdi,
            host.rdi,
            "{name}: RDI at the fault. Host {host_rdi:#x}, remu64 {emu_rdi:#x}",
            host_rdi = host.rdi,
            emu_rdi = out.rdi
        );
        assert_eq!(
            out.rax,
            host.rax,
            "{name}: the accumulator at the fault -- the only place LODS commits anything, and the whole register rather than AL so that the merge width is part of the comparison. Host {host_rax:#x}, remu64 {emu_rax:#x}",
            host_rax = host.rax,
            emu_rax = out.rax
        );
        // The flags the completed iterations left. The conditional families
        // write them every iteration, so this is the one architectural
        // register the H2-R change touched those families for without
        // comparing -- review finding F2. `STATE_FLAGS` is the harness's own
        // mask: the six status flags and DF, which drops the RF the exception
        // dispatch sets in the context and the IF this process runs with.
        assert_eq!(
            u64::from(host.eflags) & STATE_FLAGS,
            out.rflags & STATE_FLAGS,
            "{name}: the flags at the fault. Host {host_flags:#x}, remu64 {emu_flags:#x} (masked to the compared bits; raw host {raw:#x})",
            host_flags = u64::from(host.eflags) & STATE_FLAGS,
            emu_flags = out.rflags & STATE_FLAGS,
            raw = host.eflags
        );
        assert_eq!(
            out.address, plan.fault_address,
            "{name}: remu64 stopped at a different byte from the one the hardware faulted on"
        );
        let emulated_write = matches!(out.kind, AccessKind::Write);
        assert_eq!(
            emulated_write,
            plan.form.access_kind() == 1,
            "{name}: the access kind remu64 reported is not the one the hardware did ({})",
            host.access.map(|a| a.name()).unwrap_or("none")
        );
        assert_eq!(
            out.rip,
            CODE,
            "{name}: RIP must stay on the instruction so the REP can be restarted; remu64 left it {past} bytes past",
            past = out.rip.wrapping_sub(CODE)
        );
        let first_difference = host_page
            .iter()
            .zip(out.page.iter())
            .position(|(a, b)| a != b);
        if let Some(at) = first_difference {
            panic!(
                "{name}: the buffer the iterations before the fault left behind differs at offset {at:#x}: host {host_byte:#04x}, remu64 {emu_byte:#04x}",
                host_byte = host_page[at],
                emu_byte = out.page[at]
            );
        }
    }

    /// The case. Every unconditional REP form, at every element width, in both
    /// directions, at both address sizes the 64-bit mode can express.
    #[test]
    fn a_fault_midway_through_a_rep_leaves_the_state_the_host_leaves() {
        let region = Guarded::new();
        let mut oracle = NativeOracle::new();
        let read_flags =
            measure_read_flags(&region, build, |p| on_the_host(&mut oracle, p, &region));
        let mut ran = 0usize;
        for form in ALL_FORMS {
            for elem in [1u64, 2, 4, 8] {
                for addr32 in [false, true] {
                    for back in [false, true] {
                        for repne in [false, true] {
                            for good in GOODS {
                                for split in splits(elem) {
                                    let shape = Shape {
                                        form,
                                        elem,
                                        addr32,
                                        back,
                                        split,
                                        good,
                                        repne,
                                    };
                                    let plan = build(shape, &region);
                                    let (host, host_page) =
                                        on_the_host(&mut oracle, &plan, &region);
                                    let engine = rep_engine(EngineMode::Mode64, plan.addr32)
                                        .with_rep_read_fault_flags(read_flags);
                                    let out = in_remu64_guarded(&plan, engine, &region, None);
                                    compare(&plan, &host, &host_page, &out);
                                    ran += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(
            ran,
            // 7 forms x 2 address sizes x 2 directions x 2 prefixes x
            // 2 fault points x the geometries each width can express.
            ALL_FORMS.len()
                * 2
                * 2
                * 2
                * GOODS.len()
                * [1u64, 2, 4, 8]
                    .iter()
                    .map(|e| splits(*e).len())
                    .sum::<usize>(),
            "every form, width, address size, direction, prefix, fault point and geometry"
        );
    }

    /// The same claim one mode down, where the address size is the mode's
    /// default rather than a prefix and there is no REX to widen an element
    /// with.
    #[test]
    fn a_fault_midway_through_a_rep_in_mode32_leaves_the_state_the_host_leaves() {
        #[cfg(not(target_env = "msvc"))]
        if !host_supports_mode32() {
            eprintln!("skipping: host has no compatibility-mode CS");
            return;
        }
        #[cfg(not(target_env = "msvc"))]
        let region = Guarded::new();
        #[cfg(target_env = "msvc")]
        let mut worker = fixed_worker::Worker::build();
        #[cfg(target_env = "msvc")]
        let region = WorkerPage(worker.base());
        #[cfg(target_env = "msvc")]
        let mut hardware = |plan: &Plan| worker.observe(plan);
        #[cfg(not(target_env = "msvc"))]
        let mut oracle = Mode32Oracle::new();
        #[cfg(not(target_env = "msvc"))]
        let mut hardware = |plan: &Plan| on_the_host32(&mut oracle, plan, &region);
        // Qualify in this mode before scoring. A profile measured in long mode
        // is not a measurement of a compatibility-mode exception context.
        let read_flags = measure_read_flags(&region, build32, &mut hardware);
        let mut ran = 0usize;
        for form in ALL_FORMS {
            for elem in [1u64, 2, 4] {
                for back in [false, true] {
                    for repne in [false, true] {
                        for good in GOODS {
                            for split in splits(elem) {
                                let shape = Shape {
                                    form,
                                    elem,
                                    addr32: false,
                                    back,
                                    split,
                                    good,
                                    repne,
                                };
                                let plan = build32(shape, &region);
                                let (host, host_page) = hardware(&plan);
                                let engine = rep_engine(EngineMode::Mode32, false)
                                    .with_rep_read_fault_flags(read_flags);
                                let out = in_remu64_guarded(&plan, engine, &region, None);
                                compare(&plan, &host, &host_page, &out);
                                ran += 1;
                            }
                        }
                    }
                }
            }
        }
        #[cfg(target_env = "msvc")]
        {
            worker.finish(ran + 2);
            eprintln!("PE32 REP: {ran} scored rows, 2 calibration rows, {read_flags:?}");
        }
        assert_eq!(
            ran,
            ALL_FORMS.len()
                * 2
                * 2
                * GOODS.len()
                * [1u64, 2, 4].iter().map(|e| splits(*e).len()).sum::<usize>(),
            "every form, width, direction, prefix, fault point and geometry Mode32 can express"
        );
    }

    /// The other half of the all-or-nothing rule: a store refused because the
    /// page is **read-only** rather than absent.
    ///
    /// `MemoryTrait::write`'s doc says the rule was measured on this host
    /// through the differential oracle's fault net, and until wave 6 task
    /// H2R2 only the `UnmappedMemory` half had been — the guard page was
    /// `PAGE_NOACCESS`, which the engine models as nothing mapped, so no
    /// host-backed row could ever produce `PermissionDenied` (re-review
    /// finding M-6). A `PAGE_READONLY` guard asks the same question through
    /// the other door, and the answer has to be the same: the bytes below the
    /// boundary are the ones the completed iterations wrote and not one byte
    /// more.
    ///
    /// Only the two store forms are here, and only walking forwards. A
    /// read-only page is a page a `LODS`, `SCAS` or `CMPS` can read perfectly
    /// well, so those rows would not fault at all, and the lower guard stays
    /// `PAGE_NOACCESS` because `VirtualProtect` is what distinguishes the two
    /// edges.
    #[test]
    fn a_store_refused_by_permission_leaves_the_same_bytes_a_refused_page_does() {
        let region = Guarded::with_read_only_upper_guard();
        let mut oracle = NativeOracle::new();
        let mut ran = 0usize;
        for form in [Form::Movs, Form::Stos] {
            for elem in [1u64, 2, 4, 8] {
                for addr32 in [false, true] {
                    for good in GOODS {
                        for split in splits(elem) {
                            let shape = Shape {
                                form,
                                elem,
                                addr32,
                                back: false,
                                split,
                                good,
                                repne: false,
                            };
                            let plan = build(shape, &region);
                            let (host, host_page) = on_the_host(&mut oracle, &plan, &region);
                            let out = in_remu64_guarded(
                                &plan,
                                rep_engine(EngineMode::Mode64, plan.addr32),
                                &region,
                                Some(Permission::READ),
                            );
                            compare(&plan, &host, &host_page, &out);
                            ran += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(
            ran,
            2 * 2
                * GOODS.len()
                * [1u64, 2, 4, 8]
                    .iter()
                    .map(|e| splits(*e).len())
                    .sum::<usize>(),
            "both store forms, every width, address size, fault point and geometry"
        );
    }

    /// A REP whose count is already zero does nothing at all — including not
    /// faulting on the pointer it was handed, which here is aimed straight at
    /// a `PAGE_NOACCESS` page. The rule an implementation written as a
    /// do-while gets wrong, asked of the hardware in the one shape where
    /// getting it wrong cannot be mistaken for anything else.
    ///
    /// "Nothing at all" is not quite the whole answer, and the `0x67` half of
    /// this case is what says so: at address size 32 the hardware has still
    /// zero-extended `ECX`, and `MOVS`/`STOS` have still zero-extended the
    /// pointers they write back, before deciding there is no work to do. That
    /// is the completed-REP half of re-review finding I-1 — the same
    /// write-back a first-iteration fault leaves behind — and it is
    /// unfalsifiable without the dirt `build` seeds above a 32-bit register.
    #[test]
    fn a_rep_with_a_zero_count_does_not_touch_the_guard_page() {
        let region = Guarded::new();
        let mut oracle = NativeOracle::new();
        // Every family, not only the unconditional three: `SCAS` and `CMPS`
        // ask the question with a different loop — `while string_count > 0`
        // rather than a counted `while` — and review finding F8 is that the
        // case did not ask them. Both prefixes, because on the conditional
        // families they are different instructions.
        for form in ALL_FORMS {
            for elem in [1u64, 2, 4, 8] {
                for addr32 in [false, true] {
                    for repne in [false, true] {
                        let mut plan = build(
                            Shape {
                                form,
                                elem,
                                addr32,
                                back: false,
                                split: 0,
                                good: GOOD,
                                repne,
                            },
                            &region,
                        );
                        // The count is zero in the slice the instruction repeats
                        // on; the dirt above it stays, because what the hardware
                        // does with that dirt is the question.
                        plan.rcx &= DIRT;
                        plan.rsi = region.end() | (plan.rsi & DIRT);
                        plan.rdi = region.end() | (plan.rdi & DIRT);

                        oracle.compile(&plan.bytes, false).unwrap();
                        region.install(&plan.page);
                        let state = host_state(&plan, oracle.stack_pointer());
                        let stack = vec![0u8; STACK_HI - STACK_LO];
                        let (host_out, _) = oracle.run(&state, &stack);
                        assert!(
                            oracle.last_fault().is_none(),
                            "{}: a zero count must not touch memory at all",
                            plan.name
                        );

                        let mut engine = rep_engine(EngineMode::Mode64, addr32);
                        engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
                        engine
                            .memory
                            .map(region.mid(), 0x1000, Permission::READ | Permission::WRITE)
                            .unwrap();
                        engine.memory.write(CODE, &plan.bytes).unwrap();
                        engine.reg_write(Register::RAX, plan.rax);
                        engine.reg_write(Register::RCX, plan.rcx);
                        engine.reg_write(Register::RSI, plan.rsi);
                        engine.reg_write(Register::RDI, plan.rdi);
                        // The same seeded entry flags the host was given, so that
                        // "a zero-count REP leaves the flags alone" is a claim
                        // about flags that were set rather than about zero.
                        engine.reg_write(Register::RFLAGS, plan.rflags());
                        let end = CODE + plan.bytes.len() as u64;
                        engine.emu_start(CODE, end, 0, 1).unwrap_or_else(|e| {
                            panic!("{}: a zero count must not fault: {e}", plan.name)
                        });

                        for (reg, index, what) in [
                            (Register::RCX, 1usize, "RCX"),
                            (Register::RSI, 6, "RSI"),
                            (Register::RDI, 7, "RDI"),
                        ] {
                            assert_eq!(
                                engine.reg_read(reg),
                                host_out.gpr[index],
                                "{}: {what} after a zero-count REP. Host {host:#x}, remu64 {emu:#x}",
                                plan.name,
                                host = host_out.gpr[index],
                                emu = engine.reg_read(reg)
                            );
                        }
                        assert_eq!(
                            engine.reg_read(Register::RIP),
                            end,
                            "{}: a REP that did nothing still retired, so RIP is past it",
                            plan.name
                        );
                        assert_eq!(
                            engine.flags_read().bits() & STATE_FLAGS,
                            host_out.rflags & STATE_FLAGS,
                            "{}: a zero-count REP leaves the flags alone on both sides",
                            plan.name
                        );
                    }
                }
            }
        }
    }
}

#[cfg(target_env = "msvc")]
pub(crate) use rep_state_at_a_fault::fixed_worker::Worker as FixedWorker;
