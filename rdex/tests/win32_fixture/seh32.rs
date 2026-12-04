//! The 32-bit fixture for `rdex/tests/seh32_host_oracle.rs`: one program
//! whose functions register `FS:[0]` handlers around a fault, run natively
//! as a real 32-bit process — where Windows' own `RtlDispatchException`
//! walks the chain — and are then lifted out of the same PE and run under
//! `remu64` in `Mode32`, where `rdex::winapi::exceptions` walks it. What each
//! handler saw is written into one results buffer, printed by the native run
//! and read out of guest memory by the emulated one, and the parent compares
//! the two field for field.
//!
//! # Why a child process, again
//!
//! The reason `win32_join_oracle.rs` gives: an `FS`-relative read inside a
//! compatibility-mode excursion of the 64-bit test process takes an access
//! violation, because a native x64 thread's `0x53` descriptor is not a
//! readable 32-bit TEB. The whole of 32-bit SEH is reached through `FS:[0]`,
//! so the reference has to be a real WoW64 thread with a real 32-bit TEB,
//! and that is this program.
//!
//! # How the cases are written, and why
//!
//! - **Every case is `#[inline(never)]`, `#[unsafe(no_mangle)]` and
//!   `extern "C"` with no arguments**, so the emulated run enters exactly the
//!   function the native run called, and `execute_win32_function` can call
//!   it with `Abi::Cdecl32` and nothing marshalled.
//! - **The registration is inline `asm!`**: `push handler; push fs:[0];
//!   mov fs:[0], esp` … `pop fs:[0]; add esp, 4` — the prologue and epilogue
//!   MSVC emits for `__try`, with no CRT handler behind it. The handlers are
//!   ordinary `extern "C"` Rust functions, which is what a 32-bit
//!   `EXCEPTION_ROUTINE` is.
//! - **Nothing a case reaches allocates, panics or formats.** The emulated
//!   run enters the cases with no CRT initialised; every handler writes raw
//!   words into a static buffer with volatile stores (so nothing is lowered
//!   to a `memset` the guest cannot resolve) and returns.
//! - **No offset of the x86 `CONTEXT` is stated here.** The handlers read
//!   `Eip`, `Esp`, `Eax` and `ContextFlags` at offsets *measured* by
//!   [`probe_context_layout`], which fills the registers with sentinels,
//!   calls the host's own `RtlCaptureContext`, and searches the record for
//!   them. The parent pins `rdex`'s stated layout against those numbers, so
//!   the one statement of the layout in the tree is checked against the
//!   host and not against a second copy written by the same hand.
//! - **Every case zeroes the buffer on entry and returns a value** the
//!   parent compares too, so an early return is visible.
//!
//! # The results buffer
//!
//! `u32` words. `[0]` is the entry count, `[1..8]` are case-specific extras
//! (what `eax` was after a continue, `eax` and `esp` right after `RtlUnwind`
//! returned, whether `FS:[0]` was the target frame at a landing pad), and
//! from word 8 on come 16-word entries, one per
//! handler invocation, in order: the tag, then the record's `ExceptionCode`,
//! `ExceptionFlags`, `ExceptionAddress`, `NumberParameters`,
//! `ExceptionInformation[0..2]`, the context's `ContextFlags`, `Eip`, `Esp`,
//! `Eax`, the establisher frame, its `Next`, the disposition the handler
//! returned, the chained record's code (or zero), and `FS:[0]` as the
//! handler found it.
//!
//! # The native run
//!
//! `main` prints the image base, the RVA of every case and of the buffer,
//! the measured context offsets, then runs cases (a) to (e), (g) and (h)
//! printing the buffer after each. Case (f) faults with no frame of its
//! own: the top-level filter `main` installs first records the exception,
//! prints the buffer and continues with `Eax` fixed — while the emulated
//! run of the same function reports the fault unhandled, and the parent
//! compares that record with what the filter saw. Case (i) runs last: its
//! chain head is a record inside the image, its vectored handler prints
//! what it saw before declining, and the host is expected to end the
//! process at the off-stack record — the parent reads the exit status as a
//! measurement rather than a failure.

#![allow(non_snake_case)]
#![allow(dead_code)]
#![allow(clippy::missing_safety_doc)]

use core::arch::asm;
use core::ffi::c_void;
use core::ptr::{read_volatile, write_volatile};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, count: u32, arguments: *const u32);
    fn RtlUnwind(
        target_frame: *mut c_void,
        target_ip: *mut c_void,
        record: *mut ExceptionRecord,
        return_value: *mut c_void,
    );
    fn RtlCaptureContext(context: *mut u32);
    fn SetUnhandledExceptionFilter(filter: Option<TopLevelFilter>) -> Option<TopLevelFilter>;
    fn AddVectoredExceptionHandler(first: u32, handler: TopLevelFilter) -> *mut c_void;
    fn SetErrorMode(mode: u32) -> u32;
}

type TopLevelFilter = unsafe extern "system" fn(*mut ExceptionPointers) -> i32;

unsafe extern "C" {
    static __ImageBase: u8;
}

fn image_base() -> u32 {
    (&raw const __ImageBase) as u32
}

// ---------------------------------------------------------------------------
// The x86 records: `winnt.h`'s, at four bytes a pointer.
// ---------------------------------------------------------------------------

/// `EXCEPTION_RECORD` on x86: 80 bytes.
#[repr(C)]
pub struct ExceptionRecord {
    pub code: u32,
    pub flags: u32,
    pub record: *mut ExceptionRecord,
    pub address: u32,
    pub number_parameters: u32,
    pub information: [u32; 15],
}

/// `EXCEPTION_POINTERS` on x86.
#[repr(C)]
pub struct ExceptionPointers {
    pub record: *mut ExceptionRecord,
    pub context: *mut u32,
}

/// `EXCEPTION_REGISTRATION_RECORD`: what `FS:[0]` chains.
#[repr(C)]
pub struct Registration {
    pub next: *mut Registration,
    pub handler: u32,
}

/// `EXCEPTION_DISPOSITION`.
const EXCEPTION_CONTINUE_EXECUTION: u32 = 0;
const EXCEPTION_CONTINUE_SEARCH: u32 = 1;
/// `ExceptionFlags`: the record cannot be continued.
const EXCEPTION_NONCONTINUABLE: u32 = 0x1;
/// `ExceptionFlags`: the record is on an unwind pass.
const EXCEPTION_UNWINDING: u32 = 0x2;
/// A vectored handler's or the top-level filter's answers.
const FILTER_CONTINUE_EXECUTION: i32 = -1;
const FILTER_CONTINUE_SEARCH: i32 = 0;
/// `SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX`: no dialog when case
/// (i) ends the process.
const SEM_QUIET: u32 = 0x0001 | 0x0002;

/// `STATUS_ACCESS_VIOLATION` and `STATUS_BREAKPOINT`, the two codes the
/// hardware cases expect.
const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_BREAKPOINT: u32 = 0x8000_0003;
/// What the host raises when a frame handler continues a noncontinuable
/// exception, and what `RtlUnwind` builds when handed no record.
const STATUS_NONCONTINUABLE_EXCEPTION: u32 = 0xC000_0025;
const STATUS_UNWIND: u32 = 0xC000_0027;
/// The private code case (d) raises, and the one case (g) raises
/// noncontinuable.
const PRIVATE_CODE: u32 = 0xE0DE_0042;
const PRIVATE_CODE_NONCONTINUABLE: u32 = 0xE0DE_0043;

// ---------------------------------------------------------------------------
// The results buffer
// ---------------------------------------------------------------------------

/// Words in the buffer: a header of eight, then eight entries of sixteen.
pub const RESULTS_WORDS: usize = 8 + 8 * 16;
const ENTRY_WORDS: usize = 16;
const FIRST_ENTRY: usize = 8;
const MAX_ENTRIES: usize = 8;

/// Header slots.
const R_COUNT: usize = 0;
const R_EXTRA0: usize = 1;
const R_EXTRA1: usize = 2;
const R_EXTRA2: usize = 3;
/// `esp` in the handler right after `RtlUnwind` returned — what the unwind
/// context's `Esp` must have been on both sides.
const R_EXTRA3: usize = 4;

/// Entry slots.
const E_TAG: usize = 0;
const E_CODE: usize = 1;
const E_FLAGS: usize = 2;
const E_ADDRESS: usize = 3;
const E_NUMBER_PARAMETERS: usize = 4;
const E_INFORMATION_0: usize = 5;
const E_INFORMATION_1: usize = 6;
const E_CONTEXT_FLAGS: usize = 7;
const E_EIP: usize = 8;
const E_ESP: usize = 9;
const E_EAX: usize = 10;
const E_ESTABLISHER: usize = 11;
const E_NEXT: usize = 12;
const E_DISPOSITION: usize = 13;
const E_CHAINED_CODE: usize = 14;
const E_FS0: usize = 15;

/// Tags.
const TAG_AV_HANDLER: u32 = 1;
const TAG_INNER: u32 = 2;
const TAG_OUTER: u32 = 3;
const TAG_INT3_HANDLER: u32 = 4;
const TAG_RAISE_HANDLER: u32 = 5;
const TAG_UNWIND_INNER: u32 = 6;
const TAG_AFTER_UNWIND: u32 = 7;
const TAG_TOP_LEVEL: u32 = 8;
const TAG_NONCONTINUABLE_FIRST: u32 = 9;
const TAG_NONCONTINUABLE_SECOND: u32 = 10;
const TAG_VEH: u32 = 11;
const TAG_OFF_STACK_HANDLER: u32 = 12;
const TAG_X87_HANDLER: u32 = 13;

/// The buffer both runs write into: a `static` inside the image, so it sits
/// at a known RVA on both sides.
#[unsafe(no_mangle)]
pub static mut SEH_RESULTS: [u32; RESULTS_WORDS] = [0; RESULTS_WORDS];

/// The word case (a)'s handler points `Eax` at, so the faulting store
/// succeeds when it is re-executed.
#[unsafe(no_mangle)]
pub static mut SEH_SCRATCH: u32 = 0;

/// Set by `main` before any case runs: this is the native run, whose
/// handlers may print. Zero in the image, so the emulated run — which
/// enters the cases without `main` — never has a handler reach the CRT's
/// `WriteFile`, which the guest cannot resolve.
static mut SEH_NATIVE_RUN: u32 = 0;

fn native_run() -> bool {
    // SAFETY: written once by `main`, before the cases.
    unsafe { read_volatile(&raw const SEH_NATIVE_RUN) != 0 }
}

/// The x86 `CONTEXT` offsets every handler reads and writes through:
/// `ContextFlags`, `Eax`, `Eip`, `Esp`, in that order. Written by `main`
/// from what [`probe_context_layout`] measured, and — because the emulated
/// run enters the cases without `main` — written into the guest's copy by
/// the parent from the same measurements, at the RVA `main` prints. Zero
/// until then, so a handler that ran before either would read the record's
/// `ContextFlags` for everything.
#[unsafe(no_mangle)]
pub static mut SEH_CONTEXT_OFFSETS: [u32; 4] = [0; 4];

#[inline(always)]
fn offset(index: usize) -> usize {
    // SAFETY: inside the table.
    unsafe { read_volatile((&raw const SEH_CONTEXT_OFFSETS).cast::<u32>().add(index)) as usize }
}

#[inline(always)]
fn off_context_flags() -> usize {
    offset(0)
}
#[inline(always)]
fn off_eax() -> usize {
    offset(1)
}
#[inline(always)]
fn off_eip() -> usize {
    offset(2)
}
#[inline(always)]
fn off_esp() -> usize {
    offset(3)
}

#[inline(always)]
unsafe fn word(index: usize) -> u32 {
    // SAFETY: the caller's index is inside the buffer.
    unsafe { read_volatile((&raw const SEH_RESULTS).cast::<u32>().add(index)) }
}

#[inline(always)]
unsafe fn set_word(index: usize, value: u32) {
    // SAFETY: the caller's index is inside the buffer.
    unsafe { write_volatile((&raw mut SEH_RESULTS).cast::<u32>().add(index), value) }
}

/// Zero the buffer with volatile stores — never a `memset`.
fn clear_results() {
    for index in 0..RESULTS_WORDS {
        // SAFETY: inside the buffer.
        unsafe { set_word(index, 0) };
    }
}

/// `FS:[0]` as this thread holds it.
#[inline(always)]
fn fs0() -> u32 {
    let value: u32;
    // SAFETY: a segment-relative read of this thread's own TIB.
    unsafe {
        asm!("mov {}, fs:[0]", out(reg) value, options(nostack, readonly, preserves_flags));
    }
    value
}

/// A `u32` at `base + offset`.
#[inline(always)]
unsafe fn at(base: *const u32, offset: usize) -> u32 {
    // SAFETY: the caller's offset is inside the record.
    unsafe { read_volatile(base.cast::<u8>().add(offset).cast::<u32>()) }
}

#[inline(always)]
unsafe fn set_at(base: *mut u32, offset: usize, value: u32) {
    // SAFETY: the caller's offset is inside the record.
    unsafe { write_volatile(base.cast::<u8>().add(offset).cast::<u32>(), value) }
}

/// Append one entry for a handler invocation and hand back its index; the
/// ninth and later invocations are counted but not recorded.
unsafe fn record_entry(
    tag: u32,
    record: *const ExceptionRecord,
    frame: *const Registration,
    context: *const u32,
) -> Option<usize> {
    // SAFETY: the pointers are the dispatcher's own arguments, live for the
    // handler's duration; the offsets were measured on this very process.
    unsafe {
        let count = word(R_COUNT) as usize;
        set_word(R_COUNT, count as u32 + 1);
        if count >= MAX_ENTRIES {
            return None;
        }
        let entry = FIRST_ENTRY + count * ENTRY_WORDS;
        set_word(entry + E_TAG, tag);
        set_word(entry + E_CODE, (*record).code);
        set_word(entry + E_FLAGS, (*record).flags);
        set_word(entry + E_ADDRESS, (*record).address);
        set_word(entry + E_NUMBER_PARAMETERS, (*record).number_parameters);
        set_word(entry + E_INFORMATION_0, (*record).information[0]);
        set_word(entry + E_INFORMATION_1, (*record).information[1]);
        set_word(entry + E_CONTEXT_FLAGS, at(context, off_context_flags()));
        set_word(entry + E_EIP, at(context, off_eip()));
        set_word(entry + E_ESP, at(context, off_esp()));
        set_word(entry + E_EAX, at(context, off_eax()));
        set_word(entry + E_ESTABLISHER, frame as u32);
        set_word(
            entry + E_NEXT,
            if frame.is_null() {
                0
            } else {
                (*frame).next as u32
            },
        );
        set_word(
            entry + E_CHAINED_CODE,
            if (*record).record.is_null() {
                0
            } else {
                (*(*record).record).code
            },
        );
        set_word(entry + E_FS0, fs0());
        Some(entry)
    }
}

unsafe fn answer(entry: Option<usize>, disposition: u32) -> u32 {
    if let Some(entry) = entry {
        // SAFETY: an index `record_entry` handed back.
        unsafe { set_word(entry + E_DISPOSITION, disposition) };
    }
    disposition
}

// ---------------------------------------------------------------------------
// The context layout, measured
// ---------------------------------------------------------------------------

/// Sentinels the probe loads before calling `RtlCaptureContext`, chosen so
/// that no two share a value and none is a plausible address, flag word or
/// selector.
const S_EAX: u32 = 0xA0A0_0A0A;
const S_EBX: u32 = 0xB1B1_1B1B;
const S_ECX: u32 = 0xC2C2_2C2C;
const S_EDX: u32 = 0xD3D3_3D3D;
const S_ESI: u32 = 0x5454_4545;
const S_EDI: u32 = 0x6565_5656;
const S_EBP: u32 = 0xB5B5_5B5B;
const S_EIP: u32 = 0xE1E1_1E1E;
/// What the buffer holds before the capture, so an unwritten slot is
/// visible.
const UNWRITTEN: u32 = 0xEEEE_EEEE;

/// The probe's findings, printed for the parent.
struct ContextLayout {
    context_flags: usize,
    eax: usize,
    ebx: usize,
    ecx: usize,
    edx: usize,
    esi: usize,
    edi: usize,
    ebp: usize,
    esp: usize,
    eip: usize,
    /// `ContextFlags` as the host's `RtlCaptureContext` wrote it.
    captured_flags: u32,
    /// One past the last word the capture wrote.
    written_end: usize,
}

/// Fill the registers with sentinels and a fake frame — `RtlCaptureContext`
/// on x86 takes `Eip`, `Ebp` and `Esp` from the caller's `ebp` frame — call
/// the host's own capture, and search the record for each.
fn probe_context_layout() -> ContextLayout {
    let mut buffer = [UNWRITTEN; 256];
    let esp_expected: u32;
    // SAFETY: the registers are set and restored inside the block; the fake
    // frame is two pushes that are popped; the capture writes 716 bytes into
    // a 1024-byte buffer. The two addresses go onto the stack first, because
    // the sentinels overwrite every register they could have been passed in.
    unsafe {
        asm!(
            "push ebp",
            "push ebx",
            "push esi",
            "push edi",
            "push {capture}",
            "push {buffer}",
            "push {s_eip}",
            "push {s_ebp}",
            "mov ebp, esp",
            "push dword ptr [esp + 8]",
            "mov eax, {s_eax}",
            "mov ebx, {s_ebx}",
            "mov ecx, {s_ecx}",
            "mov edx, {s_edx}",
            "mov esi, {s_esi}",
            "mov edi, {s_edi}",
            "call dword ptr [esp + 16]",
            "lea edx, [esp + 8]",
            "add esp, 16",
            "pop edi",
            "pop esi",
            "pop ebx",
            "pop ebp",
            s_eip = const S_EIP,
            s_ebp = const S_EBP,
            s_eax = const S_EAX,
            s_ebx = const S_EBX,
            s_ecx = const S_ECX,
            s_edx = const S_EDX,
            s_esi = const S_ESI,
            s_edi = const S_EDI,
            buffer = in(reg) buffer.as_mut_ptr(),
            capture = in(reg) RtlCaptureContext as *const () as usize as u32,
            out("eax") _,
            out("ecx") _,
            out("edx") esp_expected,
        );
    }
    let find = |value: u32| -> usize {
        let hits: Vec<usize> = buffer
            .iter()
            .enumerate()
            .filter(|&(_, &word)| word == value)
            .map(|(index, _)| index * 4)
            .collect();
        assert!(
            hits.len() == 1,
            "the sentinel {value:#x} occurs {} times in the captured record, so its slot cannot be named",
            hits.len()
        );
        hits[0]
    };
    let written_end = buffer
        .iter()
        .rposition(|&word| word != UNWRITTEN)
        .map_or(0, |index| (index + 1) * 4);
    // `ContextFlags` is the first word; the capture writes it, and it is
    // whatever the host writes.
    ContextLayout {
        context_flags: 0,
        eax: find(S_EAX),
        ebx: find(S_EBX),
        ecx: find(S_ECX),
        edx: find(S_EDX),
        esi: find(S_ESI),
        edi: find(S_EDI),
        ebp: find(S_EBP),
        esp: find(esp_expected),
        eip: find(S_EIP),
        captured_flags: buffer[0],
        written_end,
    }
}

// ---------------------------------------------------------------------------
// (a) one handler, an access violation, continued with the context fixed
// ---------------------------------------------------------------------------

unsafe extern "C" fn handler_av_continue(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 || (*record).code != STATUS_ACCESS_VIOLATION {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let entry = record_entry(TAG_AV_HANDLER, record, frame, context);
        // Point the store at a word that exists and let it run again.
        set_at(context, off_eax(), (&raw mut SEH_SCRATCH) as u32);
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_av_continue() -> u32 {
    clear_results();
    // SAFETY: the scratch word is written by the re-executed store.
    unsafe { write_volatile(&raw mut SEH_SCRATCH, 0) };
    let eax_after: u32;
    // SAFETY: the frame is pushed and popped inside the block; the store to
    // address zero faults and is re-executed against the scratch word once
    // the handler has redirected it.
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push {handler}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "xor eax, eax",
            "mov dword ptr [eax], eax",
            "mov edx, eax",
            "pop dword ptr fs:[0]",
            "add esp, 4",
            "pop edi",
            "pop esi",
            "pop ebx",
            handler = in(reg) handler_av_continue as *const () as usize as u32,
            out("eax") _,
            out("ecx") _,
            out("edx") eax_after,
        );
    }
    let scratch = (&raw const SEH_SCRATCH) as u32;
    // SAFETY: the word the re-executed store wrote.
    let stored = unsafe { read_volatile(&raw const SEH_SCRATCH) };
    let mut value = 0xA000_0000;
    if eax_after == scratch {
        value |= 0x1;
    }
    if stored == scratch {
        value |= 0x10;
    }
    // SAFETY: header slot.
    unsafe { set_word(R_EXTRA0, value) };
    value
}

// ---------------------------------------------------------------------------
// (b) two handlers: the inner declines, the outer continues
// ---------------------------------------------------------------------------

unsafe extern "C" fn handler_inner_declines(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let entry = record_entry(TAG_INNER, record, frame, context);
        answer(entry, EXCEPTION_CONTINUE_SEARCH)
    }
}

unsafe extern "C" fn handler_outer_continues(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 || (*record).code != STATUS_ACCESS_VIOLATION {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let entry = record_entry(TAG_OUTER, record, frame, context);
        set_at(context, off_eax(), (&raw mut SEH_SCRATCH) as u32);
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_two_handlers() -> u32 {
    clear_results();
    // SAFETY: the scratch word is written by the re-executed store.
    unsafe { write_volatile(&raw mut SEH_SCRATCH, 0) };
    let eax_after: u32;
    // SAFETY: two frames pushed and popped inside the block.
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push {outer}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "push {inner}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "xor eax, eax",
            "mov dword ptr [eax], eax",
            "mov edx, eax",
            "pop dword ptr fs:[0]",
            "add esp, 4",
            "pop dword ptr fs:[0]",
            "add esp, 4",
            "pop edi",
            "pop esi",
            "pop ebx",
            outer = in(reg) handler_outer_continues as *const () as usize as u32,
            inner = in(reg) handler_inner_declines as *const () as usize as u32,
            out("eax") _,
            out("ecx") _,
            out("edx") eax_after,
        );
    }
    let scratch = (&raw const SEH_SCRATCH) as u32;
    let mut value = 0xB000_0000;
    if eax_after == scratch {
        value |= 0x1;
    }
    // SAFETY: header slot.
    unsafe { set_word(R_EXTRA0, value) };
    value
}

// ---------------------------------------------------------------------------
// (c) int 3, continued past by moving Eip
// ---------------------------------------------------------------------------

/// The frame case (c) pushes: the registration record, then the address to
/// resume at.
#[repr(C)]
struct Int3Frame {
    registration: Registration,
    resume: u32,
}

unsafe extern "C" fn handler_int3(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments; the frame is an `Int3Frame`.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 || (*record).code != STATUS_BREAKPOINT {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let entry = record_entry(TAG_INT3_HANDLER, record, frame, context);
        let resume = read_volatile(&raw const (*frame.cast::<Int3Frame>()).resume);
        set_at(context, off_eip(), resume);
        set_at(context, off_eax(), 0x5EED_0003);
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_int3() -> u32 {
    clear_results();
    let eax_after: u32;
    // SAFETY: the frame is pushed and popped inside the block; the handler
    // resumes at label 2 with `eax` set.
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "lea eax, [2f]",
            "push eax",
            "push {handler}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "xor eax, eax",
            "int3",
            "mov eax, 0xBAD00003",
            "2:",
            "mov edx, eax",
            "pop dword ptr fs:[0]",
            "add esp, 8",
            "pop edi",
            "pop esi",
            "pop ebx",
            handler = in(reg) handler_int3 as *const () as usize as u32,
            out("eax") _,
            out("ecx") _,
            out("edx") eax_after,
        );
    }
    // SAFETY: header slot.
    unsafe { set_word(R_EXTRA0, eax_after) };
    eax_after
}

// ---------------------------------------------------------------------------
// (q) a pending x87 exception, continued with an edited x87 state
// ---------------------------------------------------------------------------

/// One word for a run of words, so a whole x87 image fits a header slot.
unsafe fn digest(base: *const u32, words: core::ops::Range<usize>, mask: u32) -> u32 {
    let mut hash = 0x811C_9DC5u32;
    let mut index = words.start;
    while index < words.end {
        // SAFETY: the caller's range is inside the image.
        let value = unsafe { read_volatile(base.add(index)) } & mask;
        hash = (hash ^ value).wrapping_mul(0x0100_0193);
        index += 1;
    }
    hash
}

unsafe extern "C" fn handler_x87(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments; the offsets are `winnt.h`'s.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 || word(R_COUNT) != 0 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let entry = record_entry(TAG_X87_HANDLER, record, frame, context);
        // FIP, FDP, FOP and the selectors are left out on both images.
        let float_save = context.byte_add(0x1c);
        let extended = context.byte_add(0xcc);
        set_word(
            R_EXTRA0,
            digest(float_save, 0..3, !0) ^ digest(float_save, 7..28, !0).rotate_left(1),
        );
        set_word(
            R_EXTRA1,
            digest(extended, 0..1, !0)
                ^ digest(extended, 1..2, 0xFF).rotate_left(1)
                ^ digest(extended, 8..40, !0).rotate_left(2),
        );
        // The image that counts: FCW 0x27f, FSW with TOP 5, three registers
        // in use, ST0 = 3.0. `FloatSave` says otherwise and is ignored.
        set_at(context, 0xcc, 0x2800_027F);
        set_at(context, 0xcc + 4, 0xE0);
        set_at(context, 0xcc + 32, 0);
        set_at(context, 0xcc + 36, 0xC000_0000);
        set_at(context, 0xcc + 40, 0x4000);
        set_at(context, 0x1c, 0x37F);
        set_at(context, 0x1c + 4, 0);
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_x87() -> u32 {
    clear_results();
    let mut saved = [0u32; 27];
    let control = 0x37Bu16;
    // SAFETY: the frame is pushed and popped inside the block; the handler
    // resumes on the waiting instruction with nothing pending, and `fnsave`
    // leaves the x87 state as `fninit` does.
    unsafe {
        asm!(
            "fninit",
            "fldcw word ptr [ecx]",
            "push eax",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "fld1",
            "fldz",
            "fdivp st(1), st",
            "xor eax, eax",
            "fwait",
            "fnsave [edx]",
            "pop dword ptr fs:[0]",
            "add esp, 4",
            inout("ecx") &raw const control => _,
            inout("edx") saved.as_mut_ptr() => _,
            inout("eax") handler_x87 as *const () as usize as u32 => _,
            clobber_abi("C"),
        );
        // What the thread continued with: FCW, FSW, the tags, the registers.
        digest(saved.as_ptr(), 0..3, 0xFFFF) ^ digest(saved.as_ptr(), 7..27, !0).rotate_left(1)
    }
}

// ---------------------------------------------------------------------------
// (d) RaiseException with a private code, continued with Eax set
// ---------------------------------------------------------------------------

static RAISE_ARGUMENTS: [u32; 2] = [0x1234, 0x5678];

unsafe extern "C" fn handler_raise(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 || (*record).code != PRIVATE_CODE {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let entry = record_entry(TAG_RAISE_HANDLER, record, frame, context);
        set_at(context, off_eax(), 0x5EED_0004);
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_raise_exception() -> u32 {
    clear_results();
    let eax_after: u32;
    // SAFETY: the frame is pushed and popped inside the block;
    // `RaiseException` is `__stdcall` and pops its four arguments.
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push {handler}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "push {arguments}",
            "push 2",
            "push 0",
            "push {code}",
            "call {raise}",
            "mov edx, eax",
            "pop dword ptr fs:[0]",
            "add esp, 4",
            "pop edi",
            "pop esi",
            "pop ebx",
            handler = in(reg) handler_raise as *const () as usize as u32,
            arguments = in(reg) RAISE_ARGUMENTS.as_ptr(),
            code = const PRIVATE_CODE,
            raise = in(reg) RaiseException as *const () as usize as u32,
            out("eax") _,
            out("ecx") _,
            out("edx") eax_after,
        );
    }
    // SAFETY: header slot.
    unsafe { set_word(R_EXTRA0, eax_after) };
    eax_after
}

// ---------------------------------------------------------------------------
// (e) two frames; the outer handler unwinds to its own frame with RtlUnwind
//     and transfers to a landing pad itself — the __except shape with no CRT
// ---------------------------------------------------------------------------

/// The outer frame of case (e): the registration record, the landing pad,
/// and the `ebp` to restore there.
#[repr(C)]
struct UnwindFrame {
    registration: Registration,
    landing: u32,
    saved_ebp: u32,
}

unsafe extern "C" fn handler_unwind_inner(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments.
    unsafe {
        let tag = if (*record).flags & EXCEPTION_UNWINDING != 0 {
            TAG_UNWIND_INNER
        } else {
            TAG_INNER
        };
        let entry = record_entry(tag, record, frame, context);
        answer(entry, EXCEPTION_CONTINUE_SEARCH)
    }
}

/// `RtlUnwind(frame, landing, record_or_null, value)` from inside a handler
/// whose frame is an [`UnwindFrame`], then the transfer the CRT's
/// `_except_handler4` makes after its global unwind: the frame's `esp` and
/// `ebp`, and a jump to the landing pad — with `eax = 0xE5E5` so the case
/// can see it landed. Records `eax` after the call (`R_EXTRA1`), `esp`
/// after the call (`R_EXTRA3`, what the unwind context's `Esp` must have
/// been), and an `after RtlUnwind` entry over `entry_record`.
///
/// `ebx`, `esi` and `edi` are saved around the call the way the CRT's
/// `_global_unwind2` saves them: **measured 2026-09-18**, the host's
/// `RtlUnwind` comes back through `NtContinue` with the callee-saved
/// registers as its own code left them, and the first draft of this
/// handler — which kept `record` in one of them — read a NULL record
/// afterwards and faulted. `TargetIp` is passed and — measured rather than
/// assumed — ignored by the host, which returns here.
unsafe fn unwind_and_land(
    entry_record: *mut ExceptionRecord,
    passed_record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    value: u32,
) -> ! {
    // SAFETY: the dispatcher's arguments; the frame is an `UnwindFrame`.
    unsafe {
        let landing = read_volatile(&raw const (*frame.cast::<UnwindFrame>()).landing);
        let eax_after: u32;
        let esp_after: u32;
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push {value}",
            "push {record}",
            "push {ip}",
            "push {frame}",
            "call {unwind}",
            "mov edx, esp",
            "pop edi",
            "pop esi",
            "pop ebx",
            value = in(reg) value,
            record = in(reg) passed_record,
            ip = in(reg) landing,
            frame = in(reg) frame,
            unwind = in(reg) RtlUnwind as *const () as usize as u32,
            out("eax") eax_after,
            lateout("ecx") _,
            lateout("edx") esp_after,
        );
        set_word(R_EXTRA1, eax_after);
        set_word(R_EXTRA3, esp_after);
        let after = record_entry(TAG_AFTER_UNWIND, entry_record, frame, context);
        answer(after, 0xAAAA);
        asm!(
            "mov esp, {frame}",
            "mov ebp, dword ptr [esp + 12]",
            "mov eax, 0xE5E5",
            "jmp dword ptr [esp + 8]",
            frame = in(reg) frame,
            options(noreturn),
        );
    }
}

/// (e): the outer handler unwinds with the dispatcher's own record.
unsafe extern "C" fn handler_unwind_outer(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments; the frame is an `UnwindFrame`.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 || (*record).code != STATUS_ACCESS_VIOLATION {
            let entry = record_entry(TAG_OUTER, record, frame, context);
            return answer(entry, EXCEPTION_CONTINUE_SEARCH);
        }
        let entry = record_entry(TAG_OUTER, record, frame, context);
        answer(entry, 0xAAAA);
        unwind_and_land(record, record, frame, context, 0x77)
    }
}

/// (h): the outer handler unwinds the way the CRT's `_EH4_GlobalUnwind2`
/// does — `RtlUnwind(frame, label, NULL, 0)` — so the inner handler sees
/// the `STATUS_UNWIND` record the host builds.
unsafe extern "C" fn handler_unwind_outer_null(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments; the frame is an `UnwindFrame`.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 || (*record).code != STATUS_ACCESS_VIOLATION {
            let entry = record_entry(TAG_OUTER, record, frame, context);
            return answer(entry, EXCEPTION_CONTINUE_SEARCH);
        }
        let entry = record_entry(TAG_OUTER, record, frame, context);
        answer(entry, 0xAAAA);
        unwind_and_land(record, core::ptr::null_mut(), frame, context, 0)
    }
}

/// (g): a `RaiseException(.., EXCEPTION_NONCONTINUABLE, ..)` continued by
/// this handler; the host answers with a second record,
/// `STATUS_NONCONTINUABLE_EXCEPTION`, to the same chain, which this
/// handler records and gets out of by unwinding to its own frame.
unsafe extern "C" fn handler_noncontinuable(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments; the frame is an `UnwindFrame`.
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 {
            let entry = record_entry(TAG_OUTER, record, frame, context);
            return answer(entry, EXCEPTION_CONTINUE_SEARCH);
        }
        if (*record).code == PRIVATE_CODE_NONCONTINUABLE {
            let entry = record_entry(TAG_NONCONTINUABLE_FIRST, record, frame, context);
            return answer(entry, EXCEPTION_CONTINUE_EXECUTION);
        }
        let entry = record_entry(TAG_NONCONTINUABLE_SECOND, record, frame, context);
        answer(entry, 0xAAAA);
        unwind_and_land(record, core::ptr::null_mut(), frame, context, 0)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_rtl_unwind() -> u32 {
    clear_results();
    let landed: u32;
    let fs0_mismatch: u32;
    // SAFETY: two frames pushed inside the block; the outer handler unwinds
    // the inner and jumps to label 2 with `esp` at the outer frame, where
    // both are popped. Label 3 is the fall-through for a continue nothing
    // should make.
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push ebp",
            "lea eax, [2f]",
            "push eax",
            "push {outer}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "push {inner}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "xor eax, eax",
            "mov dword ptr [eax], eax",
            "mov eax, 0xBAD00005",
            "pop dword ptr fs:[0]",
            "add esp, 4",
            "mov edx, 0xFFFFFFFF",
            "jmp 3f",
            "2:",
            "mov edx, dword ptr fs:[0]",
            "xor edx, esp",
            "3:",
            "pop dword ptr fs:[0]",
            "add esp, 8",
            "pop ebp",
            "pop edi",
            "pop esi",
            "pop ebx",
            outer = in(reg) handler_unwind_outer as *const () as usize as u32,
            inner = in(reg) handler_unwind_inner as *const () as usize as u32,
            out("eax") landed,
            out("ecx") _,
            out("edx") fs0_mismatch,
        );
    }
    // SAFETY: header slots.
    unsafe {
        set_word(R_EXTRA0, landed);
        set_word(R_EXTRA2, fs0_mismatch);
    }
    landed ^ (fs0_mismatch << 16)
}

static mut SEH_UNWIND_TARGET: u32 = 0;
unsafe extern "C" fn handler_unwinds_past_caller(record: *mut ExceptionRecord, frame: *mut Registration, context: *mut u32, _: *mut c_void) -> u32 {
    unsafe {
        let entry=record_entry(TAG_INNER,record,frame,context);
        if (*record).flags & EXCEPTION_UNWINDING != 0 {return answer(entry,EXCEPTION_CONTINUE_SEARCH);}
        answer(entry,0xAAAA);
        let target=read_volatile(&raw const SEH_UNWIND_TARGET) as *mut Registration;
        unwind_and_land(record,core::ptr::null_mut(),target,context,0x77)
    }
}
#[inline(never)]
unsafe extern "C" fn handler_calls_unwinding_try(record: *mut ExceptionRecord, frame: *mut Registration, context: *mut u32, _: *mut c_void) -> u32 {
    unsafe {
        let entry=record_entry(TAG_INNER,record,frame,context);
        if (*record).flags & EXCEPTION_UNWINDING != 0 {return answer(entry,EXCEPTION_CONTINUE_SEARCH);}
        write_volatile(&raw mut SEH_UNWIND_TARGET,(*frame).next as u32);
        asm!(
            "push {handler}","push dword ptr fs:[0]","mov dword ptr fs:[0],esp",
            "xor eax,eax","mov dword ptr [eax],eax",
            "pop dword ptr fs:[0]","add esp, 4",
            handler=in(reg) handler_unwinds_past_caller as *const () as usize as u32,
            out("eax") _,out("ecx") _,out("edx") _,
        );
        answer(entry,EXCEPTION_CONTINUE_SEARCH)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_unwind_past_executing_handler() -> u32 {
    clear_results();
    let landed: u32;
    let fs0_mismatch: u32;
    // SAFETY: two frames pushed inside the block; the outer handler unwinds
    // the inner and jumps to label 2 with `esp` at the outer frame, where
    // both are popped. Label 3 is the fall-through for a continue nothing
    // should make.
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push ebp",
            "lea eax, [2f]",
            "push eax",
            "push {outer}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "push {inner}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "xor eax, eax",
            "mov dword ptr [eax], eax",
            "mov eax, 0xBAD00005",
            "pop dword ptr fs:[0]",
            "add esp, 4",
            "mov edx, 0xFFFFFFFF",
            "jmp 3f",
            "2:",
            "mov edx, dword ptr fs:[0]",
            "xor edx, esp",
            "3:",
            "pop dword ptr fs:[0]",
            "add esp, 8",
            "pop ebp",
            "pop edi",
            "pop esi",
            "pop ebx",
            outer = in(reg) handler_unwind_outer as *const () as usize as u32,
            inner = in(reg) handler_calls_unwinding_try as *const () as usize as u32,
            out("eax") landed,
            out("ecx") _,
            out("edx") fs0_mismatch,
        );
    }
    // SAFETY: header slots.
    unsafe {
        set_word(R_EXTRA0, landed);
        set_word(R_EXTRA2, fs0_mismatch);
    }
    unsafe { called_try(); }
    0xD406
}

// ---------------------------------------------------------------------------
// (g) RaiseException with EXCEPTION_NONCONTINUABLE, continued by the handler
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_noncontinuable() -> u32 {
    clear_results();
    let landed: u32;
    let fs0_mismatch: u32;
    // SAFETY: one `UnwindFrame` pushed inside the block; the handler unwinds
    // to it and jumps to label 2 with `esp` at the frame. The raise is a
    // `__stdcall` call that never returns here — the handler lands instead;
    // label 3 is the fall-through for a return nothing should make.
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push ebp",
            "lea eax, [2f]",
            "push eax",
            "push {handler}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "push 0",
            "push 0",
            "push {noncontinuable}",
            "push {code}",
            "call {raise}",
            "mov eax, 0xBAD00007",
            "mov edx, 0xFFFFFFFF",
            "jmp 3f",
            "2:",
            "mov edx, dword ptr fs:[0]",
            "xor edx, esp",
            "3:",
            "pop dword ptr fs:[0]",
            "add esp, 8",
            "pop ebp",
            "pop edi",
            "pop esi",
            "pop ebx",
            handler = in(reg) handler_noncontinuable as *const () as usize as u32,
            raise = in(reg) RaiseException as *const () as usize as u32,
            noncontinuable = const EXCEPTION_NONCONTINUABLE,
            code = const PRIVATE_CODE_NONCONTINUABLE,
            out("eax") landed,
            out("ecx") _,
            out("edx") fs0_mismatch,
        );
    }
    // SAFETY: header slots.
    unsafe {
        set_word(R_EXTRA0, landed);
        set_word(R_EXTRA2, fs0_mismatch);
    }
    landed ^ (fs0_mismatch << 16)
}

// ---------------------------------------------------------------------------
// (h) case (e) with RtlUnwind(frame, label, NULL, 0)
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_rtl_unwind_null() -> u32 {
    clear_results();
    let landed: u32;
    let fs0_mismatch: u32;
    // SAFETY: as in (e).
    unsafe {
        asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push ebp",
            "lea eax, [2f]",
            "push eax",
            "push {outer}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "push {inner}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "xor eax, eax",
            "mov dword ptr [eax], eax",
            "mov eax, 0xBAD00008",
            "pop dword ptr fs:[0]",
            "add esp, 4",
            "mov edx, 0xFFFFFFFF",
            "jmp 3f",
            "2:",
            "mov edx, dword ptr fs:[0]",
            "xor edx, esp",
            "3:",
            "pop dword ptr fs:[0]",
            "add esp, 8",
            "pop ebp",
            "pop edi",
            "pop esi",
            "pop ebx",
            outer = in(reg) handler_unwind_outer_null as *const () as usize as u32,
            inner = in(reg) handler_unwind_inner as *const () as usize as u32,
            out("eax") landed,
            out("ecx") _,
            out("edx") fs0_mismatch,
        );
    }
    // SAFETY: header slots.
    unsafe {
        set_word(R_EXTRA0, landed);
        set_word(R_EXTRA2, fs0_mismatch);
    }
    landed ^ (fs0_mismatch << 16)
}

// ---------------------------------------------------------------------------
// (i) a registration record in .data, under a vectored handler
// ---------------------------------------------------------------------------

/// The record `FS:[0]` names in case (i): in the image, not on the stack.
#[unsafe(no_mangle)]
pub static mut SEH_OFF_STACK_RECORD: Registration = Registration {
    next: core::ptr::null_mut(),
    handler: 0,
};

/// The handler the off-stack record names: recorded if ever called (the
/// host is not expected to), and continuing past the store if it is.
unsafe extern "C" fn handler_off_stack(
    record: *mut ExceptionRecord,
    frame: *mut Registration,
    context: *mut u32,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments.
    unsafe {
        let entry = record_entry(TAG_OFF_STACK_HANDLER, record, frame, context);
        set_at(context, off_eax(), (&raw mut SEH_SCRATCH) as u32);
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}

/// The vectored handler of case (i): records the record as the first thing
/// the dispatcher shows anyone — its `ExceptionFlags` before the chain is
/// walked — prints the buffer at once, because the host is expected to end
/// the process when its walk meets the off-stack record, and declines.
unsafe extern "system" fn vectored_handler(pointers: *mut ExceptionPointers) -> i32 {
    // SAFETY: the host's `EXCEPTION_POINTERS`.
    unsafe {
        let record = (*pointers).record;
        let context = (*pointers).context;
        let entry = record_entry(TAG_VEH, record, core::ptr::null(), context);
        answer(entry, FILTER_CONTINUE_SEARCH as u32);
        if native_run() {
            print_results("i_veh");
            println!("i_veh_done");
        }
        FILTER_CONTINUE_SEARCH
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_off_stack_record() -> u32 {
    clear_results();
    // SAFETY: the record is linked at the head of the chain for the store
    // and unlinked after it — if anything continues past the store.
    unsafe {
        AddVectoredExceptionHandler(1, vectored_handler);
        write_volatile(
            &raw mut SEH_OFF_STACK_RECORD.handler,
            handler_off_stack as *const () as usize as u32,
        );
        let record = (&raw mut SEH_OFF_STACK_RECORD) as u32;
        asm!(
            "mov edx, dword ptr fs:[0]",
            "mov dword ptr [{record}], edx",
            "mov dword ptr fs:[0], {record}",
            "xor eax, eax",
            "mov dword ptr [eax], eax",
            "mov edx, dword ptr [{record}]",
            "mov dword ptr fs:[0], edx",
            record = in(reg) record,
            out("eax") _,
            out("edx") _,
        );
    }
    0x1000_0001
}

// ---------------------------------------------------------------------------
// (f) an access violation with no frame of its own
// ---------------------------------------------------------------------------

/// The top-level filter the native run installs before case (f): it records
/// the exception as a handler would, prints the buffer, points `Eax` at the
/// scratch word and continues, so the run goes on to case (i). Never
/// installed under the emulator, where the same fault is the run's
/// `Unhandled` error. If the host's walk in case (i) reached the CRT's
/// frame it would arrive here too, and record it.
unsafe extern "system" fn top_level_filter(pointers: *mut ExceptionPointers) -> i32 {
    // SAFETY: the host's `EXCEPTION_POINTERS`.
    unsafe {
        let record = (*pointers).record;
        let context = (*pointers).context;
        let entry = record_entry(TAG_TOP_LEVEL, record, core::ptr::null(), context);
        answer(entry, FILTER_CONTINUE_EXECUTION as u32);
        if native_run() {
            print_results("f_filter");
        }
        set_at(context, off_eax(), (&raw mut SEH_SCRATCH) as u32);
        FILTER_CONTINUE_EXECUTION
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_unhandled() -> u32 {
    clear_results();
    // SAFETY: the store faults; nothing in this function handles it.
    unsafe {
        asm!(
            "xor eax, eax",
            "mov dword ptr [eax], eax",
            out("eax") _,
        );
    }
    0xF000_0001
}

// A fault in a chain handler: measure redispatch and the protector's flag.
unsafe extern "C" fn handler_faults(
    record: *mut ExceptionRecord, frame: *mut Registration,
    context: *mut u32, _: *mut c_void,
) -> u32 {
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 { return EXCEPTION_CONTINUE_SEARCH; }
        let entry = record_entry(TAG_INNER, record, frame, context);
        // Bound a divergent redispatch so the host can report its actual order.
        if word(R_COUNT) > 1 { return answer(entry, EXCEPTION_CONTINUE_SEARCH); }
        asm!("xor eax, eax", "mov dword ptr [eax], eax", out("eax") _);
        answer(entry, EXCEPTION_CONTINUE_SEARCH)
    }
}
unsafe extern "system" fn nested_last(p: *mut ExceptionPointers) -> i32 {
    unsafe { record_entry(TAG_TOP_LEVEL, (*p).record, core::ptr::null_mut(), (*p).context); }
    if native_run() { print_results("j"); }
    FILTER_CONTINUE_SEARCH
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_nested_one() -> u32 {
    clear_results();
    unsafe {
        SetUnhandledExceptionFilter(Some(nested_last));
        asm!(
            "push {handler}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "xor eax, eax", "mov dword ptr [eax], eax",
            "pop dword ptr fs:[0]", "add esp, 4",
            handler = in(reg) handler_faults as *const () as usize as u32,
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
    0xBAD
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_nested_two() -> u32 {
    clear_results();
    unsafe {
        asm!(
            "push ebx", "push esi", "push edi",
            "push {outer}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "push {inner}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "xor eax, eax", "mov dword ptr [eax], eax",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop edi", "pop esi", "pop ebx",
            outer = in(reg) handler_outer_continues as *const () as usize as u32,
            inner = in(reg) handler_faults as *const () as usize as u32,
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
    0xBEEF
}

unsafe extern "C" fn handler_edits_information(record: *mut ExceptionRecord, frame: *mut Registration, context: *mut u32, _: *mut c_void) -> u32 {
    unsafe {
        let entry = record_entry(TAG_INNER, record, frame, context);
        write_volatile(&raw mut (*record).information[0], 0x1234_5678);
        answer(entry, EXCEPTION_CONTINUE_SEARCH)
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_record_edits() -> u32 {
    clear_results();
    unsafe {
        asm!(
            "push ebx", "push esi", "push edi",
            "push {outer}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "push {inner}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "xor eax, eax", "mov dword ptr [eax], eax",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop edi", "pop esi", "pop ebx",
            outer = in(reg) handler_outer_continues as *const () as usize as u32,
            inner = in(reg) handler_edits_information as *const () as usize as u32,
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
    0xD005
}

unsafe extern "C" fn handler_installed_by_handler(record: *mut ExceptionRecord, frame: *mut Registration, context: *mut u32, _: *mut c_void) -> u32 {
    unsafe {
        let entry = record_entry(TAG_AV_HANDLER, record, frame, context);
        set_at(context, off_eax(), (&raw mut SEH_SCRATCH) as u32);
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}

#[inline(never)]
unsafe extern "C" fn handler_calls_try(record: *mut ExceptionRecord, frame: *mut Registration, context: *mut u32, _: *mut c_void) -> u32 {
    unsafe {
        let entry = record_entry(TAG_INNER, record, frame, context);
        // A called function installs a registration below the host protector.
        called_try();
        set_at(context, off_eax(), (&raw mut SEH_SCRATCH) as u32);
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}

#[inline(never)]
unsafe extern "C" fn called_try() {
    unsafe {
        asm!(
            "push {handler}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "xor eax, eax", "mov dword ptr [eax], eax",
            "pop dword ptr fs:[0]", "add esp, 4",
            handler = in(reg) handler_installed_by_handler as *const () as usize as u32,
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_handler_calls_try() -> u32 {
    clear_results();
    unsafe {
        asm!(
            "push {handler}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "xor eax, eax", "mov dword ptr [eax], eax",
            "pop dword ptr fs:[0]", "add esp, 4",
            handler = in(reg) handler_calls_try as *const () as usize as u32,
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
    0xD004
}

unsafe extern "C" fn handler_outer_plain(record: *mut ExceptionRecord, frame: *mut Registration, context: *mut u32, _: *mut c_void) -> u32 {
    unsafe {
        if (*record).flags & EXCEPTION_UNWINDING != 0 { return EXCEPTION_CONTINUE_SEARCH; }
        let entry = record_entry(TAG_OUTER, record, frame, context);
        if (*record).code == STATUS_BREAKPOINT {
            set_at(context, off_eip(), at(context, off_eip()) + 1);
        } else {
            set_at(context, off_eax(), (&raw mut SEH_SCRATCH) as u32);
        }
        answer(entry, EXCEPTION_CONTINUE_EXECUTION)
    }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_plain_nested() -> u32 {
    clear_results();
    unsafe {
        asm!(
            "push ebx", "push esi", "push edi",
            "push {outer}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "push {inner}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "int3",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop edi", "pop esi", "pop ebx",
            outer = in(reg) handler_outer_plain as *const () as usize as u32,
            inner = in(reg) handler_faults as *const () as usize as u32,
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
    0xBEEF
}

// A searched registration can precede the executing handler while still
// sitting above the host's protector. Measure both registration orders.
unsafe extern "C" fn handler_searches_before_fault(record: *mut ExceptionRecord, frame: *mut Registration, context: *mut u32, _: *mut c_void) -> u32 {
    unsafe {
        let entry = record_entry(TAG_AV_HANDLER, record, frame, context);
        answer(entry, EXCEPTION_CONTINUE_SEARCH)
    }
}
unsafe extern "C" fn handler_faults_once(record: *mut ExceptionRecord, frame: *mut Registration, context: *mut u32, _: *mut c_void) -> u32 {
    unsafe {
        let entry = record_entry(TAG_INNER, record, frame, context);
        if word(R_EXTRA2) == 0 {
            set_word(R_EXTRA2, 1);
            asm!("xor eax, eax", "mov dword ptr [eax], eax", out("eax") _);
        }
        answer(entry, EXCEPTION_CONTINUE_SEARCH)
    }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_searched_below_active() -> u32 {
    clear_results();
    unsafe {
        asm!(
            "push ebx", "push esi", "push edi",
            "push {outer}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "push {middle}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "push {search}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "xor eax, eax", "mov dword ptr [eax], eax",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop edi", "pop esi", "pop ebx",
            outer = in(reg) handler_outer_continues as *const () as usize as u32,
            middle = in(reg) handler_faults_once as *const () as usize as u32,
            search = in(reg) handler_searches_before_fault as *const () as usize as u32,
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
    0xD407
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn seh_case_searched_above_active() -> u32 {
    clear_results();
    unsafe {
        asm!(
            "push ebx", "push esi", "push edi",
            "push {outer}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "push {search}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "push {middle}", "push dword ptr fs:[0]", "mov dword ptr fs:[0], esp",
            "xor eax, eax", "mov dword ptr [eax], eax",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop dword ptr fs:[0]", "add esp, 4",
            "pop edi", "pop esi", "pop ebx",
            outer = in(reg) handler_outer_continues as *const () as usize as u32,
            middle = in(reg) handler_faults_once as *const () as usize as u32,
            search = in(reg) handler_searches_before_fault as *const () as usize as u32,
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
    0xD407
}

// ---------------------------------------------------------------------------
// The native run
// ---------------------------------------------------------------------------

/// Print the buffer as one line of hex words.
fn print_results(case: &str) {
    let mut line = String::with_capacity(RESULTS_WORDS * 11);
    for index in 0..RESULTS_WORDS {
        // SAFETY: inside the buffer.
        let value = unsafe { word(index) };
        line.push_str(&format!(" {value:#x}"));
    }
    println!("{case}_results{line}");
}

fn report(name: &str, address: usize) {
    println!("{name}_rva {:#x}", address as u32 - image_base());
}

fn main() {
    println!("image_base {:#x}", image_base());
    report("results", (&raw const SEH_RESULTS) as usize);
    report("scratch", (&raw const SEH_SCRATCH) as usize);
    report("offsets", (&raw const SEH_CONTEXT_OFFSETS) as usize);
    report("case_a", seh_case_av_continue as *const () as usize);
    report("case_b", seh_case_two_handlers as *const () as usize);
    report("case_c", seh_case_int3 as *const () as usize);
    report("case_q", seh_case_x87 as *const () as usize);
    report("case_d", seh_case_raise_exception as *const () as usize);
    report("case_e", seh_case_rtl_unwind as *const () as usize);
    report("case_f", seh_case_unhandled as *const () as usize);
    report("case_g", seh_case_noncontinuable as *const () as usize);
    report("case_h", seh_case_rtl_unwind_null as *const () as usize);
    report("case_j", seh_case_nested_one as *const () as usize);
    report("case_k", seh_case_nested_two as *const () as usize);
    report("case_p", seh_case_plain_nested as *const () as usize);
    report("case_o", seh_case_searched_below_active as *const () as usize);
    report("case_o_above", seh_case_searched_above_active as *const () as usize);
    report("case_n", seh_case_unwind_past_executing_handler as *const () as usize);
    report("case_l", seh_case_handler_calls_try as *const () as usize);
    report("case_m", seh_case_record_edits as *const () as usize);
    report("case_i", seh_case_off_stack_record as *const () as usize);
    report("off_stack_record", (&raw const SEH_OFF_STACK_RECORD) as usize);
    // SAFETY: no dialog when case (i) ends the process.
    unsafe { SetErrorMode(SEM_QUIET) };
    // SAFETY: written once, before the cases.
    unsafe { write_volatile(&raw mut SEH_NATIVE_RUN, 1) };

    let layout = probe_context_layout();
    // SAFETY: written once, before any handler runs.
    unsafe {
        write_volatile(
            &raw mut SEH_CONTEXT_OFFSETS,
            [
                layout.context_flags as u32,
                layout.eax as u32,
                layout.eip as u32,
                layout.esp as u32,
            ],
        );
    }
    for (name, offset) in [
        ("context_flags", layout.context_flags),
        ("eax", layout.eax),
        ("ebx", layout.ebx),
        ("ecx", layout.ecx),
        ("edx", layout.edx),
        ("esi", layout.esi),
        ("edi", layout.edi),
        ("ebp", layout.ebp),
        ("esp", layout.esp),
        ("eip", layout.eip),
    ] {
        println!("ctx_off_{name} {offset:#x}");
    }
    println!("ctx_captured_flags {:#x}", layout.captured_flags);
    println!("ctx_written_end {:#x}", layout.written_end);
    println!("fs0_before {:#x}", fs0());

    if std::env::args().any(|arg| arg == "nested-one") {
        seh_case_nested_one();
        return;
    }
    let p = seh_case_plain_nested();
    print_results("p");
    println!("p_answer {p:#x}");
    let o = seh_case_searched_below_active();
    print_results("o");
    println!("o_answer {o:#x}");
    let o_above = seh_case_searched_above_active();
    print_results("o_above");
    println!("o_above_answer {o_above:#x}");
    let n = seh_case_unwind_past_executing_handler();
    print_results("n");
    println!("n_answer {n:#x}");
    let k = seh_case_nested_two();
    print_results("k");
    println!("k_answer {k:#x}");
    let l = seh_case_handler_calls_try();
    print_results("l");
    println!("l_answer {l:#x}");
    let m = seh_case_record_edits();
    print_results("m");
    println!("m_answer {m:#x}");

    let a = seh_case_av_continue();
    print_results("a");
    println!("a_answer {a:#x}");
    let b = seh_case_two_handlers();
    print_results("b");
    println!("b_answer {b:#x}");
    let c = seh_case_int3();
    print_results("c");
    println!("c_answer {c:#x}");
    let q = seh_case_x87();
    print_results("q");
    println!("q_answer {q:#x}");
    let d = seh_case_raise_exception();
    print_results("d");
    println!("d_answer {d:#x}");
    let e = seh_case_rtl_unwind();
    print_results("e");
    println!("e_answer {e:#x}");
    let g = seh_case_noncontinuable();
    print_results("g");
    println!("g_answer {g:#x}");
    let h = seh_case_rtl_unwind_null();
    print_results("h");
    println!("h_answer {h:#x}");

    // SAFETY: installing the filter for (f); it stays for (i).
    unsafe { SetUnhandledExceptionFilter(Some(top_level_filter)) };
    let f = seh_case_unhandled();
    print_results("f");
    println!("f_answer {f:#x}");
    println!("fs0_after {:#x}", fs0());

    // Last, because the host is expected to end the process here: the walk
    // meets a record off the stack. Whatever happens is printed before the
    // fault by the vectored handler; what follows is printed only if the
    // process survives.
    let i = seh_case_off_stack_record();
    print_results("i");
    println!("i_answer {i:#x}");
    println!("ready");
}
