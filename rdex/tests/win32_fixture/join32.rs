//! The 32-bit fixture for `rdex/tests/win32_join_oracle.rs`: one program that
//! is **both** the native reference and the image under test.
//!
//! # Why one program and not two
//!
//! The join this file exists for is "run a 32-bit function out of a PE file and
//! out of a minidump, and get the answer a real 32-bit Windows thread gets".
//! Three worlds have to agree:
//!
//! 1. this program, running natively as a WoW64 process on the host CPU;
//! 2. the same bytes loaded from the **PE file** by [`rdex::PeProcess`] and run
//!    under `remu64` in `Mode32`;
//! 3. the same bytes recovered from a **minidump of this very process** by
//!    `rdex::MinidumpLoader` and run the same way.
//!
//! The native run happens *here*: `main` calls each callee with `black_box`ed
//! arguments and prints the address it called and the answer it got. The parent
//! test reads those lines and requires the two emulated runs to reproduce them.
//! Nothing in the parent writes an expected number down — it could not, because
//! `join_loader_world` below depends on structures the parent does not build.
//!
//! # Why the excursion is not the reference here
//!
//! `win32_abi_oracle.rs` gets its 32-bit reference by leaving long mode inside
//! the 64-bit test process. That works for arithmetic and **cannot** work for
//! anything that reads `FS`: measured on this host, a native x64 thread's
//! `KGDT64_R3_CMTEB` (selector `0x53`) descriptor does not describe a readable
//! 32-bit TEB, and `mov eax, fs:[0x18]` inside the excursion takes an access
//! violation. A callee that reaches the TEB therefore needs a *real* 32-bit
//! thread as its reference, which is what this program is.
//!
//! # How the callees are written, and why
//!
//! - **Every callee is `#[inline(never)]` and `#[unsafe(no_mangle)]`**, so the
//!   native call is a real call and the address printed for it is the address
//!   the emulated runs enter at.
//! - **Every driver `black_box`es its arguments**, or LLVM folds the call away
//!   and the "native" answer is a compile-time constant.
//! - **Every answer mixes the arguments with distinct odd constants**, so a
//!   permutation is a different number.
//! - **Every world-check flips a distinct bit pattern in the answer** rather
//!   than returning a sentinel, so a disagreement says *which* structure was
//!   not there.
//! - **Nothing allocates, panics or formats inside a callee.** The emulated
//!   runs enter these functions directly with no CRT initialisation of their
//!   own, so anything needing it would be reading uninitialised memory.

#![allow(non_snake_case)]
#![allow(clippy::missing_safety_doc)]

use core::hint::black_box;
use std::ffi::c_void;

/// The machine-wide dump-writer mutex, shared by path with `dump_fixture`.
#[path = "../dump_fixture/writer_mutex.rs"]
mod writer_mutex;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    /// The one import a callee below calls. Chosen because `rdex`'s emulated
    /// environment registers it (`ShimAbi::stdcall(0)`), so the emulated runs
    /// reach a real handler through a real trampoline rather than an
    /// unimplemented-import failure.
    fn GetProcessHeap() -> Handle;
    /// The one x86 SEH export a callee below calls: the unwind pass over
    /// the `FS:[0]` chain (`rdex` shims it since hardening wave 5 task 6).
    fn RtlUnwind(
        target_frame: *mut c_void,
        target_ip: *mut c_void,
        record: *mut c_void,
        return_value: *mut c_void,
    );
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn Sleep(ms: u32);
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut u8;
    fn GetLastError() -> u32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
}

// The linker's own statement of where this image was linked to load. Used to
// turn every printed address into an RVA the parent can re-base, and — inside
// `join_loader_world` — to check `PEB.ImageBaseAddress` against the address the
// running image is *actually* at.
unsafe extern "C" {
    static __ImageBase: u8;
}

fn image_base() -> u32 {
    (&raw const __ImageBase) as u32
}

/// The argument values, deliberately large and asymmetric: values that fit in a
/// byte would agree with a marshaller that wrote the wrong width, and values
/// that repeat would agree with one that read the wrong slot.
static ARGUMENTS: [u32; 4] = [0x0123_4567, 0x89AB_CDEF, 0xFEDC_BA98, 0x7654_3210];

const K0: u32 = 0x9E37_79B1;
const K1: u32 = 0x85EB_CA77;
const K2: u32 = 0xC2B2_AE3D;
const K3: u32 = 0x27D4_EB2F;

/// The four arguments folded with four distinct odd constants and a per-callee
/// `salt`, so that a permutation of the arguments is a different number **and**
/// two callees given the same arguments are too. Without the salt every row
/// below would produce the same answer and a comparison that read the wrong
/// row would still pass.
fn mix4(salt: u32, a: u32, b: u32, c: u32, d: u32) -> u32 {
    salt ^ a.wrapping_mul(K0) ^ b.wrapping_mul(K1) ^ c.wrapping_mul(K2) ^ d.wrapping_mul(K3)
}

// ---------------------------------------------------------------------------
// 1. Arithmetic only. Reaches nothing the loader provides, and is here as the
//    control: if this row disagrees, the disagreement is about placement or
//    about the bytes, not about the world they run in.
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn join_arithmetic(a: u32, b: u32, c: u32, d: u32) -> u32 {
    mix4(0xA1A1_0001, a, b, c, d)
}

// ---------------------------------------------------------------------------
// 2. The TEB and the PEB — the structures a loader has to invent, reached the
//    way 32-bit code reaches them: through `FS`.
//
//    Every check is an *invariant*, never a value, because the three worlds
//    genuinely have different TEBs. What they must agree about is that
//    `NtTib.Self` points at itself, that both routes to the PEB give the same
//    non-zero pointer, that `PEB.ProcessHeap` is a handle, that
//    `PEB.ImageBaseAddress` is where this image really is, and that
//    `NtTib.ExceptionList` holds something a `__try` prologue could chain onto.
// ---------------------------------------------------------------------------

/// Read a `u32` from this thread's TEB at `offset`, through `FS`.
///
/// A helper rather than four `asm!` blocks: the offset is an immediate in the
/// instruction, so it has to be a constant, which is what `const OFFSET` gives.
#[inline(always)]
fn fs_u32<const OFFSET: u32>() -> u32 {
    let value: u32;
    // SAFETY: a segment-relative read of this thread's own TEB. On 32-bit
    // Windows FS *is* the TEB and every offset used below is inside the first
    // 0x40 bytes of it, which is mapped for the life of the thread.
    unsafe {
        core::arch::asm!(
            "mov {}, fs:[{}]",
            out(reg) value,
            const OFFSET,
            options(nostack, readonly, preserves_flags),
        );
    }
    value
}

/// A `u32` at a flat guest address, read unaligned so no assumption about the
/// pointer travels with it.
///
/// # Safety
/// `address` must be a mapped, readable four bytes.
#[inline(always)]
unsafe fn peek(address: u32) -> u32 {
    // SAFETY: the caller's.
    unsafe { core::ptr::read_unaligned(address as usize as *const u32) }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn join_loader_world(a: u32, b: u32, c: u32, d: u32) -> u32 {
    let teb = fs_u32::<0x18>();
    let peb_via_fs = fs_u32::<0x30>();
    let exception_chain = fs_u32::<0x00>();

    let mut answer = mix4(0xB2B2_0002, a, b, c, d);

    // `NtTib.Self` reached twice: once through the segment, once through the
    // pointer it produced. A TEB whose self-pointer is not itself is a TEB the
    // loader mapped but did not fill in.
    if teb == 0 {
        return answer ^ 0x1111_1111;
    }
    // SAFETY: `teb` is this thread's TEB and both offsets are inside its first
    // page.
    let teb_self = unsafe { peek(teb + 0x18) };
    // SAFETY: as above.
    let peb_via_teb = unsafe { peek(teb + 0x30) };
    if teb_self != teb {
        answer ^= 0x1111_1111;
    }
    if peb_via_fs == 0 || peb_via_fs != peb_via_teb {
        answer ^= 0x2222_2222;
        return answer;
    }
    // SAFETY: `peb_via_teb` is the PEB this thread's TEB names, and both
    // offsets are inside its first page.
    let image = unsafe { peek(peb_via_teb + 0x08) };
    // SAFETY: as above.
    let heap = unsafe { peek(peb_via_teb + 0x18) };
    if heap == 0 {
        answer ^= 0x4444_4444;
    }
    // `PEB.ImageBaseAddress` against where this image *is*, which is what the
    // linker's `__ImageBase` becomes once relocations have been applied. A
    // loader that published the image's preferred base here instead of the one
    // it mapped at flips this bit.
    if image != image_base() {
        answer ^= 0x0F0F_0F0F;
    }
    // `NtTib.ExceptionList`: a 32-bit `__try` prologue chains onto this with no
    // exception involved, so a zero here is a world a `__try` would corrupt.
    if exception_chain == 0 {
        answer ^= 0x8888_8888;
    }
    answer
}

// ---------------------------------------------------------------------------
// 3. An import, called through this image's own import address table.
//
//    The answer folds in only *whether* the call produced a handle, because the
//    three worlds hand out different heaps. What has to be the same is that the
//    indirect call through the IAT slot reached something that returned one and
//    left the stack where a `__stdcall` callee leaves it.
// ---------------------------------------------------------------------------

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn join_calls_import(a: u32, b: u32, c: u32, d: u32) -> u32 {
    // SAFETY: a zero-argument Win32 call.
    let heap = unsafe { GetProcessHeap() } as u32;
    let mut answer = mix4(0xC3C3_0003, a, b, c, d);
    if heap == 0 {
        answer ^= 0x3333_3333;
    }
    answer
}

// ---------------------------------------------------------------------------
// 4. A fault under a handler the callee links at `FS:[0]` — the `__try`
//    shape, with the transfer the CRT's `_except_handler4` makes: the handler
//    unwinds to its own frame with `RtlUnwind(frame, label, NULL, 0)` and
//    jumps to the landing pad with the frame's `esp` and `ebp`.
//
//    What this crosses that nothing else in the file does (hardening wave 5
//    task 6, review H1): the dispatcher bounds every chain record by the
//    thread's stack, and out of a **dump** the TEB is the dumped thread's
//    real one, naming the dumped stack, while the record this callee pushes
//    lands on the executor's own stack band. The first draft accepted the
//    TEB's range alone when it was set and refused every record a dumped
//    process pushed; both cells run this row, and the dump cell is the one
//    that would have been red.
//
//    No `CONTEXT` offset is stated here: the handler continues by unwinding
//    and landing, which needs only the frame it was handed.
// ---------------------------------------------------------------------------

/// `EXCEPTION_REGISTRATION_RECORD` with the two words the landing needs.
#[repr(C)]
struct SehFrame {
    next: u32,
    handler: u32,
    landing: u32,
    saved_ebp: u32,
}

/// `EXCEPTION_DISPOSITION handler(record, frame, context, dc)`, `__cdecl`.
/// On the dispatch pass of the access violation: unwind to the frame and
/// land; on anything else (the unwind pass, another code): decline.
unsafe extern "C" fn join_seh_handler(
    record: *const u32,
    frame: *mut SehFrame,
    _context: *mut c_void,
    _dispatcher: *mut c_void,
) -> u32 {
    // SAFETY: the dispatcher's arguments — `record` is an `EXCEPTION_RECORD`
    // whose first two words are the code and the flags.
    unsafe {
        let code = core::ptr::read_volatile(record);
        let flags = core::ptr::read_volatile(record.add(1));
        if flags & 0x2 != 0 || code != 0xC000_0005 {
            return 1; // ExceptionContinueSearch
        }
        // `ebx`, `esi`, `edi` saved around the call as the CRT's
        // `_global_unwind2` saves them: the host's `RtlUnwind` comes back
        // through `NtContinue` with them as its own code left them
        // (measured in `seh32_host_oracle.rs`).
        core::arch::asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push 0",
            "push 0",
            "push 0",
            "push {frame}",
            "call {unwind}",
            "pop edi",
            "pop esi",
            "pop ebx",
            frame = in(reg) frame,
            unwind = in(reg) RtlUnwind as *const () as usize as u32,
            out("eax") _,
            lateout("ecx") _,
            lateout("edx") _,
        );
        core::arch::asm!(
            "mov esp, {frame}",
            "mov ebp, dword ptr [esp + 12]",
            "mov eax, 0x5E4D",
            "jmp dword ptr [esp + 8]",
            frame = in(reg) frame,
            options(noreturn),
        );
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "stdcall" fn join_seh_unwind(a: u32, b: u32, c: u32, d: u32) -> u32 {
    let landed: u32;
    let fs0_mismatch: u32;
    // SAFETY: the frame is pushed inside the block and popped at the landing
    // pad (label 2), where the handler arrives with `esp` at the frame; the
    // store to address zero faults under it. Label 3 is the fall-through for
    // a continue nothing should make.
    unsafe {
        core::arch::asm!(
            "push ebx",
            "push esi",
            "push edi",
            "push ebp",
            "lea eax, [2f]",
            "push eax",
            "push {handler}",
            "push dword ptr fs:[0]",
            "mov dword ptr fs:[0], esp",
            "xor eax, eax",
            "mov dword ptr [eax], eax",
            "mov eax, 0xBAD0",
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
            handler = in(reg) join_seh_handler as *const () as usize as u32,
            out("eax") landed,
            out("ecx") _,
            out("edx") fs0_mismatch,
        );
    }
    let mut answer = mix4(0xD4D4_0004, a, b, c, d);
    if landed != 0x5E4D {
        answer ^= 0x5555_5555;
    }
    if fs0_mismatch != 0 {
        answer ^= 0x6666_6666;
    }
    answer
}

// ---------------------------------------------------------------------------
// The native run, and the dump writer.
// ---------------------------------------------------------------------------

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Print one callee's address as an RVA and the answer a real call produced.
fn report(name: &str, address: usize, answer: u32) {
    println!("{name}_rva {:#x}", address as u32 - image_base());
    println!("{name}_va {:#x}", address as u32);
    println!("{name}_answer {answer:#x}");
}

fn measure() {
    println!("pid {}", unsafe { GetCurrentProcessId() });
    println!("tid {}", unsafe { GetCurrentThreadId() });
    println!("image_base {:#x}", image_base());
    // The module handle Windows reports for the running image, which must be
    // the same number the linker's `__ImageBase` became.
    println!("module_handle {:#x}", unsafe {
        GetModuleHandleW(core::ptr::null()) as u32
    });
    for (index, value) in ARGUMENTS.iter().enumerate() {
        println!("argument{index} {value:#x}");
    }

    let [a, b, c, d] = ARGUMENTS;
    report(
        "arithmetic",
        join_arithmetic as *const () as usize,
        join_arithmetic(
            black_box(a),
            black_box(b),
            black_box(c),
            black_box(d),
        ),
    );
    report(
        "loader_world",
        join_loader_world as *const () as usize,
        join_loader_world(
            black_box(a),
            black_box(b),
            black_box(c),
            black_box(d),
        ),
    );
    report(
        "calls_import",
        join_calls_import as *const () as usize,
        join_calls_import(
            black_box(a),
            black_box(b),
            black_box(c),
            black_box(d),
        ),
    );
    report(
        "seh_unwind",
        join_seh_unwind as *const () as usize,
        join_seh_unwind(
            black_box(a),
            black_box(b),
            black_box(c),
            black_box(d),
        ),
    );
}

type MiniDumpWriteDumpFn = extern "system" fn(
    Handle,
    u32,
    Handle,
    u32,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> i32;

/// Write a minidump of `pid` with **this** process's `dbghelp` — which, because
/// this program is 32-bit, is the one under `SysWOW64`. That is what makes the
/// dump a 32-bit view of a WoW64 process rather than the 64-bit one, which
/// `MinidumpLoader` refuses by name.
fn dump(pid: u32, path: &str, dump_type: u32) {
    // One writer on the machine at a time, and a bounded wait that fails by
    // name: the same mutex every `dump_fixture` writer takes (wave 6 task G1).
    let _one_writer = match writer_mutex::take(writer_mutex::NAME, writer_mutex::TIMEOUT) {
        Ok((guard, _)) => guard,
        Err(message) => panic!("{message}"),
    };
    // SAFETY: host calls. Every handle is checked and closed.
    unsafe {
        let process = OpenProcess(0x001F_0FFF, 0, pid);
        assert!(!process.is_null(), "OpenProcess({pid}) {}", GetLastError());

        let dbghelp = LoadLibraryW(wide("dbghelp.dll").as_ptr());
        assert!(!dbghelp.is_null(), "no dbghelp");
        let entry = GetProcAddress(dbghelp, c"MiniDumpWriteDump".as_ptr().cast());
        assert!(!entry.is_null(), "dbghelp has no MiniDumpWriteDump");
        let write: MiniDumpWriteDumpFn = std::mem::transmute(entry);

        let file = CreateFileW(
            wide(path).as_ptr(),
            0x4000_0000,
            0,
            std::ptr::null_mut(),
            2,
            0x80,
            std::ptr::null_mut(),
        );
        assert_ne!(file as isize, -1, "CreateFileW({path}) {}", GetLastError());

        let ok = write(
            process,
            pid,
            file,
            dump_type,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        let error = GetLastError();
        CloseHandle(file);
        CloseHandle(process);
        assert_ne!(ok, 0, "MiniDumpWriteDump({path}) failed {error:#x}");
    }

    let written = std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("{path} was not written at all: {error}"))
        .len();
    println!("dump_bytes {written}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "--dump" {
        let pid: u32 = args[2].parse().expect("pid");
        let dump_type: u32 = args.get(4).map_or(0, |t| t.parse().expect("dump type"));
        dump(pid, &args[3], dump_type);
        return;
    }

    measure();
    println!("ready");
    // The parent reads the lines above, dumps this process, and kills it.
    // SAFETY: a plain sleep.
    unsafe { Sleep(120_000) };
}
