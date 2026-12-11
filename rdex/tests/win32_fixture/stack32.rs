//! The x86 call-stack witness (x86-parity B.1). Built only for
//! i686-pc-windows-msvc, twice: with `-C force-frame-pointers=yes` and
//! without.
//!
//! A worker thread runs a known chain, `level_a` -> `level_b` ->
//! `EnumSystemCodePagesW` (a callback through a system DLL) -> `callback` ->
//! `level_c` -> `level_d`, and parks in `WaitForSingleObject`. The main
//! thread suspends it, takes its context and walks it with the 32-bit
//! `dbghelp`'s `StackWalk64`, symbols from `STACK32_SYMBOL_PATH` (FPO and
//! FrameData where a PDB is found). Then it writes a full-memory and a normal
//! dump of this process with that same `dbghelp`, a 32-bit writer, so the
//! dumps present the 32-bit view. One line per fact on stdout:
//!
//! ```text
//! worker tid=0x.. eip=0x.. esp=0x.. ebp=0x..
//! frame pc=0x.. stack=0x.. frame=0x.. ret=0x.. name=..
//! done
//! ```
//!
//! Arguments: the full dump's path, then the normal dump's, then
//! optionally an MSVC DLL (`cxx_fixture/src/stack32_chain.cpp`, `/O2`, so
//! frame pointers omitted): with it, the worker runs that DLL's chain
//! instead, `msvc_chain` -> `m_entry` -> `m_seh` -> `m_switch` ->
//! `m_alloca` -> `m_stdcall` -> `m_leaf` -> `park` (here) -> `level_d`.
#[cfg(not(all(target_os = "windows", target_arch = "x86")))]
compile_error!("the x86 call-stack witness must be a 32-bit Windows executable");

use std::hint::black_box;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};

type Handle = isize;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(attributes: usize, manual: i32, initial: i32, name: usize) -> Handle;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn GetCurrentThreadId() -> u32;
    fn OpenThread(access: u32, inherit: i32, thread_id: u32) -> Handle;
    fn SuspendThread(thread: Handle) -> u32;
    fn GetThreadContext(thread: Handle, context: *mut u8) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: usize,
        disposition: u32,
        flags: u32,
        template: usize,
    ) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn EnumSystemCodePagesW(callback: extern "system" fn(*const u16) -> i32, flags: u32) -> i32;
    fn Sleep(milliseconds: u32);
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> usize;
}

/// `msvc_chain`'s signature.
type MsvcChain = unsafe extern "C" fn(extern "system" fn(i32), i32) -> i32;

/// The callback the MSVC chain parks through.
extern "system" fn park(n: i32) {
    black_box(level_d(black_box(n as u32)));
}

#[link(name = "dbghelp")]
unsafe extern "system" {
    fn SymSetOptions(options: u32) -> u32;
    fn SymInitializeW(process: Handle, search_path: *const u16, invade: i32) -> i32;
    fn StackWalk64(
        machine: u32,
        process: Handle,
        thread: Handle,
        frame: *mut u8,
        context: *mut u8,
        read_memory: usize,
        function_table_access: unsafe extern "system" fn(Handle, u64) -> *mut u8,
        get_module_base: unsafe extern "system" fn(Handle, u64) -> u64,
        translate_address: usize,
    ) -> i32;
    fn SymFunctionTableAccess64(process: Handle, base: u64) -> *mut u8;
    fn SymGetModuleBase64(process: Handle, address: u64) -> u64;
    fn SymFromAddrW(process: Handle, address: u64, displacement: *mut u64, symbol: *mut u8) -> i32;
    fn MiniDumpWriteDump(
        process: Handle,
        process_id: u32,
        file: Handle,
        dump_type: u32,
        exception: usize,
        user_streams: usize,
        callback: usize,
    ) -> i32;
}

static EVENT: AtomicIsize = AtomicIsize::new(0);
static PARKED: AtomicU32 = AtomicU32::new(0);

#[inline(never)]
fn level_a(n: u32) -> u32 {
    black_box(level_b(black_box(n + 1))) + 1
}

#[inline(never)]
fn level_b(n: u32) -> u32 {
    // CP_INSTALLED: the first installed code page calls back, and the
    // callback never returns.
    // SAFETY: a valid `extern "system"` callback and a documented flag.
    unsafe { EnumSystemCodePagesW(callback, 1) };
    black_box(n)
}

extern "system" fn callback(_code_page: *const u16) -> i32 {
    black_box(level_c(black_box(7)));
    0
}

#[inline(never)]
fn level_c(n: u32) -> u32 {
    black_box(level_d(black_box(n * 2))) + 1
}

#[inline(never)]
fn level_d(n: u32) -> u32 {
    // SAFETY: no arguments.
    PARKED.store(unsafe { GetCurrentThreadId() }, Ordering::SeqCst);
    // SAFETY: an event handle this process created and never closes.
    unsafe { WaitForSingleObject(EVENT.load(Ordering::SeqCst), u32::MAX) };
    black_box(n)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn put_address(frame: &mut [u8], at: usize, value: u32) {
    frame[at..at + 8].copy_from_slice(&u64::from(value).to_le_bytes());
    // ADDRESS64.Mode = AddrModeFlat.
    frame[at + 12..at + 16].copy_from_slice(&3u32.to_le_bytes());
}

fn name_of(process: Handle, address: u64) -> String {
    // SYMBOL_INFOW: SizeOfStruct 88, MaxNameLen at +80, Name at +84.
    let mut symbol = vec![0u64; 160];
    let bytes = symbol.as_mut_ptr().cast::<u8>();
    // SAFETY: the buffer is 1,280 bytes; the header is 88 and the name gets
    // the 400 UTF-16 units MaxNameLen allows, 800 bytes, past +84.
    unsafe {
        bytes.cast::<u32>().write(88);
        bytes.add(80).cast::<u32>().write(400);
    }
    let mut displacement = 0u64;
    // SAFETY: a live process handle and the buffer above.
    if unsafe { SymFromAddrW(process, address, &mut displacement, bytes) } == 0 {
        return "?".to_string();
    }
    // SAFETY: NameLen at +76 says how many units dbghelp wrote at +84.
    let name = unsafe {
        let length = (bytes.add(76).cast::<u32>().read() as usize).min(400);
        std::slice::from_raw_parts(bytes.add(84).cast::<u16>(), length)
    };
    format!("{}+{displacement:#x}", String::from_utf16_lossy(name))
}

fn dump(process: Handle, path: &str, dump_type: u32) {
    let name = wide(path);
    // SAFETY: a terminated path; GENERIC_WRITE, CREATE_ALWAYS, normal file.
    let file = unsafe { CreateFileW(name.as_ptr(), 0x4000_0000, 0, 0, 2, 0x80, 0) };
    assert!(file != -1, "the dump file {path} could not be created");
    // SAFETY: this process, its id and a writable file.
    let written =
        unsafe { MiniDumpWriteDump(process, GetCurrentProcessId(), file, dump_type, 0, 0, 0) };
    assert!(written != 0, "MiniDumpWriteDump failed for {path}");
    // SAFETY: the handle opened above.
    unsafe { CloseHandle(file) };
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    assert!(
        matches!(arguments.len(), 2 | 3),
        "the full and the normal dump's paths, then optionally the MSVC chain's DLL"
    );
    // SAFETY: an unnamed manual-reset event, never signalled.
    EVENT.store(unsafe { CreateEventW(0, 1, 0, 0) }, Ordering::SeqCst);
    match arguments.get(2) {
        Some(dll) => {
            let name = wide(dll);
            // SAFETY: a terminated path.
            let module = unsafe { LoadLibraryW(name.as_ptr()) };
            assert!(module != 0, "the MSVC chain {dll} could not be loaded");
            // SAFETY: a loaded module and a terminated export name.
            let address = unsafe { GetProcAddress(module, c"msvc_chain".as_ptr().cast()) };
            assert!(address != 0, "{dll} exports no msvc_chain");
            // SAFETY: the export has this signature (stack32_chain.cpp).
            let chain: MsvcChain = unsafe { std::mem::transmute::<usize, MsvcChain>(address) };
            std::thread::spawn(move || {
                // SAFETY: the DLL stays loaded for the life of the process.
                black_box(unsafe { chain(park, black_box(3)) })
            });
        }
        None => {
            std::thread::spawn(|| level_a(black_box(3)));
        }
    }
    while PARKED.load(Ordering::SeqCst) == 0 {
        // SAFETY: no arguments.
        unsafe { Sleep(10) };
    }
    // Long enough for the worker to be inside the wait, not on its way.
    // SAFETY: no arguments.
    unsafe { Sleep(300) };
    let tid = PARKED.load(Ordering::SeqCst);
    // SAFETY: THREAD_ALL_ACCESS on a thread of this process.
    let thread = unsafe { OpenThread(0x001F_FFFF, 0, tid) };
    assert!(thread != 0);
    // SAFETY: the handle above.
    assert_ne!(unsafe { SuspendThread(thread) }, u32::MAX);
    // CONTEXT (x86) is 716 bytes; CONTEXT_i386 | CONTROL | INTEGER | SEGMENTS.
    #[repr(C, align(16))]
    struct Context([u8; 720]);
    let mut context = Context([0; 720]);
    context.0[..4].copy_from_slice(&0x0001_0007u32.to_le_bytes());
    // SAFETY: a suspended thread and a CONTEXT-sized, aligned buffer.
    assert_ne!(unsafe { GetThreadContext(thread, context.0.as_mut_ptr()) }, 0);
    let (ebp, eip, esp) = (
        read_u32(&context.0, 0xB4),
        read_u32(&context.0, 0xB8),
        read_u32(&context.0, 0xC4),
    );
    println!("worker tid={tid:#x} eip={eip:#x} esp={esp:#x} ebp={ebp:#x}");

    // SAFETY: no arguments.
    let process = unsafe { GetCurrentProcess() };
    let path = std::env::var("STACK32_SYMBOL_PATH").ok().map(|path| wide(&path));
    // SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS
    // | SYMOPT_NO_PROMPTS.
    // SAFETY: plain flags.
    unsafe { SymSetOptions(0x2 | 0x4 | 0x200 | 0x80000) };
    let path_pointer = path.as_ref().map_or(std::ptr::null(), |path| path.as_ptr());
    // SAFETY: this process, a terminated path or null, invade the modules.
    assert_ne!(unsafe { SymInitializeW(process, path_pointer, 1) }, 0);

    // The independent witness for a frame StackWalk64 may skip: the byte at
    // EIP (C2/C3 is a `ret`) and the word at ESP, read in this process while
    // the worker is suspended, with dbghelp's name for that word.
    // SAFETY: EIP and ESP are the suspended worker's, in this process's
    // mapped code and stack; one byte and one aligned word are read.
    let (at_eip, pops, at_esp) = unsafe {
        let code = eip as usize as *const u8;
        let at_eip = code.read();
        // `ret imm16` (C2 iw) pops its count on top of the return address.
        let pops = if at_eip == 0xC2 {
            u16::from_le_bytes([code.add(1).read(), code.add(2).read()])
        } else {
            0
        };
        (at_eip, pops, (esp as usize as *const u32).read())
    };
    println!(
        "parked at_eip={at_eip:#x} pops={pops:#x} at_esp={at_esp:#x} name={}",
        name_of(process, u64::from(at_esp))
    );

    // STACKFRAME64 is 264 bytes at x86; the buffer is larger and zeroed.
    let mut frame = vec![0u8; 1024];
    put_address(&mut frame, 0, eip);
    put_address(&mut frame, 32, ebp);
    put_address(&mut frame, 48, esp);
    let mut walked = context.0;
    for _ in 0..64 {
        // SAFETY: IMAGE_FILE_MACHINE_I386, this process and the suspended
        // thread, the frame and a copy of its context, dbghelp's own
        // callbacks.
        let ok = unsafe {
            StackWalk64(
                0x14C,
                process,
                thread,
                frame.as_mut_ptr(),
                walked.as_mut_ptr(),
                0,
                SymFunctionTableAccess64,
                SymGetModuleBase64,
                0,
            )
        };
        if ok == 0 {
            break;
        }
        let pc = read_u64(&frame, 0);
        if pc == 0 {
            break;
        }
        println!(
            "frame pc={pc:#x} stack={:#x} frame={:#x} ret={:#x} name={}",
            read_u64(&frame, 48),
            read_u64(&frame, 32),
            read_u64(&frame, 16),
            name_of(process, pc)
        );
    }
    dump(process, &arguments[0], 2);
    dump(process, &arguments[1], 0);
    println!("done");
    std::process::exit(0);
}
