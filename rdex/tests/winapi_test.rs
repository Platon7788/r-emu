//! End-to-end checks of the emulated Windows API layer.
//!
//! Every test hand-assembles a tiny function, maps it, and runs it through the
//! real [`FunctionExecutor`] path — the same path a caller uses on a function
//! lifted out of a minidump. The *guest* is the judge: it calls the API the way
//! compiled code would, through a `call` to a trampoline address, and reports
//! what it actually got back. A layer that is self-consistently wrong still
//! fails.
//!
//! The two claims most of these rest on:
//!
//! - An emulated import is reached by executing its address, services its call
//!   per the Microsoft x64 ABI, and returns to `[RSP]` as a `ret` would.
//! - Nothing here ever answers a question it cannot answer. An unregistered
//!   API, an unbound syscall number, a module the dump does not contain — each
//!   ends the run with an error naming what was missing, rather than a
//!   plausible-looking zero that the caller cannot distinguish from a real
//!   answer.

use anyhow::Result;
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use rdex::process_trait::VmMemory;
use rdex::winapi::memory::{PAGE_READONLY, PAGE_READWRITE};
use rdex::winapi::object::{
    CREATE_EVENT_INITIAL_SET, CREATE_EVENT_MANUAL_RESET, DUPLICATE_SAME_ACCESS,
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
    ERROR_NOT_OWNER, ERROR_TOO_MANY_POSTS, HANDLE_FLAG_PROTECT_FROM_CLOSE, HandleStatus,
    HandleTable, INFINITE, INVALID_HANDLE_VALUE, MAXIMUM_WAIT_OBJECTS, ObjectKind,
    STATUS_INVALID_HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use rdex::winapi::{
    CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE, DEFAULT_TRAMPOLINE_SLOTS, ShimAbi, TebLayout,
};

/// The x64 TEB shape, which is what every fixture in this file builds.
///
/// Asked of [`TebLayout`] rather than written down: Stage 6.3 made the offsets
/// a function of the architecture, and a second copy here would be free to keep
/// agreeing with itself while the shim moved.
fn teb_layout() -> TebLayout {
    TebLayout::for_architecture(ProcessArchitecture::X64).unwrap()
}
use rdex::{
    ApiCall, ArgumentType, ExecutionHooks, FunctionExecutor, HandleEntry, ModuleInfo,
    ProcessArchitecture, ProcessTrait, WindowsEnvironment,
};
use remu64::Permission;
use remu64::memory::{MemoryTrait as _, OwnedMemory};

/// Where each test's hand-assembled body is mapped.
const CODE: u64 = 0x1_4000_0000;
/// A read/write scratch page for strings and results.
const DATA: u64 = 0x1_4001_0000;
/// A page mapped read-only, for the `NtProtectVirtualMemory` test.
const READ_ONLY: u64 = 0x1_4002_0000;
/// An address nothing maps, for the zero-fill test.
const UNCAPTURED: u64 = 0x3_0000_0000;

/// The TEB [`BareProcess`] reports.
const TEB: u64 = 0x7fff_0000_0000;

/// How many slots the exhaustion fixture below asks for. Deliberately small —
/// the default table holds [`DEFAULT_TRAMPOLINE_SLOTS`] imports and filling it
/// to prove the refusal would be four thousand `String`s to make one point.
/// The capacity is read back from the table rather than assumed, because the
/// region rounds up to a whole page.
const SMALL_TRAMPOLINE_TABLE: usize = 1;

/// How much of the TEB the fixture backs with real pages.
///
/// A minidump captures the TEB, so a real run finds these bytes already there.
/// This fake process has no memory of its own, so the test maps them: enough to
/// cover `LastErrorValue` at `+0x68` and the whole `TlsSlots` array at
/// `+0x1480`.
const TEB_SIZE: usize = 0x2000;

/// Modules the fake dump "contains", as `(name, base, size)`.
const MODULES: &[(&str, u64, u64)] = &[
    ("target.exe", 0x1_4000_0000, 0x10_0000),
    (
        "C:\\Windows\\System32\\kernel32.dll",
        0x7ff8_1000_0000,
        0x10_0000,
    ),
    ("ntdll.dll", 0x7ff8_2000_0000, 0x20_0000),
];

/// A process with a module list and no memory of its own.
struct BareProcess;

impl ProcessTrait for BareProcess {
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo> {
        self.list_modules()
            .into_iter()
            .find(|module| module.name.to_lowercase().contains(&name.to_lowercase()))
    }

    fn get_module_base_address(&self, name: &str) -> Option<u64> {
        self.get_module_by_name(name)
            .map(|module| module.base_address)
    }

    fn list_modules(&self) -> Vec<ModuleInfo> {
        MODULES
            .iter()
            .map(|&(name, base_address, size)| ModuleInfo {
                name: name.to_string(),
                base_address,
                size,
                path: None,
            })
            .collect()
    }

    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }

    fn create_memory(&self) -> Result<VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }

    fn get_teb_address(&self) -> Result<u64> {
        Ok(TEB)
    }

    fn get_architecture(&self) -> ProcessArchitecture {
        ProcessArchitecture::X64
    }
}

static PROCESS: BareProcess = BareProcess;

/// An executor with an installed Windows environment and the three scratch
/// pages this file uses.
fn executor() -> FunctionExecutor<'static> {
    let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
    executor.install_windows_environment().unwrap();

    let memory = &mut executor.vm_context.engine.memory;
    memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    memory.map(READ_ONLY, 0x1000, Permission::READ).unwrap();
    memory
        .map(TEB, TEB_SIZE, Permission::READ | Permission::WRITE)
        .unwrap();

    executor
}

/// The trampoline address of a registered API, which is what the guest `call`s.
fn trampoline(executor: &mut FunctionExecutor<'_>, name: &str) -> u64 {
    executor
        .windows_environment()
        .unwrap()
        .trampoline(name)
        .unwrap_or_else(|| panic!("`{}` should be registered by default", name))
}

/// Assemble a body positioned at [`CODE`].
fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut assembler = CodeAssembler::new(64).unwrap();
    build(&mut assembler).unwrap();
    assembler.assemble(CODE).unwrap()
}

/// Map `body` at [`CODE`] and run it with no arguments, returning RAX.
fn run(executor: &mut FunctionExecutor<'_>, body: &[u8]) -> Result<u64> {
    executor.vm_context.engine.memory.write(CODE, body)?;
    executor.execute_function(CODE, vec![])?;
    Ok(executor.get_return_value())
}

/// Put a NUL-terminated ANSI string where the guest can pass a pointer to it.
fn write_c_string(executor: &mut FunctionExecutor<'_>, address: u64, text: &str) {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    executor
        .vm_context
        .engine
        .memory
        .write(address, &bytes)
        .unwrap();
}

/// Put a NUL-terminated UTF-16 string where the guest can pass a pointer to it.
fn write_wide_string(executor: &mut FunctionExecutor<'_>, address: u64, text: &str) {
    let mut bytes = Vec::new();
    for unit in text.encode_utf16().chain(std::iter::once(0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    executor
        .vm_context
        .engine
        .memory
        .write(address, &bytes)
        .unwrap();
}

fn read_u64(executor: &mut FunctionExecutor<'_>, address: u64) -> u64 {
    executor.vm_context.engine.memory.read_u64(address).unwrap()
}

fn read_u32(executor: &mut FunctionExecutor<'_>, address: u64) -> u32 {
    executor.vm_context.engine.memory.read_u32(address).unwrap()
}

// ---------------------------------------------------------------------------
// The heap, end to end
// ---------------------------------------------------------------------------

#[test]
fn a_function_that_allocates_writes_reads_and_frees_returns_the_byte_it_stored() {
    // The stage's headline gate: a dumped function makes real kernel-side
    // requests and comes back with the right answer. It calls GetProcessHeap,
    // allocates 32 bytes, stores a byte through the returned pointer, reads it
    // back, frees the block, and returns the byte.
    //
    // Every part of that has to work for 0x5a to come out: a wrong heap handle
    // fails the call, a null allocation faults on the store, and a pointer the
    // heap does not know fails the free.
    let mut executor = executor();
    let get_process_heap = trampoline(&mut executor, "GetProcessHeap");
    let heap_alloc = trampoline(&mut executor, "HeapAlloc");
    let heap_free = trampoline(&mut executor, "HeapFree");

    let body = assemble(|a| {
        // Entry RSP % 16 == 8; three pushes bring it to 0, and a 0x20 frame
        // (the shadow space) keeps it there, which is what the ABI requires at
        // a call site.
        a.push(rbx)?;
        a.push(rdi)?;
        a.push(rsi)?;
        a.sub(rsp, 0x20)?;

        a.mov(rax, get_process_heap)?;
        a.call(rax)?;
        a.mov(rbx, rax)?; // hHeap

        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?; // no flags
        a.mov(r8d, 0x20u32)?; // 32 bytes
        a.mov(rax, heap_alloc)?;
        a.call(rax)?;
        a.mov(rdi, rax)?; // the block

        a.mov(al, 0x5au32)?;
        a.mov(byte_ptr(rdi), al)?;
        a.movzx(esi, byte_ptr(rdi))?;

        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(r8, rdi)?;
        a.mov(rax, heap_free)?;
        a.call(rax)?;

        a.mov(eax, esi)?;
        a.add(rsp, 0x20)?;
        a.pop(rsi)?;
        a.pop(rdi)?;
        a.pop(rbx)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x5a,
        "a function that allocates, stores through the pointer, reads it back and frees must \
         return the byte it stored"
    );
}

#[test]
fn a_heap_handle_from_nowhere_fails_loudly_rather_than_allocating() {
    // A guest that never called GetProcessHeap, or that got its handle from a
    // structure the dump did not capture, is asking a question this heap cannot
    // answer. Handing it a block anyway would let the run continue past the
    // point where it stopped meaning anything.
    let mut executor = executor();
    let heap_alloc = trampoline(&mut executor, "HeapAlloc");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(rcx, 0xdead_beefu64)?;
        a.xor(edx, edx)?;
        a.mov(r8d, 0x10u32)?;
        a.mov(rax, heap_alloc)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("HeapAlloc") && error.contains("deadbeef"),
        "the failure must name the API and the bogus handle, but said: {}",
        error
    );
}

// ---------------------------------------------------------------------------
// GetProcAddress and the trampoline mechanism
// ---------------------------------------------------------------------------

#[test]
fn get_proc_address_returns_a_trampoline_and_calling_it_dispatches() {
    // Two claims in one run, because they are only interesting together: the
    // resolver hands back the API's trampoline address, and that address is
    // callable. The guest stashes GetLastError's result in memory and returns
    // the pointer it resolved, so the test can check both.
    let mut executor = executor();
    let get_proc_address = trampoline(&mut executor, "GetProcAddress");
    let get_last_error = trampoline(&mut executor, "GetLastError");

    write_c_string(&mut executor, DATA, "GetLastError");
    executor
        .vm_context
        .engine
        .memory
        .write_u32(teb_layout().last_error(TEB), 0x1234)
        .unwrap();

    let body = assemble(|a| {
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;

        a.xor(ecx, ecx)?; // hModule is ignored
        a.mov(rdx, DATA)?;
        a.mov(rax, get_proc_address)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;

        a.call(rbx)?; // dispatch the resolved pointer
        a.mov(rcx, DATA + 0x100)?;
        a.mov(qword_ptr(rcx), rax)?;

        a.mov(rax, rbx)?;
        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()
    });

    let resolved = run(&mut executor, &body).unwrap();
    assert_eq!(
        resolved, get_last_error,
        "GetProcAddress must hand back the API's trampoline address, so the guest gets a real \
         callable pointer"
    );
    assert_eq!(
        read_u64(&mut executor, DATA + 0x100),
        0x1234,
        "calling the resolved pointer must dispatch to the handler"
    );
}

#[test]
fn get_proc_address_fails_loudly_for_a_name_nothing_is_registered_under() {
    let mut executor = executor();
    let get_proc_address = trampoline(&mut executor, "GetProcAddress");
    write_c_string(&mut executor, DATA, "NoSuchFunction");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.xor(ecx, ecx)?;
        a.mov(rdx, DATA)?;
        a.mov(rax, get_proc_address)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("NoSuchFunction"),
        "an unresolvable export must be named in the failure, not turned into a null the guest \
         silently branches on, but the error said: {}",
        error
    );
}

#[test]
fn a_declared_but_unimplemented_import_fails_with_its_name_when_called() {
    // The important half of "fail loudly": an import the guest can *resolve*
    // and therefore will *call*. Resolution succeeds so the guest takes the
    // path it would take on Windows; the failure arrives at the call, naming
    // the API, so the reader knows exactly what to implement next.
    let mut executor = executor();
    let mystery = executor
        .windows_environment()
        .unwrap()
        .declare("BCryptGenRandom")
        .unwrap();

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(rax, mystery)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("BCryptGenRandom"),
        "an unimplemented API must name itself when called, but the error said: {}",
        error
    );
}

#[test]
fn a_call_into_the_trampoline_page_that_is_not_a_slot_fails_rather_than_guessing() {
    // Landing between slots means the guest jumped somewhere we did not put a
    // function. Rounding down to the nearest slot would invent a call that
    // never happened.
    let mut executor = executor();
    let heap_alloc = trampoline(&mut executor, "HeapAlloc");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(rax, heap_alloc + 4)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("not at the start of a slot"),
        "a jump into the middle of the trampoline page must be reported as such, but the error \
         said: {}",
        error
    );
}

// ---------------------------------------------------------------------------
// The loader
// ---------------------------------------------------------------------------

#[test]
fn load_library_a_returns_the_dump_s_base_address_for_a_module_it_contains() {
    let mut executor = executor();
    let load_library = trampoline(&mut executor, "LoadLibraryA");
    // Deliberately bare and lower-case where the dump has a full upper-case
    // path: a guest asks for `kernel32.dll`, the dump records
    // `C:\Windows\System32\kernel32.dll`, and they have to match.
    write_c_string(&mut executor, DATA, "kernel32.dll");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(rcx, DATA)?;
        a.mov(rax, load_library)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x7ff8_1000_0000,
        "a module the dump captured must resolve to the address it was mapped at"
    );
}

#[test]
fn load_library_a_fails_loudly_for_a_module_the_dump_does_not_contain() {
    let mut executor = executor();
    let load_library = trampoline(&mut executor, "LoadLibraryA");
    write_c_string(&mut executor, DATA, "definitely-not-loaded.dll");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(rcx, DATA)?;
        a.mov(rax, load_library)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("definitely-not-loaded.dll"),
        "an absent module must be named rather than reported as a null HMODULE the guest then \
         branches on, but the error said: {}",
        error
    );
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

#[test]
fn a_tls_slot_round_trips_through_the_teb_slot_array() {
    let mut executor = executor();
    let set_value = trampoline(&mut executor, "TlsSetValue");
    let get_value = trampoline(&mut executor, "TlsGetValue");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(ecx, 7u32)?;
        a.mov(rdx, 0xdead_beef_cafe_f00du64)?;
        a.mov(rax, set_value)?;
        a.call(rax)?;
        a.mov(ecx, 7u32)?;
        a.mov(rax, get_value)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0xdead_beef_cafe_f00d,
        "TlsSetValue followed by TlsGetValue on the same index must return the stored value"
    );
    assert_eq!(
        read_u64(&mut executor, teb_layout().tls_slot(TEB, 7)),
        0xdead_beef_cafe_f00d,
        "the value must live in TEB.TlsSlots[7], so code that inlines gs:[0x1480+8*i] sees the \
         same thing TlsGetValue does"
    );
}

#[test]
fn a_tls_slot_that_was_never_written_reads_as_zero() {
    let mut executor = executor();
    let get_value = trampoline(&mut executor, "TlsGetValue");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(ecx, 41u32)?;
        a.mov(rax, get_value)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0,
        "Windows guarantees an untouched TLS slot reads as zero"
    );
}

// ---------------------------------------------------------------------------
// Last error
// ---------------------------------------------------------------------------

#[test]
fn set_last_error_and_get_last_error_round_trip_through_teb_0x68() {
    let mut executor = executor();
    let set_last_error = trampoline(&mut executor, "SetLastError");
    let get_last_error = trampoline(&mut executor, "GetLastError");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(ecx, 0x57u32)?; // ERROR_INVALID_PARAMETER
        a.mov(rax, set_last_error)?;
        a.call(rax)?;
        a.mov(rax, get_last_error)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x57,
        "GetLastError must return what SetLastError stored"
    );
    assert_eq!(
        executor
            .vm_context
            .engine
            .memory
            .read_u32(teb_layout().last_error(TEB))
            .unwrap(),
        0x57,
        "the value must live in TEB.LastErrorValue at TEB+0x68, so code that reads gs:[0x68] \
         inline agrees with GetLastError"
    );
}

// ---------------------------------------------------------------------------
// Page protection
// ---------------------------------------------------------------------------

#[test]
fn nt_protect_virtual_memory_makes_a_read_only_page_writable() {
    // Composes with the protection-fault path: the store after the call would
    // raise PermissionDenied and end the run if the protection change had not
    // actually reached MemoryTrait::protect.
    let mut executor = executor();
    let nt_protect = trampoline(&mut executor, "NtProtectVirtualMemory");

    let body = assemble(|a| {
        // 0x58 bytes: 0x20 of shadow space, the fifth argument slot at
        // [rsp+0x20], and locals above that. Entry RSP % 16 == 8, so this
        // leaves the call site at 0.
        //
        // The fifth argument lives at `[rsp+0x20]` **here**, at the call site,
        // and at `[entry_rsp+0x28]` inside the callee — the difference is the
        // 8 bytes the `call` pushes. Writing it at `[rsp+0x28]` from here would
        // land one slot too high, the handler would read the untouched slot
        // below it as a null `OldProtect`, skip the write-back, and the test
        // would still pass while pinning nothing.
        a.sub(rsp, 0x58)?;

        a.mov(rax, READ_ONLY)?;
        a.mov(qword_ptr(rsp + 0x30), rax)?; // in/out BaseAddress
        a.mov(rax, 0x1000u64)?;
        a.mov(qword_ptr(rsp + 0x38), rax)?; // in/out RegionSize
        // Poison the OldProtect local, so a handler that never writes it back
        // cannot be mistaken for one that wrote PAGE_READONLY.
        a.mov(rax, 0xdead_beefu64)?;
        a.mov(qword_ptr(rsp + 0x40), rax)?;

        a.mov(rcx, 0xffff_ffff_ffff_ffffu64)?; // NtCurrentProcess()
        a.lea(rdx, qword_ptr(rsp + 0x30))?;
        a.lea(r8, qword_ptr(rsp + 0x38))?;
        a.mov(r9d, PAGE_READWRITE)?;
        a.lea(rax, qword_ptr(rsp + 0x40))?; // OldProtect, the fifth argument
        a.mov(qword_ptr(rsp + 0x20), rax)?;
        a.mov(rax, nt_protect)?;
        a.call(rax)?;

        // Copy the three out-parameters somewhere the host can read them.
        a.mov(r10d, eax)?; // NTSTATUS
        a.mov(rcx, DATA + 0x100)?;
        a.mov(dword_ptr(rcx), r10d)?;
        a.mov(r10, qword_ptr(rsp + 0x30))?; // rounded BaseAddress
        a.mov(qword_ptr(rcx + 8), r10)?;
        a.mov(r10, qword_ptr(rsp + 0x38))?; // rounded RegionSize
        a.mov(qword_ptr(rcx + 0x10), r10)?;
        a.mov(r10d, dword_ptr(rsp + 0x40))?; // OldProtect
        a.mov(dword_ptr(rcx + 0x18), r10d)?;

        // The store is the real assertion; it faults if the page is still
        // read-only.
        a.mov(rcx, READ_ONLY)?;
        a.mov(rax, 0x5a5au64)?;
        a.mov(qword_ptr(rcx), rax)?;
        a.mov(rax, qword_ptr(rcx))?;

        a.add(rsp, 0x58)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x5a5a,
        "after NtProtectVirtualMemory(PAGE_READWRITE) the guest's store to the page must succeed"
    );
    assert!(
        executor
            .vm_context
            .engine
            .memory
            .permissions(READ_ONLY)
            .unwrap()
            .contains(Permission::WRITE),
        "the change must reach MemoryTrait::protect, not just satisfy the one store"
    );
    assert_eq!(read_u32(&mut executor, DATA + 0x100), 0, "STATUS_SUCCESS");
    assert_eq!(
        read_u64(&mut executor, DATA + 0x108),
        READ_ONLY,
        "the rounded BaseAddress must be written back through the in/out pointer"
    );
    assert_eq!(
        read_u64(&mut executor, DATA + 0x110),
        0x1000,
        "the rounded RegionSize must be written back too"
    );
    assert_eq!(
        read_u32(&mut executor, DATA + 0x118),
        PAGE_READONLY,
        "OldProtect is the fifth argument, read from [entry_rsp+0x28]; it must come back as the \
         protection the page had, not the 0xdeadbeef the guest left in the local"
    );
}

#[test]
fn the_same_store_fails_without_the_protection_change() {
    // The other half of the test above. Without this, a store that succeeded
    // for some unrelated reason — a page that was writable all along, a
    // permission check that never ran — would let the previous test pass while
    // NtProtectVirtualMemory did nothing at all.
    let mut executor = executor();

    let body = assemble(|a| {
        a.mov(rcx, READ_ONLY)?;
        a.mov(rax, 0x5a5au64)?;
        a.mov(qword_ptr(rcx), rax)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("Permission denied"),
        "a store to a page that is still read-only must fail, but said: {}",
        error
    );
}

// ---------------------------------------------------------------------------
// Syscalls
// ---------------------------------------------------------------------------

#[test]
fn an_unbound_syscall_number_ends_the_run_naming_the_number() {
    // The bug this whole task exists to fix. Before it, SYSCALL was a silent
    // no-op: the guest carried on with a garbage RAX and returned a confidently
    // wrong answer.
    let mut executor = executor();

    let body = assemble(|a| {
        a.mov(eax, 0x50u32)?;
        a.syscall()?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("0x50"),
        "an unhandled syscall must name its number rather than falling through, but the error \
         said: {}",
        error
    );
}

#[test]
fn a_bound_syscall_reads_its_first_argument_from_r10_not_rcx() {
    // SYSCALL overwrites RCX with the return address before any hook runs,
    // which is why the NT convention moves argument one to R10. A dispatcher
    // that read RCX would see the return address here.
    let mut executor = executor();
    {
        let environment = executor.windows_environment().unwrap();
        environment
            .register(
                "NtTestService",
                ShimAbi::stdcall(1),
                |call: &mut ApiCall<'_>| call.arg(0),
            )
            .unwrap();
        environment.bind_syscall(0x99, "NtTestService").unwrap();
    }

    let body = assemble(|a| {
        a.mov(rcx, 0xbad0_bad0_bad0_bad0u64)?;
        a.mov(r10, 0x1234_5678u64)?;
        a.mov(eax, 0x99u32)?;
        a.syscall()?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x1234_5678,
        "the NT system-call convention passes argument one in R10, because SYSCALL has already \
         clobbered RCX"
    );
}

#[test]
fn binding_a_syscall_to_an_unregistered_name_is_refused() {
    let mut executor = executor();
    let error = executor
        .windows_environment()
        .unwrap()
        .bind_syscall(0x99, "NtNoSuchService")
        .unwrap_err()
        .to_string();

    assert!(
        error.contains("NtNoSuchService"),
        "binding a number to a name with no handler must be refused at bind time, but said: {}",
        error
    );
}

// ---------------------------------------------------------------------------
// Task 5's zero-page filler, reached through the executor
// ---------------------------------------------------------------------------

#[test]
fn an_uncaptured_page_faults_with_the_filler_off() {
    // The default, and the right one: a page the dump never captured is
    // missing data, and inventing it silently would make the answer a fiction.
    let mut executor = executor();

    let body = assemble(|a| {
        a.mov(rax, UNCAPTURED)?;
        a.mov(rax, qword_ptr(rax))?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains(&format!("{:x}", UNCAPTURED)),
        "with the filler off the read must fail naming the address, but said: {}",
        error
    );
    assert!(
        executor.synthesized_pages().is_empty(),
        "nothing may be invented while the filler is off"
    );
}

#[test]
fn an_uncaptured_page_is_synthesized_and_recorded_with_the_filler_on() {
    // The gate for requirement 5: the filler only reaches a FunctionExecutor
    // run because ExecutionHooks owns one and delegates to it from its own
    // on_mem_fault. HookManager allows one implementation per type, so the
    // filler cannot install itself alongside the tracer.
    let mut executor = executor();
    // This fixture's backing is an empty OwnedMemory, so it genuinely has no
    // captured ranges. A minidump-backed run passes
    // `MinidumpMemory::memory_ranges()` here.
    executor.enable_zero_fill([]);

    let body = assemble(|a| {
        a.mov(rax, UNCAPTURED)?;
        a.mov(rax, qword_ptr(rax))?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0,
        "a synthesized page reads as zeroes"
    );
    assert_eq!(
        executor.synthesized_pages(),
        &[(UNCAPTURED, 0x1000)],
        "every invented page must be recorded, so a result that rests on one can say so"
    );
}

#[test]
fn a_read_straddling_two_uncaptured_pages_succeeds_on_the_single_retry() {
    // Proves the delegation forwards the fault's *size*, not just its address.
    // The engine retries a faulting access exactly once, so a hook that mapped
    // only the page the fault address is on would fault again on the next page
    // and end the run — at an address the filler was switched on to cover.
    let mut executor = executor();
    executor.enable_zero_fill([]);

    let body = assemble(|a| {
        // An 8-byte read starting 4 bytes before a page boundary.
        a.mov(rax, UNCAPTURED + 0xffc)?;
        a.mov(rax, qword_ptr(rax))?;
        a.ret()
    });

    assert_eq!(run(&mut executor, &body).unwrap(), 0);
    assert_eq!(
        executor.synthesized_pages(),
        &[(UNCAPTURED, 0x1000), (UNCAPTURED + 0x1000, 0x1000)],
        "both pages the access touches must be synthesized on the one fault"
    );
}

// ---------------------------------------------------------------------------
// The heap's loud-failure paths, reached the way a guest reaches them
// ---------------------------------------------------------------------------

#[test]
fn freeing_the_process_heap_handle_itself_fails_loudly() {
    // `GetProcessHeap` returns the region's base, and a guest that confuses its
    // heap handle with a block will pass it to `HeapFree`. That has to take the
    // loud path — which it can only do if the first allocation is not sitting at
    // the base address, so this also pins the reserved granule.
    let mut executor = executor();
    let get_process_heap = trampoline(&mut executor, "GetProcessHeap");
    let heap_alloc = trampoline(&mut executor, "HeapAlloc");
    let heap_free = trampoline(&mut executor, "HeapFree");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;

        a.mov(rax, get_process_heap)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;

        // A live allocation first: with the block sitting at the handle's own
        // address, the free below would find it and succeed.
        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(r8d, 0x20u32)?;
        a.mov(rax, heap_alloc)?;
        a.call(rax)?;

        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(r8, rbx)?; // free the heap handle
        a.mov(rax, heap_free)?;
        a.call(rax)?;

        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("not a live block"),
        "freeing the heap handle must be refused rather than quietly succeeding on the first \
         block, but the error said: {}",
        error
    );
}

#[test]
fn freeing_the_same_block_twice_ends_the_run() {
    let mut executor = executor();
    let get_process_heap = trampoline(&mut executor, "GetProcessHeap");
    let heap_alloc = trampoline(&mut executor, "HeapAlloc");
    let heap_free = trampoline(&mut executor, "HeapFree");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rdi)?;
        a.sub(rsp, 0x28)?;

        a.mov(rax, get_process_heap)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;

        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(r8d, 0x20u32)?;
        a.mov(rax, heap_alloc)?;
        a.call(rax)?;
        a.mov(rdi, rax)?;

        for _ in 0..2 {
            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, rdi)?;
            a.mov(rax, heap_free)?;
            a.call(rax)?;
        }

        a.add(rsp, 0x28)?;
        a.pop(rdi)?;
        a.pop(rbx)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("double free"),
        "a second free of the same block is heap corruption and must end the run, but said: {}",
        error
    );
}

#[test]
fn an_allocation_size_that_overflows_the_rounding_returns_null_rather_than_a_pointer() {
    // The guest computes a length from a corrupt header and asks for ~2^64
    // bytes. Rounding that up to the heap's granularity overflows: unchecked it
    // panics in debug and in release wraps to a zero-byte request that the
    // allocator happily services, handing back a plausible non-null pointer
    // that aliases another block.
    let mut executor = executor();
    let get_process_heap = trampoline(&mut executor, "GetProcessHeap");
    let heap_alloc = trampoline(&mut executor, "HeapAlloc");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;

        a.mov(rax, get_process_heap)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;

        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(r8, 0xffff_ffff_ffff_ffffu64)?;
        a.mov(rax, heap_alloc)?;
        a.call(rax)?;

        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0,
        "a request that cannot be honoured must come back NULL, which is the documented \
         out-of-memory answer and the path the guest's own error handling takes"
    );
}

#[test]
fn heap_size_reports_the_requested_size_of_a_live_block() {
    let mut executor = executor();
    let get_process_heap = trampoline(&mut executor, "GetProcessHeap");
    let heap_alloc = trampoline(&mut executor, "HeapAlloc");
    let heap_size = trampoline(&mut executor, "HeapSize");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rdi)?;
        a.sub(rsp, 0x28)?;

        a.mov(rax, get_process_heap)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;

        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(r8d, 20u32)?; // not a multiple of the 16-byte granularity
        a.mov(rax, heap_alloc)?;
        a.call(rax)?;
        a.mov(rdi, rax)?;

        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(r8, rdi)?;
        a.mov(rax, heap_size)?;
        a.call(rax)?;

        a.add(rsp, 0x28)?;
        a.pop(rdi)?;
        a.pop(rbx)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        20,
        "HeapSize reports the size the guest asked for, which is what RtlSizeHeap reports. \
         This line said 32 once — the request rounded up to the heap's 16-byte granularity — \
         and the handler carried a note calling the over-report harmless. It is not: a guest \
         that sizes a copy or a loop from HeapSize walks twelve bytes it never allocated. \
         `tests/winapi_host_oracle.rs` measured the real HeapSize for every size from 0 to a \
         megabyte and got the request back every time."
    );
}

#[test]
fn heap_size_of_a_pointer_the_heap_does_not_know_fails_loudly() {
    let mut executor = executor();
    let get_process_heap = trampoline(&mut executor, "GetProcessHeap");
    let heap_size = trampoline(&mut executor, "HeapSize");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;

        a.mov(rax, get_process_heap)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;

        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(r8, DATA)?; // a real address, but not a heap block
        a.mov(rax, heap_size)?;
        a.call(rax)?;

        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("HeapSize") && error.contains("not a live block"),
        "HeapSize on a foreign pointer must name it rather than inventing a length, but the \
         error said: {}",
        error
    );
}

// ---------------------------------------------------------------------------
// GetModuleHandle and the wide-string APIs
// ---------------------------------------------------------------------------

#[test]
fn get_module_handle_a_answers_with_the_base_and_reports_absence_as_null() {
    // Unlike LoadLibraryA, probing for a module that may not be there is
    // GetModuleHandle's documented purpose, so absence is NULL rather than a
    // failed run. Both halves are checked in one guest so neither can pass by
    // the handler simply always returning the same thing.
    let mut executor = executor();
    let get_module_handle = trampoline(&mut executor, "GetModuleHandleA");
    write_c_string(&mut executor, DATA, "NTDLL.DLL");
    write_c_string(&mut executor, DATA + 0x40, "definitely-not-loaded.dll");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rsi)?;
        a.sub(rsp, 0x28)?;

        a.mov(rcx, DATA)?;
        a.mov(rax, get_module_handle)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;

        a.mov(rcx, DATA + 0x40)?;
        a.mov(rax, get_module_handle)?;
        a.call(rax)?;
        a.mov(rsi, rax)?;

        a.mov(rcx, DATA + 0x100)?;
        a.mov(qword_ptr(rcx), rbx)?;
        a.mov(qword_ptr(rcx + 8), rsi)?;

        a.mov(rax, rbx)?;
        a.add(rsp, 0x28)?;
        a.pop(rsi)?;
        a.pop(rbx)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x7ff8_2000_0000,
        "a module the dump holds must resolve to its base, case-insensitively"
    );
    assert_eq!(
        read_u64(&mut executor, DATA + 0x108),
        0,
        "GetModuleHandle reports an absent module as NULL, which is what it documents"
    );
}

#[test]
fn unresolved_api_set_module_lookup_refuses_outside_a_probe() {
    let mut executor = executor();
    let lookup = trampoline(&mut executor, "GetModuleHandleW");
    write_wide_string(
        &mut executor,
        DATA,
        "api-ms-win-unknown-contract-l1-1-0.dll",
    );
    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(rcx, DATA)?;
        a.mov(rax, lookup)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("API-set contract cannot be resolved"),
        "{error}"
    );
}

#[test]
fn heap_size_refuses_a_foreign_heap_handle_outside_a_probe() {
    let mut executor = executor();
    let size = trampoline(&mut executor, "HeapSize");
    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(ecx, 0x1234)?;
        a.xor(edx, edx)?;
        a.mov(r8, DATA)?;
        a.mov(rax, size)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("heap handle") && error.contains("0x1234"),
        "{error}"
    );
}

#[test]
fn the_wide_apis_read_utf16_and_resolve_the_same_module_as_the_ansi_ones() {
    // Pins read_wide_string as well as the two W entry points: the same module
    // name, spelled in UTF-16, has to reach the same base address.
    let mut executor = executor();
    let load_library_w = trampoline(&mut executor, "LoadLibraryW");
    let get_module_handle_w = trampoline(&mut executor, "GetModuleHandleW");
    write_wide_string(&mut executor, DATA, "kernel32.dll");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rsi)?;
        a.sub(rsp, 0x28)?;

        a.mov(rcx, DATA)?;
        a.mov(rax, load_library_w)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;

        a.mov(rcx, DATA)?;
        a.mov(rax, get_module_handle_w)?;
        a.call(rax)?;
        a.mov(rsi, rax)?;

        a.mov(rcx, DATA + 0x100)?;
        a.mov(qword_ptr(rcx), rsi)?;

        a.mov(rax, rbx)?;
        a.add(rsp, 0x28)?;
        a.pop(rsi)?;
        a.pop(rbx)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x7ff8_1000_0000,
        "LoadLibraryW must decode the UTF-16 name and find the dump's kernel32"
    );
    assert_eq!(
        read_u64(&mut executor, DATA + 0x100),
        0x7ff8_1000_0000,
        "GetModuleHandleW must agree with it"
    );
}

#[test]
fn get_proc_address_refuses_an_ordinal_rather_than_guessing_an_export() {
    // An ordinal only means something against a real export directory. Mapping
    // it to *some* registered API would invent a call the guest never made.
    let mut executor = executor();
    let get_proc_address = trampoline(&mut executor, "GetProcAddress");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.xor(ecx, ecx)?;
        a.mov(rdx, 0x11u64)?; // MAKEINTRESOURCEA(17)
        a.mov(rax, get_proc_address)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("ordinal") && error.contains("17"),
        "resolution by ordinal must be refused and the ordinal named, but the error said: {}",
        error
    );
}

// ---------------------------------------------------------------------------
// VirtualProtect, the Win32 face of the protection change
// ---------------------------------------------------------------------------

#[test]
fn virtual_protect_makes_a_read_only_page_writable_and_reports_the_old_protection() {
    let mut executor = executor();
    let virtual_protect = trampoline(&mut executor, "VirtualProtect");

    let body = assemble(|a| {
        // 0x20 of shadow space plus one local for lpflOldProtect. Entry
        // RSP % 16 == 8, so 0x38 leaves the call site at 0.
        a.sub(rsp, 0x38)?;
        a.mov(rax, 0xdead_beefu64)?;
        a.mov(qword_ptr(rsp + 0x20), rax)?; // poison, so a skipped write-back shows

        a.mov(rcx, READ_ONLY)?;
        a.mov(edx, 0x1000u32)?;
        a.mov(r8d, PAGE_READWRITE)?;
        a.lea(r9, qword_ptr(rsp + 0x20))?;
        a.mov(rax, virtual_protect)?;
        a.call(rax)?;

        a.mov(rcx, DATA + 0x100)?;
        a.mov(dword_ptr(rcx), eax)?; // the BOOL
        a.mov(r10d, dword_ptr(rsp + 0x20))?;
        a.mov(dword_ptr(rcx + 4), r10d)?; // the old protection

        // Faults unless the change really reached MemoryTrait::protect.
        a.mov(rcx, READ_ONLY)?;
        a.mov(rax, 0x1234u64)?;
        a.mov(qword_ptr(rcx), rax)?;
        a.mov(rax, qword_ptr(rcx))?;

        a.add(rsp, 0x38)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x1234,
        "after VirtualProtect(PAGE_READWRITE) the guest's store must succeed"
    );
    assert_eq!(
        read_u32(&mut executor, DATA + 0x100),
        1,
        "VirtualProtect returns a non-zero BOOL on success"
    );
    assert_eq!(
        read_u32(&mut executor, DATA + 0x104),
        PAGE_READONLY,
        "lpflOldProtect must receive the protection the page had, not the guest's poison"
    );
    assert!(
        executor
            .vm_context
            .engine
            .memory
            .permissions(READ_ONLY)
            .unwrap()
            .contains(Permission::WRITE),
    );
}

#[test]
fn virtual_protect_on_a_range_that_overflows_the_page_rounding_fails_rather_than_wrapping() {
    // `address + size` fits, but rounding the end up to a page boundary does
    // not. Unchecked that panics in debug; in release the end wraps to 0 and
    // `end - base` underflows into an enormous length handed to
    // MemoryTrait::protect.
    let mut executor = executor();
    let virtual_protect = trampoline(&mut executor, "VirtualProtect");

    let body = assemble(|a| {
        a.sub(rsp, 0x38)?;
        a.mov(rcx, 0xffff_ffff_ffff_f000u64)?;
        a.mov(edx, 0x100u32)?;
        a.mov(r8d, PAGE_READWRITE)?;
        a.lea(r9, qword_ptr(rsp + 0x20))?;
        a.mov(rax, virtual_protect)?;
        a.call(rax)?;
        a.add(rsp, 0x38)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0,
        "a range whose rounded end overflows must come back FALSE"
    );
}

/// The host refuses a range that is not committed throughout, with
/// `ERROR_INVALID_ADDRESS`, and changes no page of it (measured 2026-12-03).
/// A range far past the last mapped page used to be walked page by page with
/// no limit and no cancellation: 2^50 steps on the host's thread.
#[test]
fn virtual_protect_refuses_a_range_that_is_not_committed_throughout() {
    const RESERVE: u64 = 0x2000;
    const COMMIT: u64 = 0x1000;
    let mut executor = executor();
    let read_write = u64::from(PAGE_READWRITE);
    let base = call_api(
        &mut executor,
        "VirtualAlloc",
        vec![int(0), int(0x1_0000), int(RESERVE), int(read_write)],
    )
    .unwrap();
    let committed = call_api(
        &mut executor,
        "VirtualAlloc",
        vec![int(base), int(0x1000), int(COMMIT), int(read_write)],
    )
    .unwrap();
    assert_eq!(committed, base);
    for size in [0x2000u64, 0x10_0000, 0x4000_0000_0000_0000] {
        let changed = call_api(
            &mut executor,
            "VirtualProtect",
            vec![
                int(base),
                int(size),
                int(u64::from(PAGE_READONLY)),
                int(DATA + 0x100),
            ],
        )
        .unwrap();
        assert_eq!(changed as u32, 0, "{size:#x} bytes");
        let error = call_api(&mut executor, "GetLastError", vec![]).unwrap();
        assert_eq!(error as u32, 487, "{size:#x} bytes");
        assert!(
            executor
                .vm_context
                .engine
                .memory
                .permissions(base)
                .unwrap()
                .contains(Permission::WRITE),
            "{size:#x} bytes: the committed page was changed by a refused call"
        );
    }
}

/// Guest memory is this process's memory. Past the limit a commit fails the
/// way the host fails one it cannot back: NULL and
/// `ERROR_COMMITMENT_LIMIT` (measured with 1 TiB, 2026-12-03).
#[test]
fn virtual_alloc_refuses_to_commit_past_the_guest_memory_limit() {
    const RESERVE: u64 = 0x2000;
    const RESERVE_COMMIT: u64 = 0x3000;
    const COMMIT: u64 = 0x1000;
    let mut executor = executor();
    let too_much = 513 << 20;
    let mut alloc = |address, size, kind| {
        call_api(
            &mut executor,
            "VirtualAlloc",
            vec![
                int(address),
                int(size),
                int(kind),
                int(u64::from(PAGE_READWRITE)),
            ],
        )
        .unwrap()
    };
    assert_eq!(alloc(0, too_much, RESERVE_COMMIT), 0);
    // Reserving costs nothing, and committing into it meets the same limit.
    let reserved = alloc(0, too_much, RESERVE);
    assert_ne!(reserved, 0);
    assert_eq!(alloc(reserved, too_much, COMMIT), 0);
    assert_eq!(alloc(reserved, 0x1000, COMMIT), reserved);
    let refused = alloc(reserved, too_much, COMMIT);
    let error = call_api(&mut executor, "GetLastError", vec![]).unwrap();
    assert_eq!((refused, error as u32), (0, 1455));
}

// ---------------------------------------------------------------------------
// TLS index bookkeeping
// ---------------------------------------------------------------------------

#[test]
fn tls_alloc_hands_out_distinct_indices_and_tls_free_returns_them() {
    let mut executor = executor();
    let tls_alloc = trampoline(&mut executor, "TlsAlloc");
    let tls_free = trampoline(&mut executor, "TlsFree");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rsi)?;
        a.sub(rsp, 0x28)?;

        a.mov(rax, tls_alloc)?;
        a.call(rax)?;
        a.mov(ebx, eax)?; // first index

        a.mov(rax, tls_alloc)?;
        a.call(rax)?;
        a.mov(esi, eax)?; // second index

        a.mov(rcx, DATA + 0x100)?;
        a.mov(dword_ptr(rcx), ebx)?;
        a.mov(dword_ptr(rcx + 4), esi)?;

        a.mov(ecx, ebx)?;
        a.mov(rax, tls_free)?;
        a.call(rax)?;
        a.mov(rcx, DATA + 0x100)?;
        a.mov(dword_ptr(rcx + 8), eax)?; // freeing an allocated index

        a.mov(ecx, ebx)?;
        a.mov(rax, tls_free)?;
        a.call(rax)?;
        a.mov(rcx, DATA + 0x100)?;
        a.mov(dword_ptr(rcx + 12), eax)?; // freeing it again

        // The released index must come back round.
        a.mov(rax, tls_alloc)?;
        a.call(rax)?;

        a.add(rsp, 0x28)?;
        a.pop(rsi)?;
        a.pop(rbx)?;
        a.ret()
    });

    let reallocated = run(&mut executor, &body).unwrap();
    let first = read_u32(&mut executor, DATA + 0x100);
    let second = read_u32(&mut executor, DATA + 0x104);

    assert_ne!(
        first, second,
        "two TlsAlloc calls must not hand out the same slot"
    );
    assert_ne!(first, 0xFFFF_FFFF, "a fresh TEB has 64 slots free");
    assert_eq!(
        read_u32(&mut executor, DATA + 0x108),
        1,
        "TlsFree of an allocated index succeeds"
    );
    assert_eq!(
        read_u32(&mut executor, DATA + 0x10c),
        0,
        "TlsFree of an index that is no longer allocated reports failure"
    );
    assert_eq!(
        reallocated, first as u64,
        "a freed index must become available again"
    );
}

#[test]
fn a_tls_index_in_the_expansion_array_fails_naming_it() {
    // Index 64 and up live in TEB.TlsExpansionSlots, which the kernel allocates
    // lazily and a dump may not have captured. Inventing a pointer for it would
    // read or write bytes that mean nothing.
    let mut executor = executor();
    let tls_get_value = trampoline(&mut executor, "TlsGetValue");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(ecx, 64u32)?;
        a.mov(rax, tls_get_value)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("expansion") && error.contains("64"),
        "an expansion-array index must be named rather than serviced from nowhere, but the \
         error said: {}",
        error
    );
}

// ---------------------------------------------------------------------------
// Interrupts that are not a service request
// ---------------------------------------------------------------------------

#[test]
fn a_fastfail_ends_the_run_naming_the_vector() {
    // `__fastfail` compiles to `mov ecx, <code>; int 0x29`. On Windows the
    // thread does not come back from it. Treating it as a no-op would let the
    // run walk off the end of a function that, on the real machine, never
    // returned — and hand the caller its "result".
    let mut executor = executor();

    let body = assemble(|a| {
        a.mov(ecx, 2u32)?; // FAST_FAIL_LEGACY_GS_VIOLATION
        a.int(0x29u32)?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("__fastfail") && error.contains("0x29"),
        "INT 0x29 must end the run naming itself, but the error said: {}",
        error
    );
    // `__fastfail`'s argument is in ECX, so RCX is the register worth printing
    // here — and the value has to be the one the guest set.
    assert!(
        error.contains("RCX = 0x2"),
        "the diagnostic must report the fail-fast code out of RCX, but said: {}",
        error
    );
}

#[test]
fn the_kernel_debug_service_raises_what_the_x64_host_raises_for_its_index() {
    // `INT 0x2D` with EAX = 3 (`BREAKPOINT_LOAD_SYMBOLS`) at x64 is an
    // access violation one byte past the next instruction, with parameters
    // `[1, EAX]`, whatever RCX holds (measured 2026-12-10; the full table is
    // `int_vector_host_oracle.rs`). It is not the end of the process: nothing
    // handles it here, so the run ends naming the exception. RCX holds a
    // decoy, so a record built from the wrong register shows up as 0xdead.
    let mut executor = executor();

    let body = assemble(|a| {
        a.mov(ecx, 0xdeadu32)?;
        a.mov(eax, 3u32)?;
        a.int(0x2du32)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("unhandled exception STATUS_ACCESS_VIOLATION")
            && error.contains(&format!("at {:#x}", CODE + 10 + 2 + 1))
            && !error.contains("0xdead"),
        "INT 0x2D with EAX = 3 at x64 is an access violation at the byte after the next instruction, but the error said: {error}"
    );
}

#[test]
fn the_kernel_debug_service_is_a_breakpoint_a_handler_can_continue_past() {
    // For any other index it is `STATUS_BREAKPOINT` with the PC on the next
    // instruction, which is where a handler that advances the PC by one
    // lands one byte further on: this body puts a `ret` two bytes on, after
    // a `nop` the handler steps over.
    let mut executor = executor();
    install_int3_handler(&mut executor);

    let body = assemble(|a| {
        a.mov(eax, 0x1234u32)?;
        a.int(0x2du32)?;
        a.nop()?;
        a.ret()
    });

    assert_eq!(run(&mut executor, &body).unwrap(), 0x1234);
}

/// The vectored handler the two `int3` tests register: with `rcx` an
/// `EXCEPTION_POINTERS*`, advance the context's `Rip` by one and answer
/// `EXCEPTION_CONTINUE_EXECUTION`. Placed in the second half of the code
/// page, above the body `run` maps at [`CODE`].
const INT3_HANDLER: u64 = CODE + 0x800;

fn install_int3_handler(executor: &mut FunctionExecutor<'_>) {
    let mut assembler = CodeAssembler::new(64).unwrap();
    assembler.mov(r8, qword_ptr(rcx + 8)).unwrap();
    assembler.add(qword_ptr(r8 + 0xf8), 1).unwrap();
    assembler.mov(eax, 0xffff_ffffu32).unwrap();
    assembler.ret().unwrap();
    let handler = assembler.assemble(INT3_HANDLER).unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write(INT3_HANDLER, &handler)
        .unwrap();
    let register = executor
        .windows_environment()
        .unwrap()
        .trampoline("AddVectoredExceptionHandler")
        .unwrap();
    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(ecx, 1u32)?;
        a.mov(rdx, INT3_HANDLER)?;
        a.mov(rax, register)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    assert_ne!(
        run(executor, &body).unwrap(),
        0,
        "AddVectoredExceptionHandler hands back a handle"
    );
}

#[test]
fn an_int3_outside_the_trampoline_page_is_status_breakpoint_to_the_guests_handlers() {
    // Until hardening wave 5 task 3 a stray INT3 was stepped over as "a
    // debugger breakpoint left behind by a tool". With no debugger attached
    // Windows delivers it to the thread's own handlers as STATUS_BREAKPOINT,
    // and so does the dispatcher now: a vectored handler that advances Rip
    // sees the run continue — the anti-debug idiom this exists for.
    let mut executor = executor();
    install_int3_handler(&mut executor);

    let body = assemble(|a| {
        a.int3()?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x1234,
        "the handler advanced Rip past the int3 and the run continued"
    );
}

#[test]
fn an_int3_nothing_handles_ends_the_run_naming_it() {
    // The falsifier for the one above: without a handler the process would
    // have died on Windows, and the run ends naming the breakpoint rather
    // than stepping over it, with `INT 0x29`, which ends a process outright,
    // still ending it by its own name.
    let mut executor = executor();

    let body = assemble(|a| {
        a.int3()?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("unhandled exception STATUS_BREAKPOINT")
            && error.contains(&format!("{CODE:#x}")),
        "an INT3 nothing handles must end the run naming STATUS_BREAKPOINT at the int3, but the error said: {error}"
    );
}

/// Fix round 2 of task H2-C (N3): a vectored handler whose call **fails** has
/// still ended. Here the handler closes a handle nothing issued, so the run
/// stops. A later removal must then unlink it. If the dispatcher had skipped
/// `end_call` on the error path, the entry would stay counted as in flight
/// for good: the removal would only mark it, it would stay in the list, and
/// every later dispatch in this environment would call it again.
#[test]
fn a_handler_whose_call_failed_is_unlinked_by_a_later_removal() {
    let mut executor = executor();
    let close_handle = trampoline(&mut executor, "CloseHandle");
    let mut assembler = CodeAssembler::new(64).unwrap();
    assembler.sub(rsp, 0x28).unwrap();
    assembler.mov(ecx, 0x1234u32).unwrap();
    assembler.mov(rax, close_handle).unwrap();
    assembler.call(rax).unwrap();
    assembler.add(rsp, 0x28).unwrap();
    assembler.xor(eax, eax).unwrap();
    assembler.ret().unwrap();
    let handler = assembler.assemble(INT3_HANDLER).unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write(INT3_HANDLER, &handler)
        .unwrap();
    let registered = executor
        .windows_environment()
        .unwrap()
        .state_mut()
        .exceptions
        .add_vectored(false, INT3_HANDLER);

    let body = assemble(|a| {
        a.int3()?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });
    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("0x1234"),
        "the handler's CloseHandle of a handle nothing issued ends the run, naming it: {error}"
    );

    let exceptions = &mut executor
        .windows_environment()
        .unwrap()
        .state_mut()
        .exceptions;
    assert_eq!(exceptions.vectored_len(), 1);
    assert!(exceptions.remove_vectored(registered));
    assert_eq!(
        exceptions.vectored_len(),
        0,
        "the handler whose call failed is still linked after its removal: its call was never ended"
    );
    assert_eq!(exceptions.vectored_handlers().count(), 0);
}

#[test]
fn a_landing_left_from_a_previous_run_is_refused_by_name() {
    // A consistency guard: the dispatcher's loops consume every landing
    // they produce, so one at a run's entry means the environment's state
    // was tampered with or a loop was bypassed — and applying it to a run
    // it does not belong to would be a silent wrong continuation.
    use rdex::winapi::Landing;
    use rdex::winapi::context::GuestContext;
    let mut executor = executor();
    executor
        .windows_environment()
        .unwrap()
        .state_mut()
        .exceptions
        .__plant_landing_for_tests(Landing {
            depth: 0,
            context: GuestContext {
                flags: 0x0010_000b,
                registers: rdex::ThreadContext::new_x64(0, 0),
            },
        });

    let body = assemble(|a| {
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("from a previous run survived into this one")
            && error.contains("guest-call depth 0"),
        "a stale landing must be refused by name, but the error said: {error}"
    );
    assert!(
        !executor
            .windows_environment()
            .unwrap()
            .state()
            .exceptions
            .has_pending_landing(),
        "and taken, so the next run starts clean"
    );
    assert_eq!(run(&mut executor, &body).unwrap(), 0x1234);
}

/// The other consistency guard on a landing (final review, L3): one that
/// appears *during* a run, labelled for a depth this loop is not. At depth
/// 0 there is no `call_guest` above to refuse it, so before the guard the
/// loop re-armed it and returned `Stopped` — the run reported `Ok(())` with
/// the guest cut short, and only the *next* run refused the survivor. Now
/// the run it happened in ends naming the fact.
///
/// The producer is a registered shim — the one kind of hook that reaches
/// the environment's state from inside a run — doing what `hand_up` does,
/// with a label no producer writes: plant `Landing { depth: 1, .. }` at
/// depth 0 and stop the engine.
#[test]
fn a_landing_for_a_depth_above_the_run_is_refused_in_that_run() {
    use rdex::winapi::Landing;
    use rdex::winapi::context::GuestContext;
    let mut executor = executor();
    executor
        .windows_environment()
        .unwrap()
        .register(
            "TestPlantLandingAbove",
            ShimAbi::X64Only,
            |call: &mut ApiCall<'_>| {
                let mut registers = rdex::ThreadContext::new_x64(0, 0);
                registers.rip = 0xdead_0000;
                call.state_mut()
                    .exceptions
                    .__plant_landing_for_tests(Landing {
                        depth: 1,
                        context: GuestContext {
                            flags: 0x0010_000b,
                            registers,
                        },
                    });
                call.engine().emu_stop();
                Ok(0)
            },
        )
        .unwrap();
    let plant = trampoline(&mut executor, "TestPlantLandingAbove");

    let body = assemble(|a| {
        a.sub(rsp, 0x28i32)?;
        a.mov(rax, plant)?;
        a.call(rax)?;
        a.add(rsp, 0x28i32)?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("a landing at 0xdead0000 for guest-call depth 1")
            && error.contains("reached the loop at depth 0")
            && error.contains("no run above it to hand it to"),
        "a landing labelled above the run must be refused in that run, naming the depths, but the error said: {error}"
    );
    assert!(
        !executor
            .windows_environment()
            .unwrap()
            .state()
            .exceptions
            .has_pending_landing(),
        "and taken, so the next run starts clean"
    );
    let ok = assemble(|a| {
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });
    assert_eq!(
        run(&mut executor, &ok).unwrap(),
        0x1234,
        "the next run is not the one that reports it"
    );
}

#[test]
fn a_caller_can_keep_int3_a_no_op() {
    // The documented way to the pre-dispatcher behaviour, for a caller
    // tracing a dump littered with a debugger's breakpoints.
    let mut executor = executor();
    executor
        .windows_environment()
        .unwrap()
        .keep_int3_as_no_op(true);

    let body = assemble(|a| {
        a.int3()?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x1234,
        "with the option set an INT3 is stepped over, as before the dispatcher"
    );
}

// ---------------------------------------------------------------------------
// The plain-hooks path: `ExecutionController::execute_with_hooks` with a
// caller's own `HookManager` over rdex's, and the environment installed
// ---------------------------------------------------------------------------

/// A caller's own hooks over rdex's — what HANDOFF §1.3 calls "the entry
/// when you need your own `HookManager`": counts the instructions and
/// delegates everything to [`ExecutionHooks`].
struct CountingHooks<'a, 'b> {
    inner: ExecutionHooks<'a, 'b, BareProcess>,
    instructions: usize,
}

impl remu64::HookManager<remu64::CowMemory<VmMemory>> for CountingHooks<'_, '_> {
    fn on_code(
        &mut self,
        engine: &mut remu64::Engine<remu64::CowMemory<VmMemory>>,
        address: u64,
        size: usize,
    ) -> remu64::Result<remu64::HookAction> {
        self.instructions += 1;
        self.inner.on_code(engine, address, size)
    }

    fn on_interrupt(
        &mut self,
        engine: &mut remu64::Engine<remu64::CowMemory<VmMemory>>,
        intno: u64,
        size: usize,
    ) -> remu64::Result<()> {
        self.inner.on_interrupt(engine, intno, size)
    }
}

/// Run `body` at [`CODE`] through `execute_with_hooks` with
/// [`CountingHooks`], the way a caller with its own hooks would: the frame
/// marshalled by `setup_fastcall`, the run ended at the return sentinel.
/// Returns the run's result, `rip`, `rax`, and what the environment holds
/// as the last unhandled exception afterwards.
fn run_with_own_hooks(
    executor: &mut FunctionExecutor<'_>,
    body: &[u8],
) -> (
    Result<()>,
    u64,
    u64,
    Option<rdex::winapi::UnhandledException>,
) {
    use rdex::{CallingConvention, ExecutionController, ExecutionHooks, ReturnKind};
    executor.vm_context.engine.memory.write(CODE, body).unwrap();
    let sentinel = executor.vm_context.layout.return_sentinel();
    CallingConvention::setup_fastcall(
        &mut executor.vm_context,
        vec![],
        sentinel,
        ReturnKind::InRegister,
    )
    .unwrap();
    let mut tracer = rdex::tracer::InstructionTracer::new(false);
    let environment = executor.environment.as_mut().unwrap();
    let mut hooks = CountingHooks {
        inner: ExecutionHooks::new(&PROCESS, &mut tracer, None).with_environment(environment),
        instructions: 0,
    };
    let result = ExecutionController::execute_with_hooks_outcome(
        &mut executor.vm_context.engine,
        CODE,
        sentinel,
        &mut hooks,
    )
    .and_then(|outcome| Ok(outcome.require_return()?));
    assert!(hooks.instructions > 0, "the caller's hooks saw the run");
    let engine = &executor.vm_context.engine;
    let rip_after = engine.reg_read(remu64::Register::RIP);
    let rax_after = engine.reg_read(remu64::Register::RAX);
    let unhandled = executor
        .windows_environment()
        .unwrap()
        .take_unhandled_exception();
    (result, rip_after, rax_after, unhandled)
}

/// The reviewer's probe, before this fix:
/// `execute_with_hooks -> Ok(()); rip=0x140000001 rax=0x0; pending … STATUS_BREAKPOINT at 0x140000000`
/// — the run cut short at the `int3`, a stale record left for the next run.
/// Now: the `int3` is dispatched from inside the hook, the vectored handler
/// continues it, and the run completes with the right return value.
#[test]
fn on_the_plain_hooks_path_an_int3_under_a_vectored_handler_continues() {
    let mut executor = executor();
    install_int3_handler(&mut executor);
    let body = assemble(|a| {
        a.int3()?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });
    let (result, rip_after, rax_after, unhandled) = run_with_own_hooks(&mut executor, &body);
    eprintln!(
        "PROBE: execute_with_hooks -> {:?}; rip={rip_after:#x} rax={rax_after:#x}; unhandled left in the environment = {:?}",
        result.as_ref().map(|()| "Ok(())"),
        unhandled.as_ref().map(|u| u.record.to_string())
    );
    result.expect("the run completes");
    assert_eq!(rax_after, 0x1234, "the function ran to its return");
    assert_eq!(
        rip_after,
        executor.vm_context.layout.return_sentinel(),
        "and the run ended at the sentinel, not at the int3"
    );
    assert!(unhandled.is_none(), "nothing was left in the environment");
}

/// The same run with nothing handling the `int3`: the error names the
/// exception, the typed record is readable from the environment once, and
/// nothing stale survives into the next run.
#[test]
fn on_the_plain_hooks_path_an_int3_nothing_handles_is_the_runs_error() {
    let mut executor = executor();
    let body = assemble(|a| {
        a.int3()?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });
    let (result, rip_after, rax_after, unhandled) = run_with_own_hooks(&mut executor, &body);
    let error = result.expect_err("nothing handled the int3").to_string();
    eprintln!(
        "PROBE: execute_with_hooks -> Err; rip={rip_after:#x} rax={rax_after:#x}; unhandled left in the environment = {:?}",
        unhandled.as_ref().map(|u| u.record.to_string())
    );
    assert!(
        error.contains("unhandled exception STATUS_BREAKPOINT (0x80000003)")
            && error.contains(&format!("at {CODE:#x}")),
        "the error names the exception: {error}"
    );
    let unhandled = unhandled.expect("the typed record is left for the caller");
    assert_eq!(unhandled.record.code, 0x8000_0003);
    assert_eq!(unhandled.record.address, CODE);
    assert!(
        unhandled.ending.contains("could not be looked up"),
        "the walk ended at this fixture's fake module, whose .pdata cannot be read: {}",
        unhandled.ending
    );
    assert!(
        executor
            .windows_environment()
            .unwrap()
            .take_unhandled_exception()
            .is_none(),
        "taken once, it is gone"
    );
    // A run that ends normally afterwards leaves nothing stale either.
    let body = assemble(|a| {
        a.mov(eax, 0x77u32)?;
        a.ret()
    });
    assert_eq!(run(&mut executor, &body).unwrap(), 0x77);
    assert!(
        executor
            .windows_environment()
            .unwrap()
            .take_unhandled_exception()
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// `install` leaves nothing half-built when the default set cannot be registered
// ---------------------------------------------------------------------------

/// A failure inside `register_defaults` must not leave the environment
/// claiming to be installed.
///
/// `WindowsEnvironment::install` maps the trampoline page, maps the heap, and
/// only then registers the default APIs — and it sets its `installed` flag
/// *last*, after all three. Set before, a `register_defaults` failure would
/// leave a half-built environment that answers `is_installed()` with `true`,
/// whose own idempotence check then refuses to try again: no defaults, no
/// error on the next attempt, and a run that fails much later with
/// "GetProcessHeap is not registered".
///
/// The failure is reachable through public API alone. The trampoline page holds
/// exactly `0x1000 / 16 = 256` slots, so installing the table directly and
/// reserving all of them leaves `register_defaults`' very first `register` with
/// nowhere to go. `Trampolines::install` is idempotent, so the environment's
/// own later call to it is a harmless no-op and the run reaches the
/// registration step exactly as it would in the failing case this guards.
/// The largest distinct-import count in `remu64-coverage/samples/`, measured
/// with `cargo run --release -p remu64-coverage -- --imports`: `shell32.dll`,
/// which imports 2916 functions. 62 of the 101 sample binaries exceed the 256
/// slots this table used to have, and the median is 331 — so the old capacity
/// was not a corner case, it was the common case.
const LARGEST_SAMPLED_IMPORT_COUNT: usize = 2916;

/// The default table has to fit a real binary, or Phase 2 cannot load one.
///
/// This is the number that motivated making the region a parameter, so it is
/// pinned here rather than left to the constant's doc comment: a later change
/// that shrinks the default back below a real program's import count fails
/// here instead of failing inside somebody's load.
#[test]
fn the_default_trampoline_table_fits_the_largest_binary_in_the_sample() {
    let environment = WindowsEnvironment::new(TEB);
    let capacity = environment.state().trampolines.capacity();
    assert_eq!(
        capacity, DEFAULT_TRAMPOLINE_SLOTS,
        "the default table must be the documented size"
    );
    assert!(
        capacity > LARGEST_SAMPLED_IMPORT_COUNT,
        "the default table holds {capacity} imports, but the largest binary in the coverage \
         sample imports {LARGEST_SAMPLED_IMPORT_COUNT} — loading it would run out of slots"
    );
}

#[test]
fn a_failure_registering_the_defaults_leaves_the_environment_uninstalled() {
    let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
    let mut environment = WindowsEnvironment::new(TEB)
        .with_trampoline_slots(SMALL_TRAMPOLINE_TABLE)
        .unwrap();

    // Claim the page first, then take every slot in it.
    environment
        .state_mut()
        .trampolines
        .install(&mut executor.vm_context.engine)
        .unwrap();
    let capacity = environment.state().trampolines.capacity();
    for index in 0..capacity {
        environment
            .state_mut()
            .trampolines
            .reserve(&format!("dummy{index}"), None)
            .unwrap();
    }
    assert!(
        environment
            .state_mut()
            .trampolines
            .reserve("one-too-many", None)
            .is_err(),
        "the fixture is only meaningful if the table is genuinely full"
    );

    let error = environment
        .install(&mut executor.vm_context.engine)
        .expect_err("registering the defaults cannot succeed with no slots left")
        .to_string();
    assert!(
        error.contains("out of API trampoline slots"),
        "the error must name what ran out, but said: {}",
        error
    );

    // The point of the ordering: nothing pretends the install happened.
    assert!(
        !environment.is_installed(),
        "a failed install must not report itself as installed"
    );
    assert!(
        !environment.is_implemented("GetProcessHeap"),
        "the defaults never got registered, and nothing should claim otherwise"
    );

    // And because the flag stayed false, the idempotence check does not swallow
    // the retry: asking again really tries again, and really fails again.
    let second = environment
        .install(&mut executor.vm_context.engine)
        .expect_err("a second attempt must retry, not report a success that never happened")
        .to_string();
    assert!(second.contains("out of API trampoline slots"), "{}", second);
}

/// The shim set, printed so the coverage command line can be pasted rather
/// than transcribed.
///
/// `cargo run --release -p remu64-coverage -- --imports --have <this list>`
/// reports the fraction of the sample's 43,371 entry points that never reach a
/// Windows API this environment does not implement. That number is the point
/// of the shim backlog, and the one way it goes quietly wrong is a hand-copied
/// list — so the list comes out of the environment itself.
///
/// Run with `--nocapture` to read it.
#[test]
fn the_registered_shim_set_is_printed_for_the_coverage_command_line() {
    let mut executor = executor();
    let environment = executor.windows_environment().unwrap();
    let mut names = environment.implemented_names();
    // A run without a simulated world stops at the others.
    names.retain(|name| environment.is_implemented(name));

    assert!(
        names.len() >= 60,
        "the default set has shrunk to {}; if that is deliberate, re-run \
         `remu64-coverage --imports --have` and move the number in docs/plans/production.md \
         with it",
        names.len()
    );
    for name in &names {
        assert!(
            environment.trampoline(name).is_some(),
            "`{name}` is implemented but has no trampoline slot, so no guest can reach it"
        );
    }

    eprintln!("{} shims registered by default:", names.len());
    eprintln!("{}", names.join(","));
}

// ---------------------------------------------------------------------------
// Event Tracing for Windows, provider side
//
// The reference for every number below is a live Windows host: a throwaway
// probe called the genuine `ntdll`/`advapi32` entry points with a provider GUID
// no session has heard of, and `winapi_host_oracle.rs` re-takes the same table
// at test time. These tests are the *guest's* view of it — that a compiled
// caller reaching a trampoline gets the answer through the ABI — which is a
// different claim from "the handler computes it".
// ---------------------------------------------------------------------------

/// The whole provider lifecycle in one guest function, through `ntdll`'s names.
///
/// Registers, asks whether anything is listening, writes an event anyway, and
/// unregisters — and returns a value that is only correct if all four answered
/// the way an unenabled provider is answered. A shim that returned zero from
/// everything would fail here, because the discriminating value is the
/// **handle**, which the guest checks is nonzero in both halves.
#[test]
fn an_etw_provider_registers_writes_and_unregisters_with_nothing_listening() {
    let mut executor = executor();
    let register = trampoline(&mut executor, "EtwEventRegister");
    let enabled = trampoline(&mut executor, "EtwEventEnabled");
    let write_transfer = trampoline(&mut executor, "EtwEventWriteTransfer");
    let unregister = trampoline(&mut executor, "EtwEventUnregister");

    // A provider GUID and an EVENT_DESCRIPTOR, where the guest can point at
    // them. Neither is read by an unenabled provider beyond the null check, but
    // both are real memory so the null cases below are the only null ones.
    let guid = DATA;
    let descriptor = DATA + 0x20;
    let out = DATA + 0x40;
    executor
        .vm_context
        .engine
        .memory
        .write(guid, &[0xa5u8; 16])
        .unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write(descriptor, &[0u8; 16])
        .unwrap();

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rdi)?;
        a.push(rsi)?;
        a.sub(rsp, 0x40)?;

        // EtwEventRegister(&guid, NULL, NULL, &out)
        a.mov(rcx, guid)?;
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.mov(r9, out)?;
        a.mov(rax, register)?;
        a.call(rax)?;
        a.mov(esi, eax)?; // the ULONG status

        a.mov(rcx, out)?;
        a.mov(rbx, qword_ptr(rcx))?; // the REGHANDLE the shim wrote

        // EtwEventEnabled(handle, &descriptor)
        a.mov(rcx, rbx)?;
        a.mov(rdx, descriptor)?;
        a.mov(rax, enabled)?;
        a.call(rax)?;
        a.mov(edi, eax)?;

        // EtwEventWriteTransfer(handle, &descriptor, NULL, NULL, 0, NULL)
        a.mov(rcx, rbx)?;
        a.mov(rdx, descriptor)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.xor(r10d, r10d)?;
        a.mov(qword_ptr(rsp + 0x20), r10)?;
        a.mov(qword_ptr(rsp + 0x28), r10)?;
        a.mov(rax, write_transfer)?;
        a.call(rax)?;
        a.or(esi, eax)?; // fold the write's status in

        // EtwEventUnregister(handle)
        a.mov(rcx, rbx)?;
        a.mov(rax, unregister)?;
        a.call(rax)?;
        a.or(esi, eax)?; // and the unregister's

        // Report: EAX is the folded status (must be 0), and the guest stashes
        // the handle and the enabled flag for the assertions.
        a.mov(rcx, DATA + 0x60)?;
        a.mov(qword_ptr(rcx), rbx)?;
        a.mov(rcx, DATA + 0x68)?;
        a.mov(dword_ptr(rcx), edi)?;

        a.mov(eax, esi)?;
        a.add(rsp, 0x40)?;
        a.pop(rsi)?;
        a.pop(rdi)?;
        a.pop(rbx)?;
        a.ret()
    });

    let folded = run(&mut executor, &body).unwrap();
    assert_eq!(
        folded, 0,
        "register, write-transfer and unregister must each answer ERROR_SUCCESS on an unenabled \
         provider, and their OR must therefore be zero"
    );
    let handle = read_u64(&mut executor, DATA + 0x60);
    assert_ne!(
        handle, 0,
        "EtwEventRegister must write a nonzero REGHANDLE through its out-parameter; zero is the \
         value the host reserves for `no registration`"
    );
    assert_ne!(
        handle >> 32,
        0,
        "the handle must fill both halves of a REGHANDLE — the host's look like 0x1a00000161 — so \
         a 32-bit guest round-tripping it through two argument slots is a real check"
    );
    assert_eq!(
        read_u32(&mut executor, DATA + 0x68),
        0,
        "EtwEventEnabled must answer FALSE: nothing is tracing, and a TRUE would send the guest \
         off to marshal a payload no consumer will ever read"
    );
}

/// `advapi32`'s spelling of the same calls, plus the two the `ntdll` half of
/// this shim set has no counterpart for.
///
/// They share their handlers with the `Etw*` names, so what this checks is the
/// *registration rows* — that these spellings reach those handlers, with those
/// stack disciplines — which is exactly what `api_census.rs` records an alias
/// as otherwise having no check of.
#[test]
fn the_advapi32_spellings_of_the_etw_provider_calls_answer_the_same_way() {
    let mut executor = executor();
    let register = trampoline(&mut executor, "EventRegister");
    let enabled = trampoline(&mut executor, "EventEnabled");
    let provider_enabled = trampoline(&mut executor, "EventProviderEnabled");
    let write = trampoline(&mut executor, "EventWrite");
    let write_transfer = trampoline(&mut executor, "EventWriteTransfer");
    let unregister = trampoline(&mut executor, "EventUnregister");

    let guid = DATA;
    let descriptor = DATA + 0x20;
    let out = DATA + 0x40;
    executor
        .vm_context
        .engine
        .memory
        .write(guid, &[0x5au8; 16])
        .unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write(descriptor, &[0u8; 16])
        .unwrap();

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rsi)?;
        a.sub(rsp, 0x38)?;

        a.mov(rcx, guid)?;
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.mov(r9, out)?;
        a.mov(rax, register)?;
        a.call(rax)?;
        a.mov(esi, eax)?;

        a.mov(rcx, out)?;
        a.mov(rbx, qword_ptr(rcx))?;

        // EventEnabled(handle, &descriptor) and
        // EventProviderEnabled(handle, TRACE_LEVEL_INFORMATION, 0) are both
        // BOOLEAN and both FALSE; ORing them into the status is safe precisely
        // because FALSE is zero, and a TRUE shows up as a nonzero fold.
        a.mov(rcx, rbx)?;
        a.mov(rdx, descriptor)?;
        a.mov(rax, enabled)?;
        a.call(rax)?;
        a.or(esi, eax)?;

        a.mov(rcx, rbx)?;
        a.mov(edx, 4u32)?;
        a.xor(r8d, r8d)?;
        a.mov(rax, provider_enabled)?;
        a.call(rax)?;
        a.or(esi, eax)?;

        // EventWrite(handle, &descriptor, 0, NULL)
        a.mov(rcx, rbx)?;
        a.mov(rdx, descriptor)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.mov(rax, write)?;
        a.call(rax)?;
        a.or(esi, eax)?;

        // EventWriteTransfer(handle, &descriptor, NULL, NULL, 0, NULL)
        a.mov(rcx, rbx)?;
        a.mov(rdx, descriptor)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.xor(r10d, r10d)?;
        a.mov(qword_ptr(rsp + 0x20), r10)?;
        a.mov(qword_ptr(rsp + 0x28), r10)?;
        a.mov(rax, write_transfer)?;
        a.call(rax)?;
        a.or(esi, eax)?;

        a.mov(rcx, rbx)?;
        a.mov(rax, unregister)?;
        a.call(rax)?;
        a.or(esi, eax)?;

        a.mov(rcx, DATA + 0x60)?;
        a.mov(qword_ptr(rcx), rbx)?;
        a.mov(eax, esi)?;
        a.add(rsp, 0x38)?;
        a.pop(rsi)?;
        a.pop(rbx)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0,
        "every one of the six advapi32 spellings must answer the way its ntdll counterpart does"
    );
    assert_ne!(
        read_u64(&mut executor, DATA + 0x60),
        0,
        "EventRegister must hand back a real REGHANDLE too"
    );
}

/// A write through a handle nobody registered is `ERROR_INVALID_HANDLE`, and a
/// second unregistration of a handle already given back is the same.
///
/// Both are measured on the host, and the second is the one worth a test: a
/// handle is never reused here, so a guest that unregisters twice must be told
/// the handle is gone rather than landing on somebody else's registration.
#[test]
fn an_etw_handle_that_was_never_registered_or_was_given_back_is_an_invalid_handle() {
    let mut executor = executor();
    let register = trampoline(&mut executor, "EtwEventRegister");
    let unregister = trampoline(&mut executor, "EtwEventUnregister");
    let write = trampoline(&mut executor, "EtwEventWrite");

    let guid = DATA;
    let descriptor = DATA + 0x20;
    let out = DATA + 0x40;
    executor
        .vm_context
        .engine
        .memory
        .write(guid, &[0x11u8; 16])
        .unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write(descriptor, &[0u8; 16])
        .unwrap();

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rdi)?;
        a.push(rsi)?;
        a.sub(rsp, 0x40)?;

        // EtwEventWrite(0, &descriptor, 0, NULL) — no registration at all.
        a.xor(ecx, ecx)?;
        a.mov(rdx, descriptor)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.mov(rax, write)?;
        a.call(rax)?;
        a.mov(esi, eax)?;

        // Register, unregister, then unregister again.
        a.mov(rcx, guid)?;
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.mov(r9, out)?;
        a.mov(rax, register)?;
        a.call(rax)?;
        a.mov(rcx, out)?;
        a.mov(rbx, qword_ptr(rcx))?;

        a.mov(rcx, rbx)?;
        a.mov(rax, unregister)?;
        a.call(rax)?;
        a.mov(edi, eax)?; // the first one succeeds

        a.mov(rcx, rbx)?;
        a.mov(rax, unregister)?;
        a.call(rax)?;
        // ESI holds the write's status; pack the second unregister above it.
        a.shl(rax, 32)?;
        a.or(rsi, rax)?;

        a.mov(rcx, DATA + 0x60)?;
        a.mov(dword_ptr(rcx), edi)?;
        a.mov(rax, rsi)?;
        a.add(rsp, 0x40)?;
        a.pop(rsi)?;
        a.pop(rdi)?;
        a.pop(rbx)?;
        a.ret()
    });

    let packed = run(&mut executor, &body).unwrap();
    // ERROR_INVALID_HANDLE is 6, measured on the host for both of these.
    assert_eq!(
        packed & 0xffff_ffff,
        6,
        "EtwEventWrite through a handle nothing registered must answer ERROR_INVALID_HANDLE, not \
         ERROR_SUCCESS: a guest told its event was written when no registration exists has been \
         lied to about the only thing the call reports"
    );
    assert_eq!(
        packed >> 32,
        6,
        "a second EtwEventUnregister of the same handle must answer ERROR_INVALID_HANDLE — the \
         handle is gone and is never reused"
    );
    assert_eq!(
        read_u32(&mut executor, DATA + 0x60),
        0,
        "the first unregistration of a live handle is ERROR_SUCCESS"
    );
}

/// `EtwEventRegister` with a null provider GUID, and with a null
/// out-parameter.
///
/// Both are `ERROR_INVALID_PARAMETER` on the host, and in the first case the
/// out-parameter is **left exactly as the guest had it** — which is why the
/// guest writes a sentinel there first and this test looks for it afterwards. A
/// shim that zeroed the handle on the failure path would be plausible and
/// wrong, and a guest that had a live handle in that variable would lose it.
#[test]
fn etw_registration_refuses_a_null_guid_and_a_null_out_parameter() {
    let mut executor = executor();
    let register = trampoline(&mut executor, "EtwEventRegister");

    let out = DATA + 0x40;
    const SENTINEL: u64 = 0x0123_4567_89ab_cdef;
    executor
        .vm_context
        .engine
        .memory
        .write_u64(out, SENTINEL)
        .unwrap();

    let body = assemble(|a| {
        a.push(rsi)?;
        a.sub(rsp, 0x30)?;

        // EtwEventRegister(NULL, NULL, NULL, &out)
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.mov(r9, out)?;
        a.mov(rax, register)?;
        a.call(rax)?;
        a.mov(esi, eax)?;

        // EtwEventRegister(&guid, NULL, NULL, NULL)
        a.mov(rcx, DATA)?;
        a.xor(edx, edx)?;
        a.xor(r8d, r8d)?;
        a.xor(r9d, r9d)?;
        a.mov(rax, register)?;
        a.call(rax)?;
        a.shl(rax, 32)?;
        a.or(rsi, rax)?;

        a.mov(rax, rsi)?;
        a.add(rsp, 0x30)?;
        a.pop(rsi)?;
        a.ret()
    });

    let packed = run(&mut executor, &body).unwrap();
    assert_eq!(
        packed & 0xffff_ffff,
        87,
        "a null provider GUID is ERROR_INVALID_PARAMETER"
    );
    assert_eq!(
        packed >> 32,
        87,
        "a null PREGHANDLE is ERROR_INVALID_PARAMETER"
    );
    assert_eq!(
        read_u64(&mut executor, out),
        SENTINEL,
        "the failing registration must leave the out-parameter untouched, as the host does; \
         zeroing it would destroy a handle the guest already held"
    );
}

/// `EtwTraceMessage` — WPP's entry point, which never succeeds here.
///
/// A zero logger handle is what an unenabled WPP control block holds and
/// answers `ERROR_INVALID_HANDLE` (6), measured on the host. **A nonzero one
/// answers the same**, and that is the decision rather than an oversight: a
/// `TRACEHANDLE` is a logger id, and what the host answers for a nonzero one
/// is a fact about the sessions running on *that machine* — a sweep found
/// `0x10` answering `ERROR_SUCCESS` because it hit a live session. An emulated
/// machine has none, so "there is no such logger" is the whole of what can be
/// said. See `winapi/etw.rs` for the sweep.
#[test]
fn etw_trace_message_reports_no_such_logger_for_every_handle_a_guest_can_hold() {
    let mut executor = executor();
    let trace_message = trampoline(&mut executor, "EtwTraceMessage");

    let body = assemble(|a| {
        a.push(rsi)?;
        a.sub(rsp, 0x30)?;

        // EtwTraceMessage(0, 0, &guid, 1) — a control block nothing enabled.
        a.xor(ecx, ecx)?;
        a.xor(edx, edx)?;
        a.mov(r8, DATA)?;
        a.mov(r9d, 1u32)?;
        a.mov(rax, trace_message)?;
        a.call(rax)?;
        a.mov(esi, eax)?;

        // EtwTraceMessage(0x123456789abcdef0, 0, &guid, 1) — a handle from
        // somewhere, naming a logger this machine does not run.
        a.mov(rcx, 0x1234_5678_9abc_def0u64)?;
        a.xor(edx, edx)?;
        a.mov(r8, DATA)?;
        a.mov(r9d, 1u32)?;
        a.mov(rax, trace_message)?;
        a.call(rax)?;
        a.shl(rax, 32)?;
        a.or(rsi, rax)?;

        a.mov(rax, rsi)?;
        a.add(rsp, 0x30)?;
        a.pop(rsi)?;
        a.ret()
    });

    let packed = run(&mut executor, &body).unwrap();
    assert_eq!(
        packed & 0xffff_ffff,
        6,
        "a zero TRACEHANDLE is ERROR_INVALID_HANDLE"
    );
    assert_eq!(
        packed >> 32,
        6,
        "and so is a nonzero one: this machine has no trace sessions, so no logger id names \
         anything. The host's answer here depends on which sessions *it* is running, which is not \
         a fact about the API and not one an emulator can reproduce"
    );
}

// ---------------------------------------------------------------------------
// The COM task allocator
// ---------------------------------------------------------------------------

/// `CoTaskMemAlloc` hands out a block of the **process heap**, which is what
/// the host does, and `CoTaskMemFree` gives it back.
///
/// The claim that makes this more than a second `malloc` test is the one the
/// guest checks: `HeapSize(GetProcessHeap(), 0, p)` on a `CoTaskMemAlloc`ed
/// pointer answers the request back, exactly as it does on a live Windows host
/// for every size probed. Had the host said otherwise, this module would have
/// needed a heap of its own.
#[test]
fn a_co_task_mem_block_is_a_block_of_the_process_heap() {
    let mut executor = executor();
    let alloc = trampoline(&mut executor, "CoTaskMemAlloc");
    let free = trampoline(&mut executor, "CoTaskMemFree");
    let get_process_heap = trampoline(&mut executor, "GetProcessHeap");
    let heap_size = trampoline(&mut executor, "HeapSize");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rdi)?;
        a.push(rsi)?;
        a.sub(rsp, 0x20)?;

        a.mov(ecx, 100u32)?;
        a.mov(rax, alloc)?;
        a.call(rax)?;
        a.mov(rbx, rax)?; // the block

        // Store a byte through it, so a null or unmapped pointer faults here
        // rather than being reported as a size.
        a.mov(al, 0x3cu32)?;
        a.mov(byte_ptr(rbx), al)?;

        a.mov(rax, get_process_heap)?;
        a.call(rax)?;
        a.mov(rdi, rax)?;

        a.mov(rcx, rdi)?;
        a.xor(edx, edx)?;
        a.mov(r8, rbx)?;
        a.mov(rax, heap_size)?;
        a.call(rax)?;
        a.mov(rsi, rax)?; // HeapSize's answer

        a.mov(rcx, DATA)?;
        a.mov(qword_ptr(rcx), rbx)?;

        a.mov(rcx, rbx)?;
        a.mov(rax, free)?;
        a.call(rax)?;

        a.mov(rax, rsi)?;
        a.add(rsp, 0x20)?;
        a.pop(rsi)?;
        a.pop(rdi)?;
        a.pop(rbx)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        100,
        "HeapSize(GetProcessHeap(), 0, CoTaskMemAlloc(100)) must answer 100, which is what the \
         host answers: the task allocator *is* the process heap there"
    );
    assert_ne!(
        read_u64(&mut executor, DATA),
        0,
        "CoTaskMemAlloc must hand back a real pointer"
    );
}

/// `CoTaskMemRealloc`'s two edge rules, which are the C `realloc` rules and
/// **not** `LocalReAlloc`'s.
///
/// A null pointer allocates — `LocalReAlloc(NULL, …)` was measured answering
/// `NULL`/`ERROR_INVALID_PARAMETER`, and carrying that rule across would tell a
/// guest it is out of memory. A zero size frees and answers `NULL`, which is
/// *success*: returning the old pointer there would hand the guest a dangling
/// block.
#[test]
fn co_task_mem_realloc_allocates_from_null_and_frees_at_zero() {
    let mut executor = executor();
    let realloc = trampoline(&mut executor, "CoTaskMemRealloc");
    let free = trampoline(&mut executor, "CoTaskMemFree");

    let body = assemble(|a| {
        a.push(rbx)?;
        a.push(rsi)?;
        a.sub(rsp, 0x28)?;

        // CoTaskMemRealloc(NULL, 32) allocates.
        a.xor(ecx, ecx)?;
        a.mov(edx, 32u32)?;
        a.mov(rax, realloc)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;
        a.mov(byte_ptr(rbx), 0x77u32)?;

        // Grow it; the contents must survive and the block may move.
        a.mov(rcx, rbx)?;
        a.mov(edx, 512u32)?;
        a.mov(rax, realloc)?;
        a.call(rax)?;
        a.mov(rbx, rax)?;
        a.movzx(esi, byte_ptr(rbx))?;

        // CoTaskMemRealloc(p, 0) frees and answers NULL.
        a.mov(rcx, rbx)?;
        a.xor(edx, edx)?;
        a.mov(rax, realloc)?;
        a.call(rax)?;
        a.mov(rcx, DATA)?;
        a.mov(qword_ptr(rcx), rax)?;

        // And a null free is a documented no-op rather than a fault.
        a.xor(ecx, ecx)?;
        a.mov(rax, free)?;
        a.call(rax)?;

        a.mov(eax, esi)?;
        a.add(rsp, 0x28)?;
        a.pop(rsi)?;
        a.pop(rbx)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x77,
        "CoTaskMemRealloc(NULL, 32) must allocate, and growing the block must keep what it held"
    );
    assert_eq!(
        read_u64(&mut executor, DATA),
        0,
        "CoTaskMemRealloc(p, 0) frees the block and answers NULL, which is success — the old \
         pointer would be a dangling block and an error code would be a lie"
    );
}

/// `CoTaskMemFree` of a pointer this heap never handed out fails loudly.
///
/// The same call `LocalFree` and `HeapFree` make, and for the same reason: on
/// Windows that is heap corruption rather than a documented failure, so there
/// is no answer to copy and the honest thing is to stop, naming the API.
#[test]
fn co_task_mem_free_of_a_pointer_from_nowhere_fails_loudly() {
    let mut executor = executor();
    let free = trampoline(&mut executor, "CoTaskMemFree");

    let body = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(rcx, 0xfeed_faceu64)?;
        a.mov(rax, free)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("CoTaskMemFree") && error.contains("feedface"),
        "the failure must name the API and the pointer, but said: {error}"
    );
}

/// `GetModuleHandleExA` — the ANSI half of the pair, which until this case
/// existed was reached by exactly one thing: `win32_abi_test.rs`'s arity sweep,
/// which picks *a* name per registered argument count out of the environment
/// and therefore never names the one it picks.
///
/// `api_census.rs` counts that as a call with nothing behind it, and it was
/// right to: the sweep measures the pop and nothing else, so the ANSI string
/// read — the only thing that differs between this and `GetModuleHandleExW` —
/// had no check at all. Adding a shim whose count happened to sort ahead of it
/// alphabetically took the sweep's call away and made the gap visible, which is
/// what that ratchet is for.
///
/// The two forms are asked the *same* question in the same run, so the ANSI
/// answer is compared against the wide one rather than against a base address
/// this file wrote down.
#[test]
fn get_module_handle_ex_a_answers_through_its_out_parameter_like_the_wide_form() {
    let mut executor = executor();
    let ex_a = trampoline(&mut executor, "GetModuleHandleExA");
    let ex_w = trampoline(&mut executor, "GetModuleHandleExW");

    write_c_string(&mut executor, DATA, "kernel32.dll");
    write_wide_string(&mut executor, DATA + 0x40, "kernel32.dll");

    let body = assemble(|a| {
        a.push(rsi)?;
        a.sub(rsp, 0x30)?;

        // GetModuleHandleExA(0, "kernel32.dll", &out_a)
        a.xor(ecx, ecx)?;
        a.mov(rdx, DATA)?;
        a.mov(r8, DATA + 0x100)?;
        a.mov(rax, ex_a)?;
        a.call(rax)?;
        a.mov(esi, eax)?;

        // GetModuleHandleExW(0, L"kernel32.dll", &out_w)
        a.xor(ecx, ecx)?;
        a.mov(rdx, DATA + 0x40)?;
        a.mov(r8, DATA + 0x108)?;
        a.mov(rax, ex_w)?;
        a.call(rax)?;
        a.and(esi, eax)?;

        a.mov(eax, esi)?;
        a.add(rsp, 0x30)?;
        a.pop(rsi)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        1,
        "both forms must report TRUE for a module the dump contains"
    );
    let ansi = read_u64(&mut executor, DATA + 0x100);
    let wide = read_u64(&mut executor, DATA + 0x108);
    assert_eq!(
        ansi, wide,
        "the ANSI form must resolve the same module as the wide one — the only difference between \
         them is which string reader runs, and a shim that read the wrong width would answer NULL \
         or a neighbouring module here"
    );
    assert_eq!(
        ansi, 0x7ff8_1000_0000,
        "and it must be kernel32's base as the fixture's module list records it"
    );
}

// ---------------------------------------------------------------------------
// The kernel object table
//
// Every case below is the *guest* calling the API through its trampoline, with
// the arguments marshalled by the real `setup_fastcall` path, so a handler that
// read its arguments in the wrong order or answered from the wrong state fails
// here even if this file's own idea of the answer agreed with it.
//
// The values are not this file's invention either: `winapi_host_oracle.rs`
// takes the same measurements against the real `kernel32` and requires the two
// to agree. What is here is the *reachability* half — that a guest can create,
// signal, wait on, duplicate and close an object through the trampoline at all.
// ---------------------------------------------------------------------------

/// A body that jumps straight to `target` rather than calling it.
///
/// A tail jump and not a `call`, and the difference is load-bearing: a thunk
/// that pushed a return address of its own would move RSP, and every argument
/// past the fourth — which lives on the caller's stack at `[entry_rsp + 0x28]`
/// — would then be read from the wrong slot. `DuplicateHandle` has seven
/// arguments and `CreateSemaphoreExW` six, so three of the APIs below are
/// exactly the case a forwarding `call` gets wrong. Jumping leaves the frame
/// the executor built untouched, and the trampoline's hand-rolled `ret`
/// returns straight to the executor.
fn tail_thunk(target: u64) -> Vec<u8> {
    assemble(|a| {
        a.mov(rax, target)?;
        a.jmp(rax)
    })
}

/// Call one emulated API with `args`, through its trampoline, exactly as
/// compiled guest code would.
fn call_api(
    executor: &mut FunctionExecutor<'_>,
    name: &str,
    args: Vec<ArgumentType>,
) -> Result<u64> {
    let target = trampoline(executor, name);
    let body = tail_thunk(target);
    run_with(executor, &body, args)
}

/// [`run`], with arguments.
fn run_with(
    executor: &mut FunctionExecutor<'_>,
    body: &[u8],
    args: Vec<ArgumentType>,
) -> Result<u64> {
    executor.vm_context.engine.memory.write(CODE, body)?;
    executor.execute_function(CODE, args)?;
    Ok(executor.get_return_value())
}

/// Shorthand for an integer argument, which is what every parameter in this
/// section is: a `HANDLE`, a `DWORD`, a `LONG` or a `BOOL`.
fn int(value: u64) -> ArgumentType {
    ArgumentType::Integer(value)
}

/// The handle table this run built, for the assertions that are about the
/// bookkeeping rather than about a return value.
fn objects<'a>(executor: &'a mut FunctionExecutor<'_>) -> &'a HandleTable {
    &executor.windows_environment().unwrap().state().objects
}

/// The four numeric properties a `HANDLE` has to have, asserted where a guest
/// would see them: on the value the API actually returned.
fn assert_looks_like_a_handle(handle: u64) {
    assert_ne!(
        handle, 0,
        "NULL is CreateEventW's failure value, not a handle"
    );
    assert_ne!(
        handle, INVALID_HANDLE_VALUE,
        "-1 is a different failure value again"
    );
    assert!(
        handle.is_multiple_of(4),
        "{handle:#x} is not a multiple of four, so any guest that masks the low two bits — which \
         is what real code does, because the kernel reserves them for user-mode tagging — sees a \
         different handle"
    );
    assert!(
        handle <= u64::from(u32::MAX),
        "{handle:#x} does not fit in the four bytes a 32-bit guest holds a HANDLE in"
    );
}

#[test]
fn an_event_is_created_unsignalled_set_reset_and_closed() {
    let mut executor = executor();

    // Manual reset, initially unsignalled, unnamed.
    let event = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(0)],
    )
    .unwrap();
    assert_looks_like_a_handle(event);

    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT),
        "a zero-timeout wait on an unsignalled event is a poll, and the poll says no"
    );

    assert_eq!(
        call_api(&mut executor, "SetEvent", vec![int(event)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0),
        "a manual-reset event stays signalled: the wait that takes it does not clear it"
    );

    assert_eq!(
        call_api(&mut executor, "ResetEvent", vec![int(event)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT)
    );

    assert_eq!(objects(&mut executor).live_handles(), 1);
    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(event)]).unwrap(),
        1
    );
    assert_eq!(
        objects(&mut executor).live_handles(),
        0,
        "the close must actually take the handle out of the table, not only answer TRUE"
    );
}

#[test]
fn an_auto_reset_event_is_consumed_by_the_wait_that_takes_it() {
    let mut executor = executor();

    // Auto reset, initially signalled.
    let event = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(0), int(1), int(0)],
    )
    .unwrap();

    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT),
        "the first wait consumed it; an auto-reset event satisfies exactly one waiter"
    );
    assert_eq!(
        call_api(&mut executor, "SetEvent", vec![int(event)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
}

#[test]
fn create_event_ex_w_reads_its_two_booleans_out_of_the_flags_word() {
    // The reason this is a separate handler and not an alias: `CreateEventW`'s
    // second argument is `bManualReset` and `CreateEventExW`'s is the *name*.
    // A shared body would read a flags word as a boolean and a name pointer as
    // one too.
    let mut executor = executor();

    let signalled = call_api(
        &mut executor,
        "CreateEventExW",
        vec![
            int(0),
            int(0),
            int(u64::from(
                CREATE_EVENT_MANUAL_RESET | CREATE_EVENT_INITIAL_SET,
            )),
            int(0x1F0003),
        ],
    )
    .unwrap();
    assert_looks_like_a_handle(signalled);
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(signalled), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );

    let plain = call_api(
        &mut executor,
        "CreateEventExW",
        vec![int(0), int(0), int(0), int(0x1F0003)],
    )
    .unwrap();
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(plain), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT),
        "no CREATE_EVENT_INITIAL_SET means unsignalled"
    );
    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(plain)]).unwrap(),
        1
    );
}

#[test]
fn a_second_create_of_a_named_event_finds_the_first_and_says_so() {
    let mut executor = executor();
    write_wide_string(&mut executor, DATA, "shared-event");

    let first = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(DATA)],
    )
    .unwrap();
    assert_looks_like_a_handle(first);

    let second = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(DATA)],
    )
    .unwrap();
    assert_ne!(
        first, second,
        "two handles to one object, not one handle handed out twice"
    );
    assert_eq!(
        call_api(&mut executor, "GetLastError", vec![]).unwrap(),
        u64::from(ERROR_ALREADY_EXISTS),
        "ERROR_ALREADY_EXISTS is the only way a caller learns it opened rather than created, so a \
         success that cleared it would leave a guest initialising a shared object twice"
    );

    let opened = call_api(
        &mut executor,
        "OpenEventW",
        vec![int(0x1F0003), int(0), int(DATA)],
    )
    .unwrap();
    assert_looks_like_a_handle(opened);

    // One object behind three handles: signalling through one is visible
    // through the others.
    assert_eq!(
        call_api(&mut executor, "SetEvent", vec![int(first)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(opened), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
    assert_eq!(objects(&mut executor).live_objects(), 1);
    assert_eq!(objects(&mut executor).live_handles(), 3);
}

#[test]
fn create_event_a_takes_an_ansi_name_that_the_wide_spelling_then_finds() {
    let mut executor = executor();
    write_c_string(&mut executor, DATA, "ansi-named-event");
    write_wide_string(&mut executor, DATA + 0x80, "ansi-named-event");

    let created = call_api(
        &mut executor,
        "CreateEventA",
        vec![int(0), int(1), int(1), int(DATA)],
    )
    .unwrap();
    assert_looks_like_a_handle(created);

    // The A and W spellings name one namespace, which is what makes reading
    // the ANSI string with the wrong reader visible: a wide read of an ANSI
    // buffer produces a different name and this lookup then fails.
    let opened = call_api(
        &mut executor,
        "OpenEventW",
        vec![int(0x1F0003), int(0), int(DATA + 0x80)],
    )
    .unwrap();
    assert_looks_like_a_handle(opened);
    assert_eq!(objects(&mut executor).live_objects(), 1);
}

#[test]
fn opening_a_name_no_object_holds_answers_null_with_error_file_not_found() {
    // Not a plausible zero: this machine's object namespace is exactly what
    // this run created, so "no such object" is a fact about it.
    let mut executor = executor();
    write_wide_string(&mut executor, DATA, "nothing-holds-this");

    for name in ["OpenEventW", "OpenMutexW", "OpenSemaphoreW"] {
        assert_eq!(
            call_api(&mut executor, name, vec![int(0x1F0003), int(0), int(DATA)]).unwrap(),
            0,
            "{name} must answer NULL for a name nothing holds"
        );
        assert_eq!(
            call_api(&mut executor, "GetLastError", vec![]).unwrap(),
            u64::from(ERROR_FILE_NOT_FOUND),
            "{name} must say why"
        );
    }
}

#[test]
fn a_mutex_is_recursive_and_each_release_matches_one_acquisition() {
    let mut executor = executor();

    let mutex = call_api(&mut executor, "CreateMutexW", vec![int(0), int(0), int(0)]).unwrap();
    assert_looks_like_a_handle(mutex);

    assert_eq!(
        call_api(&mut executor, "ReleaseMutex", vec![int(mutex)]).unwrap(),
        0,
        "a mutex nothing holds cannot be released"
    );
    assert_eq!(
        call_api(&mut executor, "GetLastError", vec![]).unwrap(),
        u64::from(ERROR_NOT_OWNER)
    );

    // Two acquisitions, two releases, and the third fails: with one thread,
    // "owned" and "owned by me" are the same statement, so a wait on an owned
    // mutex is the recursive acquisition Windows also grants immediately.
    for _ in 0..2 {
        assert_eq!(
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![int(mutex), int(0)]
            )
            .unwrap(),
            u64::from(WAIT_OBJECT_0)
        );
    }
    for _ in 0..2 {
        assert_eq!(
            call_api(&mut executor, "ReleaseMutex", vec![int(mutex)]).unwrap(),
            1
        );
    }
    assert_eq!(
        call_api(&mut executor, "ReleaseMutex", vec![int(mutex)]).unwrap(),
        0
    );
    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(mutex)]).unwrap(),
        1
    );
}

#[test]
fn create_mutex_a_and_the_ex_form_reach_the_same_named_mutex() {
    let mut executor = executor();
    write_c_string(&mut executor, DATA, "shared-mutex");
    write_wide_string(&mut executor, DATA + 0x80, "shared-mutex");

    // `CreateMutexA(attrs, bInitialOwner, name)` — three arguments, the owner
    // flag in position one.
    let ansi = call_api(
        &mut executor,
        "CreateMutexA",
        vec![int(0), int(1), int(DATA)],
    )
    .unwrap();
    assert_looks_like_a_handle(ansi);

    // `CreateMutexExW(attrs, name, flags, access)` — four, with the owner flag
    // moved into `dwFlags` and the name where the boolean used to be.
    let wide = call_api(
        &mut executor,
        "CreateMutexExW",
        vec![int(0), int(DATA + 0x80), int(0), int(0x1F0001)],
    )
    .unwrap();
    assert_ne!(ansi, wide);
    assert_eq!(
        call_api(&mut executor, "GetLastError", vec![]).unwrap(),
        u64::from(ERROR_ALREADY_EXISTS),
        "the Ex form must find the object the A form created, which it can only do if its name is \
         read from argument one rather than from argument two"
    );

    let opened = call_api(
        &mut executor,
        "OpenMutexW",
        vec![int(0x1F0001), int(0), int(DATA + 0x80)],
    )
    .unwrap();
    assert_looks_like_a_handle(opened);
    assert_eq!(objects(&mut executor).live_objects(), 1);

    // `bInitialOwner` was set on the A form, so exactly one release succeeds.
    assert_eq!(
        call_api(&mut executor, "ReleaseMutex", vec![int(opened)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(&mut executor, "ReleaseMutex", vec![int(opened)]).unwrap(),
        0
    );
}

#[test]
fn a_semaphore_counts_down_on_a_wait_and_refuses_to_pass_its_maximum() {
    let mut executor = executor();

    // `CreateSemaphoreW(attrs, initial=1, maximum=2, name=NULL)`.
    let semaphore = call_api(
        &mut executor,
        "CreateSemaphoreW",
        vec![int(0), int(1), int(2), int(0)],
    )
    .unwrap();
    assert_looks_like_a_handle(semaphore);

    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(semaphore), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(semaphore), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT),
        "a semaphore at zero is not signalled"
    );

    // The previous count is an out-parameter, and it is written only on
    // success — a guest that reads it after a failure must find what it put
    // there.
    executor
        .vm_context
        .engine
        .memory
        .write_u32(DATA, 0xdead_beef)
        .unwrap();
    assert_eq!(
        call_api(
            &mut executor,
            "ReleaseSemaphore",
            vec![int(semaphore), int(2), int(DATA)]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        read_u32(&mut executor, DATA),
        0,
        "the count before the release"
    );

    executor
        .vm_context
        .engine
        .memory
        .write_u32(DATA, 0xdead_beef)
        .unwrap();
    assert_eq!(
        call_api(
            &mut executor,
            "ReleaseSemaphore",
            vec![int(semaphore), int(1), int(DATA)]
        )
        .unwrap(),
        0,
        "the maximum is a ceiling and passing it is refused rather than clamped"
    );
    assert_eq!(
        call_api(&mut executor, "GetLastError", vec![]).unwrap(),
        u64::from(ERROR_TOO_MANY_POSTS)
    );
    assert_eq!(
        read_u32(&mut executor, DATA),
        0xdead_beef,
        "a failed release must leave the out-parameter exactly as the guest had it"
    );
}

#[test]
fn create_semaphore_ex_w_keeps_the_counts_where_the_plain_form_has_them() {
    // Unlike the event's and the mutex's `Ex` forms, this one moves nothing:
    // it appends two arguments. Six of them, `_CreateSemaphoreExW@24`, and a
    // handler that read them like `CreateEventExW`'s would take the initial
    // count as a name pointer.
    let mut executor = executor();
    write_wide_string(&mut executor, DATA, "shared-semaphore");

    let semaphore = call_api(
        &mut executor,
        "CreateSemaphoreExW",
        vec![int(0), int(0), int(3), int(DATA), int(0), int(0x1F0003)],
    )
    .unwrap();
    assert_looks_like_a_handle(semaphore);

    let opened = call_api(
        &mut executor,
        "OpenSemaphoreW",
        vec![int(0x1F0003), int(0), int(DATA)],
    )
    .unwrap();
    assert_looks_like_a_handle(opened);

    // Initial count zero, so the wait times out until something releases.
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(opened), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT)
    );
    assert_eq!(
        call_api(
            &mut executor,
            "ReleaseSemaphore",
            vec![int(semaphore), int(3), int(0)]
        )
        .unwrap(),
        1,
        "a NULL lpPreviousCount is documented as optional, so it must not be an error"
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(opened), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
}

#[test]
fn wait_for_multiple_objects_answers_the_index_of_the_one_it_took() {
    let mut executor = executor();

    // Two auto-reset events, only the second signalled.
    let first = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(0), int(0), int(0)],
    )
    .unwrap();
    let second = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(0), int(1), int(0)],
    )
    .unwrap();
    let array = DATA;
    executor
        .vm_context
        .engine
        .memory
        .write_u64(array, first)
        .unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write_u64(array + 8, second)
        .unwrap();

    assert_eq!(
        call_api(
            &mut executor,
            "WaitForMultipleObjects",
            vec![int(2), int(array), int(0), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0) + 1,
        "the answer is WAIT_OBJECT_0 plus the index, and the index is the one that was signalled"
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(first), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT),
        "the object that was not taken must be untouched"
    );

    // `bWaitAll` is all-or-nothing, and the check comes before any
    // acquisition: a wait that cannot be satisfied consumes nothing.
    assert_eq!(
        call_api(&mut executor, "SetEvent", vec![int(second)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForMultipleObjects",
            vec![int(2), int(array), int(1), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT)
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForMultipleObjects",
            vec![int(2), int(array), int(0), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0) + 1,
        "the failed wait-all must not have consumed the one signal there was"
    );
}

#[test]
fn a_count_outside_one_to_maximum_wait_objects_is_wait_failed() {
    let mut executor = executor();
    let event = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(1), int(0)],
    )
    .unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write_u64(DATA, event)
        .unwrap();

    for count in [0u64, u64::from(MAXIMUM_WAIT_OBJECTS) + 1] {
        assert_eq!(
            call_api(
                &mut executor,
                "WaitForMultipleObjectsEx",
                vec![int(count), int(DATA), int(0), int(0), int(0)]
            )
            .unwrap(),
            u64::from(WAIT_FAILED),
            "a count of {count} is outside 1..={MAXIMUM_WAIT_OBJECTS}"
        );
        assert_eq!(
            call_api(&mut executor, "GetLastError", vec![]).unwrap(),
            u64::from(ERROR_INVALID_PARAMETER)
        );
    }

    // And the alertable forms answer exactly as the plain ones do: the other
    // outcome `bAlertable` enables is WAIT_IO_COMPLETION, and this environment
    // has no APC queue for anything to have been queued on.
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObjectEx",
            vec![int(event), int(0), int(1)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForMultipleObjectsEx",
            vec![int(1), int(DATA), int(1), int(0), int(1)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
}

#[test]
fn an_infinite_wait_on_an_unsignalled_object_stops_the_run_rather_than_answering() {
    // The decision the whole module turns on. There is one instruction stream,
    // so nothing can signal the event while this call is blocked; on Windows
    // the call does not return, and there is no value here that is not a lie.
    let mut executor = executor();
    let event = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(0)],
    )
    .unwrap();

    let error = call_api(
        &mut executor,
        "WaitForSingleObject",
        vec![int(event), int(u64::from(INFINITE))],
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("WaitForSingleObject") && error.contains("INFINITE"),
        "the refusal must name the API and the reason, but said: {error}"
    );
    assert!(
        error.contains(&format!("{event:#x}")),
        "and it must name the object that was waited on, or a run that stops in a wait cannot be \
         told from any other; said: {error}"
    );
}

#[test]
fn a_finite_wait_that_expires_advances_the_emulated_clock_by_the_interval() {
    // Case 3: the wait *provably* expires, because the only code that could
    // signal the event is the code blocked in the wait. The clock moves the
    // way `Sleep` moves it, so a guest timing its own wait sees the interval it
    // asked for, and the run itself takes no longer.
    let mut executor = executor();
    let event = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(0)],
    )
    .unwrap();

    let before = call_api(&mut executor, "GetTickCount64", vec![]).unwrap();
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(500)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT)
    );
    let after = call_api(&mut executor, "GetTickCount64", vec![]).unwrap();
    assert!(
        after >= before + 500,
        "a 500 ms wait that timed out must move the emulated clock by at least 500 ms, but it \
         went from {before} to {after}"
    );
}

#[test]
fn closing_a_handle_twice_is_false_and_names_the_reason() {
    // Windows raises STATUS_INVALID_HANDLE on a double close only under a
    // debugger, and nothing is attached to this guest, so FALSE with
    // ERROR_INVALID_HANDLE is what a machine in this state answers.
    let mut executor = executor();
    let event = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(0)],
    )
    .unwrap();

    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(event)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(event)]).unwrap(),
        0,
        "the second close must fail: the handle is this table's and is gone"
    );
    assert_eq!(
        call_api(&mut executor, "GetLastError", vec![]).unwrap(),
        u64::from(ERROR_INVALID_HANDLE)
    );

    // And a wait on it is WAIT_FAILED rather than a timeout, because the guest
    // is waiting on something it already released.
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(event), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_FAILED)
    );
    assert_eq!(
        call_api(&mut executor, "SetEvent", vec![int(event)]).unwrap(),
        0
    );
}

#[test]
fn nt_close_answers_a_status_where_close_handle_answers_a_bool() {
    // The same table under `ntdll`'s own name, and the values are *inverted*:
    // STATUS_SUCCESS is zero where CloseHandle's success is one.
    let mut executor = executor();
    let event = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(0)],
    )
    .unwrap();

    assert_eq!(
        call_api(&mut executor, "NtClose", vec![int(event)]).unwrap(),
        0,
        "STATUS_SUCCESS"
    );
    assert_eq!(objects(&mut executor).live_handles(), 0);
    assert_eq!(
        call_api(&mut executor, "NtClose", vec![int(event)]).unwrap(),
        u64::from(STATUS_INVALID_HANDLE),
        "and a double close is a status, not a FALSE"
    );
}

#[test]
fn a_duplicate_outlives_the_handle_it_was_made_from() {
    // Seven arguments, three of them past the register bank, so this case is
    // also the check that the tail-jump thunk hands the stack arguments over
    // where the callee looks for them.
    let mut executor = executor();
    let source = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(1), int(0)],
    )
    .unwrap();

    assert_eq!(
        call_api(
            &mut executor,
            "DuplicateHandle",
            vec![
                int(CURRENT_PROCESS_HANDLE),
                int(source),
                int(CURRENT_PROCESS_HANDLE),
                int(DATA),
                int(0),
                int(0),
                int(u64::from(DUPLICATE_SAME_ACCESS)),
            ]
        )
        .unwrap(),
        1
    );
    let duplicate = read_u64(&mut executor, DATA);
    assert_looks_like_a_handle(duplicate);
    assert_ne!(
        duplicate, source,
        "a duplicate is a second handle, not the same one"
    );
    assert_eq!(objects(&mut executor).live_objects(), 1);
    assert_eq!(objects(&mut executor).live_handles(), 2);

    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(source)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(duplicate), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0),
        "the object must survive its first handle, which is the whole difference between a \
         reference-counted object table and a map from handle to state"
    );
}

#[test]
fn duplicating_a_pseudo_handle_is_refused_by_name() {
    // The idiom exists to turn -2 into a handle that is *not* -2 and that
    // CloseHandle really closes. This table has no thread object to give one
    // for, and handing the pseudo-handle back would make a guest comparing the
    // two find them equal where Windows finds them different.
    let mut executor = executor();
    let error = call_api(
        &mut executor,
        "DuplicateHandle",
        vec![
            int(CURRENT_PROCESS_HANDLE),
            int(CURRENT_THREAD_HANDLE),
            int(CURRENT_PROCESS_HANDLE),
            int(DATA),
            int(0),
            int(0),
            int(u64::from(DUPLICATE_SAME_ACCESS)),
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("DuplicateHandle") && error.contains("pseudo-handle"),
        "the refusal must name the API and what it could not do, but said: {error}"
    );
}

#[test]
fn protect_from_close_is_state_the_close_honours() {
    let mut executor = executor();
    let event = call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(0)],
    )
    .unwrap();

    executor
        .vm_context
        .engine
        .memory
        .write_u32(DATA, 0xdead_beef)
        .unwrap();
    assert_eq!(
        call_api(
            &mut executor,
            "GetHandleInformation",
            vec![int(event), int(DATA)]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        read_u32(&mut executor, DATA),
        0,
        "a fresh handle carries no flags"
    );

    assert_eq!(
        call_api(
            &mut executor,
            "SetHandleInformation",
            vec![
                int(event),
                int(u64::from(HANDLE_FLAG_PROTECT_FROM_CLOSE)),
                int(u64::from(HANDLE_FLAG_PROTECT_FROM_CLOSE)),
            ]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        call_api(
            &mut executor,
            "GetHandleInformation",
            vec![int(event), int(DATA)]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        read_u32(&mut executor, DATA),
        HANDLE_FLAG_PROTECT_FROM_CLOSE
    );

    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(event)]).unwrap(),
        0,
        "the flag is not a stored bit nothing reads: it is what stops the close"
    );
    assert_eq!(
        call_api(&mut executor, "GetLastError", vec![]).unwrap(),
        u64::from(ERROR_INVALID_HANDLE)
    );
    assert_eq!(objects(&mut executor).live_handles(), 1);
}

#[test]
fn a_pseudo_handle_closes_without_effect_and_never_satisfies_a_wait() {
    // Waiting on either is waiting for this process or this thread to exit,
    // and neither has. Closing either is documented as having no effect.
    let mut executor = executor();

    for pseudo in [CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE] {
        assert_eq!(
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![int(pseudo), int(0)]
            )
            .unwrap(),
            u64::from(WAIT_TIMEOUT)
        );
        assert_eq!(
            call_api(&mut executor, "CloseHandle", vec![int(pseudo)]).unwrap(),
            1,
            "closing a pseudo-handle succeeds and does nothing"
        );
    }

    // And an INFINITE wait on one still stops the run, naming which it was —
    // the pseudo-handles are not an exception to the rule, they are an object
    // that is never signalled.
    let error = call_api(
        &mut executor,
        "WaitForSingleObject",
        vec![int(CURRENT_THREAD_HANDLE), int(u64::from(INFINITE))],
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("current thread"),
        "the refusal must say what was waited on, but said: {error}"
    );
}

#[test]
fn a_handle_this_table_never_issued_stops_the_run_rather_than_reporting_a_state() {
    // The third arm of the status split, and the reason the numbering matters:
    // a handle from the dumped process's own table names an object whose state
    // is not knowable here, so there is no answer to give.
    let mut executor = executor();

    for (api, args) in [
        ("SetEvent", vec![int(0x1234)]),
        ("CloseHandle", vec![int(0x1234)]),
        ("ReleaseMutex", vec![int(0x1234)]),
    ] {
        let error = call_api(&mut executor, api, args).unwrap_err().to_string();
        assert!(
            error.contains(api) && error.contains("1234"),
            "{api} must name itself and the handle, but said: {error}"
        );
    }
}

#[test]
fn the_handle_table_exercised_by_this_file_holds_all_three_kinds_of_object() {
    // The floor under "how much of the table did a test actually touch". A
    // version of this file that only ever created events would leave the mutex
    // and semaphore state checked by nothing, and every other assertion here
    // would still pass.
    let mut executor = executor();
    call_api(
        &mut executor,
        "CreateEventW",
        vec![int(0), int(1), int(0), int(0)],
    )
    .unwrap();
    call_api(&mut executor, "CreateMutexW", vec![int(0), int(0), int(0)]).unwrap();
    call_api(
        &mut executor,
        "CreateSemaphoreW",
        vec![int(0), int(1), int(1), int(0)],
    )
    .unwrap();

    assert_eq!(
        objects(&mut executor).kinds_in_use(),
        vec![ObjectKind::Event, ObjectKind::Mutex, ObjectKind::Semaphore],
        "all three object kinds must be reachable from a guest, not only the one the wait rules \
         were written against"
    );
}

// ---------------------------------------------------------------------------
// Handles seeded from the dump's own handle table
// ---------------------------------------------------------------------------

/// The handle table a dump of the process would carry, as
/// `MinidumpLoader::handles` hands it over: values a real process holds
/// (small multiples of four), the kernel's type names, NT paths.
const DUMPED_EVENT: u64 = 0x118;
const DUMPED_MUTEX: u64 = 0x11c;
const DUMPED_SEMAPHORE: u64 = 0x120;
const DUMPED_FILE: u64 = 0x4;
/// A value the table never lists, at the same scale as the ones it does.
const NOT_IN_THE_DUMP: u64 = 0x124;

/// [`BareProcess`] with a handle table: what a dump written with
/// `MiniDumpWithHandleData` answers through `ProcessTrait::handles`.
struct DumpedProcess;

impl ProcessTrait for DumpedProcess {
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo> {
        PROCESS.get_module_by_name(name)
    }
    fn get_module_base_address(&self, name: &str) -> Option<u64> {
        PROCESS.get_module_base_address(name)
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        PROCESS.list_modules()
    }
    fn find_module_for_address(&self, address: u64) -> Option<rdex::ModuleHit> {
        PROCESS.find_module_for_address(address)
    }
    fn create_memory(&self) -> Result<VmMemory> {
        PROCESS.create_memory()
    }
    fn get_teb_address(&self) -> Result<u64> {
        PROCESS.get_teb_address()
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        PROCESS.get_architecture()
    }
    fn handles(&self) -> Vec<HandleEntry> {
        let entry = |handle, type_name: &str, object_name: &str| HandleEntry {
            handle,
            type_name: type_name.to_string(),
            object_name: object_name.to_string(),
            attributes: 0,
            granted_access: 0x1f_0003,
        };
        vec![
            entry(DUMPED_FILE, "File", ""),
            entry(
                DUMPED_EVENT,
                "Event",
                "\\Sessions\\1\\BaseNamedObjects\\dumped-event",
            ),
            entry(DUMPED_MUTEX, "Mutant", ""),
            entry(DUMPED_SEMAPHORE, "Semaphore", ""),
        ]
    }
}

static DUMPED: DumpedProcess = DumpedProcess;

/// [`executor`], over the process that has a handle table.
fn executor_over_a_dump_with_handles() -> FunctionExecutor<'static> {
    let mut executor = FunctionExecutor::new(&DUMPED).unwrap();
    executor.install_windows_environment().unwrap();
    let memory = &mut executor.vm_context.engine.memory;
    memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    memory
        .map(TEB, TEB_SIZE, Permission::READ | Permission::WRITE)
        .unwrap();
    executor
}

/// A `HANDLE` the dumped process held to an event answers the guest exactly
/// as one the guest created would — at the dump's own value, which is the
/// point: the value came out of the dump's memory, not out of this table.
///
/// Before the seed existed every one of these calls stopped the run as a
/// handle from nowhere; rule-3 probe: with the seed call removed from
/// `install_windows_environment`, the first assertion here is the red one.
#[test]
fn a_seeded_event_handle_answers_the_guest_like_one_it_created() {
    let mut executor = executor_over_a_dump_with_handles();
    assert_eq!(
        objects(&mut executor).status(DUMPED_EVENT),
        HandleStatus::Live(ObjectKind::Event),
        "the dump's event handle must be live at the dump's value after install"
    );
    assert_eq!(
        objects(&mut executor).name_of(DUMPED_EVENT),
        Some("dumped-event")
    );

    // The seeded state: unsignalled, so the poll says no...
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(DUMPED_EVENT), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT),
        "a seeded event is unsignalled: nothing recorded that it fired"
    );
    // ...and manual-reset, so once the guest sets it, it stays set.
    assert_eq!(
        call_api(&mut executor, "SetEvent", vec![int(DUMPED_EVENT)]).unwrap(),
        1
    );
    for _ in 0..2 {
        assert_eq!(
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![int(DUMPED_EVENT), int(0)]
            )
            .unwrap(),
            u64::from(WAIT_OBJECT_0),
            "a seeded event is manual-reset: the wait that takes it does not clear it"
        );
    }

    // The Win32 name finds the seeded object, and a second handle to it is
    // one of this table's own.
    write_wide_string(&mut executor, DATA, "dumped-event");
    let opened = call_api(
        &mut executor,
        "OpenEventW",
        vec![int(0x1f_0003), int(0), int(DATA)],
    )
    .unwrap();
    assert_looks_like_a_handle(opened);
    assert_eq!(
        call_api(&mut executor, "ResetEvent", vec![int(opened)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(DUMPED_EVENT), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT),
        "the handle OpenEventW returned and the dump's handle must name one event"
    );

    // Closing: once succeeds, twice is the error a closed handle deserves —
    // not the loud stop a handle from nowhere gets.
    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(DUMPED_EVENT)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(DUMPED_EVENT)]).unwrap(),
        0
    );
    assert_eq!(
        call_api(&mut executor, "GetLastError", vec![]).unwrap(),
        u64::from(ERROR_INVALID_HANDLE),
        "a seeded handle closed twice is a closed handle, not an unknown one"
    );
    assert_eq!(
        objects(&mut executor).status(DUMPED_EVENT),
        HandleStatus::Closed
    );
    assert_eq!(
        objects(&mut executor).event_is_signalled(opened),
        Some(false),
        "the event outlives the dump's handle while the guest's own is open"
    );
}

/// The other two modelled kinds seed with the state `adopt`'s doc chooses:
/// a mutex nobody owns, which the one thread takes at once; a semaphore at
/// zero, which a wait polls as unsignalled and a release raises.
#[test]
fn a_seeded_mutex_is_unowned_and_a_seeded_semaphore_starts_at_zero() {
    let mut executor = executor_over_a_dump_with_handles();
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(DUMPED_MUTEX), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0),
        "an unowned mutex is signalled to the one thread"
    );
    assert_eq!(
        objects(&mut executor).mutex_recursion(DUMPED_MUTEX),
        Some(1)
    );
    assert_eq!(
        call_api(&mut executor, "ReleaseMutex", vec![int(DUMPED_MUTEX)]).unwrap(),
        1
    );
    assert_eq!(
        call_api(&mut executor, "ReleaseMutex", vec![int(DUMPED_MUTEX)]).unwrap(),
        0,
        "released once more than taken is ERROR_NOT_OWNER, as for any mutex"
    );

    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(DUMPED_SEMAPHORE), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_TIMEOUT),
        "a seeded semaphore starts at zero"
    );
    assert_eq!(
        call_api(
            &mut executor,
            "ReleaseSemaphore",
            vec![int(DUMPED_SEMAPHORE), int(2), int(DATA)]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        read_u32(&mut executor, DATA),
        0,
        "the previous count was zero"
    );
    assert_eq!(
        call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![int(DUMPED_SEMAPHORE), int(0)]
        )
        .unwrap(),
        u64::from(WAIT_OBJECT_0)
    );
}

/// A handle to a type this table does not model — a `File` here — closes
/// exactly, and refuses everything else **naming the type**, which is the
/// difference between "the dump held a File handle and a File cannot be
/// waited on here" and "a handle from nowhere".
#[test]
fn a_seeded_foreign_handle_closes_and_refuses_a_wait_by_its_type_name() {
    let mut executor = executor_over_a_dump_with_handles();
    assert_eq!(
        objects(&mut executor).status(DUMPED_FILE),
        HandleStatus::Live(ObjectKind::Foreign)
    );
    assert_eq!(
        objects(&mut executor).foreign_type(DUMPED_FILE),
        Some("File")
    );

    for api in ["WaitForSingleObject", "WaitForSingleObjectEx"] {
        let error = call_api(&mut executor, api, vec![int(DUMPED_FILE), int(0), int(0)])
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("File handle from the dump") && error.contains("0x4"),
            "{api} on a File handle must refuse naming the type and the handle, but said: {error}"
        );
        assert!(
            !error.contains("not produced by this environment"),
            "a seeded handle is not a handle from nowhere: {error}"
        );
    }
    // The array wait checks every handle before touching any: the File is
    // refused by name even beside a signalled mutex.
    executor
        .vm_context
        .engine
        .memory
        .write_u64(DATA, DUMPED_MUTEX)
        .unwrap();
    executor
        .vm_context
        .engine
        .memory
        .write_u64(DATA + 8, DUMPED_FILE)
        .unwrap();
    let error = call_api(
        &mut executor,
        "WaitForMultipleObjects",
        vec![int(2), int(DATA), int(0), int(0)],
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("File handle from the dump"),
        "WaitForMultipleObjects must refuse the File by type: {error}"
    );
    assert_eq!(
        objects(&mut executor).mutex_recursion(DUMPED_MUTEX),
        Some(0),
        "and must not have taken the mutex beside it"
    );

    // A type error on a foreign handle is the answer Windows gives a type
    // error: ERROR_INVALID_HANDLE, not a stop.
    assert_eq!(
        call_api(&mut executor, "SetEvent", vec![int(DUMPED_FILE)]).unwrap(),
        0
    );
    assert_eq!(
        call_api(&mut executor, "GetLastError", vec![]).unwrap(),
        u64::from(ERROR_INVALID_HANDLE)
    );

    // Closing is the one operation with an exact answer.
    assert_eq!(
        call_api(&mut executor, "CloseHandle", vec![int(DUMPED_FILE)]).unwrap(),
        1
    );
    assert_eq!(
        objects(&mut executor).status(DUMPED_FILE),
        HandleStatus::Closed
    );
}

/// The seed changes nothing about a value the dump does not list: it is
/// still a handle from nowhere, and the run still stops naming it.
#[test]
fn a_value_the_dump_does_not_list_is_still_a_handle_from_nowhere() {
    let mut executor = executor_over_a_dump_with_handles();
    assert_eq!(
        objects(&mut executor).status(NOT_IN_THE_DUMP),
        HandleStatus::Unknown
    );
    for api in ["WaitForSingleObject", "CloseHandle", "SetEvent"] {
        let error = call_api(&mut executor, api, vec![int(NOT_IN_THE_DUMP), int(0)])
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("not produced by this environment") && error.contains("0x124"),
            "{api} on an unlisted value must stop naming it: {error}"
        );
    }
    // And a process with no handle table seeds nothing: the plain executor's
    // table is empty, as it was before the seed existed.
    let mut plain = self::executor();
    assert_eq!(objects(&mut plain).adopted_handles(), 0);
    assert_eq!(
        objects(&mut plain).status(DUMPED_EVENT),
        HandleStatus::Unknown
    );
}

#[test]
fn serviced_call_budget_is_shared_by_import_and_bound_syscall() {
    use std::{cell::Cell, rc::Rc};
    let mut e = executor();
    let hits = Rc::new(Cell::new(0u64));
    let observed = Rc::clone(&hits);
    let env = e.windows_environment().unwrap();
    let addr = env
        .register("CounterFixture", ShimAbi::stdcall(0), move |_| {
            observed.set(observed.get() + 1);
            Ok(40 + observed.get())
        })
        .unwrap();
    env.bind_syscall(0x99, "CounterFixture").unwrap();
    let import = assemble(|a| {
        a.sub(rsp, 0x28)?;
        a.mov(rax, addr)?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let bound = assemble(|a| {
        a.mov(eax, 0x99u32)?;
        a.syscall()?;
        a.ret()
    });
    e.vm_context.engine.set_call_budget(Some(2)).unwrap();
    assert_eq!(run(&mut e, &import).unwrap(), 41);
    assert_eq!(run(&mut e, &bound).unwrap(), 42);
    for body in [&bound, &import] {
        let err = run(&mut e, body).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<remu64::EmulatorError>(),
                Some(remu64::EmulatorError::BudgetExhausted {
                    resource: remu64::BudgetResource::Calls,
                    limit: 2,
                    spent: 2
                })
            ),
            "{err:#}"
        );
    }
    assert_eq!(hits.get(), 2);
    assert_eq!(e.vm_context.engine.call_budget(), Some((2, 2)));
    e.vm_context.engine.set_call_budget(None).unwrap();
    assert_eq!(run(&mut e, &bound).unwrap(), 43);
}

#[test]
fn serviced_call_budget_refuses_registered_import_before_reading_stack() {
    let mut e = executor();
    let addr = trampoline(&mut e, "GetProcessHeap");
    let engine = &mut e.vm_context.engine;
    engine.set_call_budget(Some(0)).unwrap();
    engine.reg_write(remu64::Register::RIP, addr + 1);
    engine.reg_write(remu64::Register::RSP, UNCAPTURED);
    let result = e.environment.as_mut().unwrap().on_interrupt(engine, 3, 1);
    assert!(
        matches!(
            result,
            Err(remu64::EmulatorError::BudgetExhausted {
                resource: remu64::BudgetResource::Calls,
                limit: 0,
                spent: 0
            })
        ),
        "{result:?}"
    );
    assert_eq!(engine.reg_read(remu64::Register::RSP), UNCAPTURED);
    // Admission precedes ABI marshalling. Once admitted, even its failure costs one.
    engine.set_call_budget(Some(1)).unwrap();
    assert!(matches!(
        e.environment.as_mut().unwrap().on_interrupt(engine, 3, 1),
        Err(remu64::EmulatorError::UnmappedMemory { .. })
    ));
    assert_eq!(engine.call_budget(), Some((1, 1)));
}

#[test]
fn serviced_call_budget_does_not_charge_unbound_or_unimplemented_services() {
    let mut e = executor();
    let addr = e
        .windows_environment()
        .unwrap()
        .declare("NoCounterFixture")
        .unwrap();
    e.vm_context.engine.set_call_budget(Some(0)).unwrap();
    let unbound = assemble(|a| {
        a.mov(eax, 0x99u32)?;
        a.syscall()?;
        a.ret()
    });
    let declared = assemble(|a| {
        a.mov(rax, addr)?;
        a.call(rax)?;
        a.ret()
    });
    for body in [&unbound, &declared] {
        let err = run(&mut e, body).unwrap_err();
        assert!(!matches!(
            err.downcast_ref::<remu64::EmulatorError>(),
            Some(remu64::EmulatorError::BudgetExhausted { .. })
        ));
        assert_eq!(e.vm_context.engine.call_budget(), Some((0, 0)));
    }
}

/// What Windows answers here is compared in `whole_programs/waits.c`.
#[test]
fn a_wait_that_nothing_ends_takes_its_time() {
    let mut e = executor();
    let mut call = |name, args: &[u64]| {
        let args = args.iter().map(|arg| ArgumentType::Integer(*arg));
        call_api(&mut e, name, args.collect()).unwrap() as u32
    };
    call("InitializeConditionVariable", &[DATA]);
    call("WakeConditionVariable", &[DATA]);
    call("WakeAllConditionVariable", &[DATA]);
    assert_eq!(
        call("SleepConditionVariableSRW", &[DATA, DATA + 8, 5, 0]),
        0
    );
    assert_eq!(call("SleepConditionVariableCS", &[DATA, DATA + 8, 5]), 0);
    assert_eq!(call("GetLastError", &[]), 1460);
    assert_eq!(call("WaitOnAddress", &[DATA, DATA, 8, 5]), 0);
    assert_eq!(call("WaitOnAddress", &[DATA, CODE, 1, 5]), 1);
    call("WakeByAddressSingle", &[DATA]);
    call("WakeByAddressAll", &[DATA]);
}

/// `NtCurrentTeb`, which only the 32-bit `ntdll` exports and the 32-bit compiler reads
/// inline, so no pilot reaches it: the TEB of the calling thread.
#[test]
fn ntdll_names_the_teb_of_the_caller() {
    let mut e = executor();
    assert_eq!(call_api(&mut e, "NtCurrentTeb", vec![]).unwrap(), TEB);
}

/// As above.
#[test]
fn what_is_done_once_is_done_once() {
    let mut e = executor();
    // A function that returns its second argument.
    let function = assemble(|a| {
        a.mov(rax, rdx)?;
        a.ret()
    });
    let at = CODE + 0x800;
    e.vm_context.engine.memory.write(at, &function).unwrap();
    let mut call = |name, args: &[u64]| {
        let args = args.iter().map(|arg| ArgumentType::Integer(*arg));
        call_api(&mut e, name, args.collect()).unwrap() as u32
    };
    call("InitOnceInitialize", &[DATA]);
    assert_eq!(call("InitOnceExecuteOnce", &[DATA, at, 0, 0]), 0);
    assert_eq!(call("InitOnceExecuteOnce", &[DATA, at, 1, 0]), 1);
    assert_eq!(call("InitOnceExecuteOnce", &[DATA, at, 0, 0]), 1);
    call("InitOnceInitialize", &[DATA]);
    assert_eq!(call("InitOnceBeginInitialize", &[DATA, 0, DATA + 8, 0]), 1);
    assert_eq!(call("InitOnceComplete", &[DATA, 0, 0x30]), 1);
    assert_eq!(call("InitOnceComplete", &[DATA, 0, 0x30]), 0);
}
