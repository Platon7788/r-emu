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
use rdex::winapi::{DEFAULT_TRAMPOLINE_SLOTS, ShimAbi, TebLayout};

/// The x64 TEB shape, which is what every fixture in this file builds.
///
/// Asked of [`TebLayout`] rather than written down: Stage 6.3 made the offsets
/// a function of the architecture, and a second copy here would be free to keep
/// agreeing with itself while the shim moved.
fn teb_layout() -> TebLayout {
    TebLayout::for_architecture(ProcessArchitecture::X64).unwrap()
}
use rdex::{
    ApiCall, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait, WindowsEnvironment,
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

    fn find_module_for_address(&self, _address: u64) -> Option<(String, u64, u64)> {
        None
    }

    fn create_memory(&self) -> Result<VmMemory> {
        Ok(std::rc::Rc::new(OwnedMemory::new()))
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
    write_c_string(&mut executor, DATA, "CreateRemoteThreadEx");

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
        error.contains("CreateRemoteThreadEx"),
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
fn the_kernel_debug_service_interrupt_ends_the_run_naming_the_vector() {
    let mut executor = executor();

    let body = assemble(|a| {
        // `INT 0x2D` takes its service index in EAX, not ECX. RCX is loaded
        // with a decoy so a diagnostic that prints the wrong register prints a
        // visibly wrong number rather than an accidentally right one.
        a.mov(ecx, 0xdeadu32)?;
        a.mov(eax, 3u32)?; // BREAKPOINT_PRINT
        a.int(0x2du32)?;
        a.ret()
    });

    let error = run(&mut executor, &body).unwrap_err().to_string();
    assert!(
        error.contains("debug service") && error.contains("0x2d"),
        "INT 0x2D raises an unhandled breakpoint with no debugger attached, so it must end the \
         run, but the error said: {}",
        error
    );
    assert!(
        error.contains("RAX = 0x3") && !error.contains("0xdead"),
        "the debug service's index lives in EAX, so the diagnostic must report RAX and not RCX, \
         but the error said: {}",
        error
    );
}

#[test]
fn an_ordinary_int3_outside_the_trampoline_page_is_still_a_no_op() {
    // The falsifier for the two above. A stray INT3 in dumped code is a
    // debugger breakpoint left behind by a tool, not a kernel transition;
    // making *every* interrupt fatal would break tracing workflows that predate
    // this layer. Only the two vectors that really do end a Windows process are
    // loud.
    let mut executor = executor();

    let body = assemble(|a| {
        a.int3()?;
        a.mov(eax, 0x1234u32)?;
        a.ret()
    });

    assert_eq!(
        run(&mut executor, &body).unwrap(),
        0x1234,
        "an INT3 that is not a trampoline slot must be stepped over, as it always has been"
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
    let names = environment.implemented_names();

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
