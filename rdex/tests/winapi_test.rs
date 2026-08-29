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
use rdex::winapi::memory::PAGE_READWRITE;
use rdex::winapi::{TEB_LAST_ERROR_OFFSET, TEB_TLS_SLOTS_OFFSET};
use rdex::{ApiCall, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait};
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

fn read_u64(executor: &mut FunctionExecutor<'_>, address: u64) -> u64 {
    executor.vm_context.engine.memory.read_u64(address).unwrap()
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
        .write_u32(TEB + TEB_LAST_ERROR_OFFSET, 0x1234)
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
        read_u64(&mut executor, TEB + TEB_TLS_SLOTS_OFFSET + 8 * 7),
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
            .read_u32(TEB + TEB_LAST_ERROR_OFFSET)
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
        // 0x58 bytes: shadow space, the fifth argument slot at [rsp+0x28], and
        // three locals above it. Entry RSP % 16 == 8, so this leaves the call
        // site at 0.
        a.sub(rsp, 0x58)?;

        a.mov(rax, READ_ONLY)?;
        a.mov(qword_ptr(rsp + 0x30), rax)?; // in/out BaseAddress
        a.mov(rax, 0x1000u64)?;
        a.mov(qword_ptr(rsp + 0x38), rax)?; // in/out RegionSize

        a.mov(rcx, 0xffff_ffff_ffff_ffffu64)?; // NtCurrentProcess()
        a.lea(rdx, qword_ptr(rsp + 0x30))?;
        a.lea(r8, qword_ptr(rsp + 0x38))?;
        a.mov(r9d, PAGE_READWRITE)?;
        a.lea(rax, qword_ptr(rsp + 0x40))?; // OldProtect
        a.mov(qword_ptr(rsp + 0x28), rax)?;
        a.mov(rax, nt_protect)?;
        a.call(rax)?;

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
            .register("NtTestService", |call: &mut ApiCall<'_>| call.arg(0))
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
