//! A differential oracle for the emulated Windows API layer.
//!
//! # Why this exists
//!
//! `rdex/tests/win64_abi_oracle.rs` records why this crate cannot trust a
//! hand-written test: the Win64 marshalling shipped four independent bugs, and
//! the suite written to prove the fix contained a case that wrote its argument
//! to the *call-site* stack slot rather than the *callee-entry* slot and passed
//! anyway. "A test that expects `0x28` because the implementation computes
//! `0x28` is not a check, it is a copy."
//!
//! `rdex/src/winapi/` has exactly the same exposure one level further out. Its
//! whole purpose is to behave the way Windows behaves when dumped code calls
//! `HeapAlloc`, `VirtualProtect`, `GetModuleHandleW` or `TlsGetValue`; and
//! every existing test of it — `rdex/tests/winapi_test.rs`, and the `#[cfg(test)]`
//! modules inside the shims — states the expected behaviour in the same voice
//! that wrote the behaviour. Where that voice misread Windows, both agree.
//!
//! # The reference
//!
//! **The real Windows API on this host.** Every expectation below is produced
//! at run time, inside the test, by calling the genuine function and looking at
//! what it did. Nothing here asserts a number because MSDN says so:
//!
//! - the heap's alignment is *measured* over a batch of native `HeapAlloc`s and
//!   the shim is then required to meet the alignment that measurement found;
//! - `HeapSize`'s rule is whatever the host's `HeapSize` returns for the same
//!   request;
//! - `VirtualProtect`'s page rounding is read back out of `VirtualQuery`;
//! - the TEB offsets of `LastErrorValue` and `TlsSlots`, and the number of
//!   inline TLS slots, are *found by searching the host's own TEB* for values
//!   the test just wrote through `SetLastError` and `TlsSetValue`;
//! - the module-name normalisation is asked of the host's `GetModuleHandleW`,
//!   name by name, and the shim's answer to the identical string must agree.
//!
//! Where the host disagreed with the documentation the host won, and it did
//! disagree: see [`heap_size_reports_the_requested_size_exactly_as_the_host_does`]
//! and [`page_protection_values_the_host_refuses_outright`].
//!
//! # What is *not* compared, and why
//!
//! **Addresses.** The shim allocates in emulated memory, so a pointer can never
//! match. What can, and what this file compares, is the contract a guest can
//! observe: alignment, granularity, usable size, zeroing, page-rounding,
//! accessibility, and — most importantly — *which calls fail*.
//!
//! **Host policy.** Several answers Windows gives are properties of this
//! machine's configuration or of memory the emulator does not model, not of the
//! API's contract. They are named and deliberately left unpinned:
//!
//! - which free block a reuse comes out of, and which TLS index `TlsAlloc`
//!   picks. Both are allocator policy; the host's answers even differ from run
//!   to run.
//! - `PAGE_WRITECOPY` and `PAGE_EXECUTE_WRITECOPY`, which this host's
//!   `VirtualProtect` **rejects** on private memory (`ERROR_INVALID_PARAMETER`)
//!   and accepts on a file-backed section. The emulator has one kind of page
//!   and cannot tell them apart, so pinning either answer would pin a fact
//!   about the probe's allocation rather than about the protection.
//! - `PAGE_TARGETS_INVALID`, which depends on whether the *process* has
//!   Control Flow Guard enabled.
//! - `HeapFree` of a pointer the heap never handed out. On Windows that is
//!   undefined behaviour — it corrupts the heap or raises — so there is no host
//!   answer to compare against. The shim's loud refusal is checked as a
//!   deliberate divergence instead, in
//!   [`the_shim_refuses_where_windows_would_be_undefined`].
//!
//! # The direction that matters
//!
//! A shim that **fails where Windows succeeds** costs an analysis run and says
//! so. A shim that **succeeds where Windows fails** is the dangerous one: the
//! guest proceeds on a lie and produces a confidently wrong answer.
//! [`the_shim_never_resolves_a_module_the_host_refuses`] is the test written
//! for that direction specifically — it asserts one-way, over every probe
//! string, that a NULL from the host is a NULL from the shim. It found a real
//! defect; see the report.
//!
//! # Host requirements
//!
//! **Windows on x86-64** — unlike `win64_abi_oracle.rs`, which deliberately
//! does *not* gate on Windows because `extern "win64"` is an ABI `rustc` honours
//! everywhere. This file is the opposite case: its entire reference is
//! `kernel32`, so a non-Windows host has nothing to compare against.
//! `RDEX_REQUIRE_WINAPI_ORACLE=1` turns the skip into a failure, and
//! `xtask`'s gate sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and nothing here changes that. The
//! `tests/` directory is a separate crate and is deliberately exempt: calling
//! the host's kernel32 is the point of this file, exactly as JITting a stub is
//! the point of the instruction oracle.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests in this binary have skipped for want of a Windows x86-64
/// host. Nothing reads it at runtime; it exists so a skip is *countable*
/// rather than only an `eprintln!` that `cargo test` swallows.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether this machine can run the comparisons below at all.
///
/// Only the `cfg(not(...))` test below calls this, which is why it carries an
/// `allow` for the host builds where nothing does. On a Windows x86-64 host the
/// module-level `#[cfg]` has already decided, and a runtime call there would be
/// the always-false condition `win64_abi_oracle.rs` spent nine dead guards
/// learning to avoid.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_WINAPI_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised by a unit test on a host
/// that genuinely *is* Windows — there is otherwise no way to prove that path
/// works without a machine that is not.
///
/// The default is a quiet skip: a contributor on Linux should see clean `ok`s.
/// But a skip and a real pass produce the identical `ok`, which stops being
/// harmless the moment something depends on these comparisons having actually
/// run. `RDEX_REQUIRE_WINAPI_ORACLE=1` is the opt-in for whoever needs that
/// proof. Same shape, and the same reasoning, as `REMU64_REQUIRE_AVX`.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_WINAPI_ORACLE=1 but this host is not Windows on x86-64: the \
             winapi-shim comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so the real HeapAlloc/VirtualProtect/\
         GetModuleHandleW/Tls* cannot be called as the reference"
    );
    false
}

/// The path a non-Windows host would take with the opt-in set — the one thing
/// this file cannot otherwise prove on a Windows machine.
///
/// `ORACLE_SKIPPED` is process-global and `cargo test` runs this binary's tests
/// in parallel, so an exact `before + 1` would race whichever sibling lands
/// between the two reads. `>` is the invariant this call actually owns.
#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

/// The unchanged default: not Windows, no opt-in, a quiet `false`.
#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

/// The opt-in must never fire on a host that can run the cases.
#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

/// On a host that cannot run the oracle, the only thing left to check is that
/// the gate says so, rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_winapi_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    use anyhow::Result;
    use iced_x86::IcedError;
    use iced_x86::code_asm::*;
    use rdex::process_trait::VmMemory;
    use rdex::winapi::memory::{
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_READONLY,
        PAGE_READWRITE,
    };
    use rdex::winapi::tls::slot_address;
    use rdex::winapi::{HEAP_ZERO_MEMORY, TEB_LAST_ERROR_OFFSET, TEB_TLS_SLOTS_OFFSET};
    use rdex::{ArgumentType, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait as _, OwnedMemory};

    // -----------------------------------------------------------------------
    // The reference: this host's kernel32.
    // -----------------------------------------------------------------------

    /// The genuine Windows API. Declared here rather than pulled in as a
    /// dependency because the whole list is fourteen functions and adding a
    /// crate to `rdex`'s dev-dependencies to get them would be a larger change
    /// than the declarations.
    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;

        #[repr(C)]
        #[derive(Default)]
        pub struct MemoryBasicInformation {
            pub base_address: u64,
            pub allocation_base: u64,
            pub allocation_protect: u32,
            pub partition_id: u16,
            pub _pad: u16,
            pub region_size: usize,
            pub state: u32,
            pub protect: u32,
            pub kind: u32,
            pub _pad2: u32,
        }

        unsafe extern "system" {
            pub fn GetProcessHeap() -> Handle;
            pub fn HeapAlloc(heap: Handle, flags: u32, bytes: usize) -> *mut u8;
            pub fn HeapFree(heap: Handle, flags: u32, block: *mut u8) -> i32;
            pub fn HeapSize(heap: Handle, flags: u32, block: *const u8) -> usize;
            pub fn GetLastError() -> u32;
            pub fn SetLastError(code: u32);
            pub fn VirtualAlloc(address: *mut u8, bytes: usize, kind: u32, protect: u32)
            -> *mut u8;
            pub fn VirtualFree(address: *mut u8, bytes: usize, kind: u32) -> i32;
            pub fn VirtualProtect(
                address: *mut u8,
                bytes: usize,
                protect: u32,
                old: *mut u32,
            ) -> i32;
            pub fn VirtualQuery(
                address: *const u8,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn GetModuleFileNameW(module: Handle, buffer: *mut u16, len: u32) -> u32;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *mut u8;
            pub fn TlsAlloc() -> u32;
            pub fn TlsFree(index: u32) -> i32;
            pub fn TlsGetValue(index: u32) -> *mut u8;
            pub fn TlsSetValue(index: u32, value: *mut u8) -> i32;
        }
    }

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;

    /// This process's own TEB, which is where the host keeps the values the
    /// TLS and last-error shims model. `gs:[0x30]` is the TEB's `Self`
    /// pointer — the one field of the TEB whose location is not in question,
    /// because the segment base *is* the TEB.
    fn host_teb() -> u64 {
        let teb: u64;
        // SAFETY: reading the TEB self-pointer through GS. On x86-64 Windows
        // GS is the TEB and `[gs:0x30]` is `NtTib.Self`, mapped for the life of
        // the thread.
        unsafe {
            core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly, preserves_flags))
        };
        teb
    }

    /// A `u64` read out of this thread's TEB at `offset`.
    fn host_teb_u64(offset: usize) -> u64 {
        // SAFETY: the TEB is at least 0x2000 bytes and every caller stays
        // inside that; the read is unaligned-safe.
        unsafe { core::ptr::read_unaligned((host_teb() as usize + offset) as *const u64) }
    }

    /// A `u32` read out of this thread's TEB at `offset`.
    fn host_teb_u32(offset: usize) -> u32 {
        // SAFETY: as [`host_teb_u64`].
        unsafe { core::ptr::read_unaligned((host_teb() as usize + offset) as *const u32) }
    }

    /// How much of the TEB the searches below will look through. Comfortably
    /// past `TlsSlots`, and the same amount the fixture backs in the guest.
    const TEB_SEARCH_BYTES: usize = 0x2000;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // -----------------------------------------------------------------------
    // The emulated side.
    // -----------------------------------------------------------------------

    /// Where each body is assembled and mapped.
    const CODE: u64 = 0x1_4000_0000;
    /// A read/write scratch page for strings and out-parameters.
    const DATA: u64 = 0x1_4001_0000;
    /// Two pages the `VirtualProtect` cases re-protect, well clear of
    /// everything else the fixture maps.
    const PROTECT: u64 = 0x1_4002_0000;
    /// The TEB the fake process reports.
    const TEB: u64 = 0x7fff_0000_0000;
    /// How much of the guest TEB is backed by real pages — enough to cover
    /// `LastErrorValue` and the whole inline `TlsSlots` array, matching
    /// [`TEB_SEARCH_BYTES`] so the two searches see the same window.
    const TEB_SIZE: usize = TEB_SEARCH_BYTES;

    /// A process with no modules of its own and no memory: everything the
    /// guest touches is mapped by [`executor`].
    ///
    /// The module list is empty here and seeded per test, because the module
    /// cases want it to hold *this host's real modules*, at their real paths
    /// and their real base addresses.
    struct BareProcess;

    impl ProcessTrait for BareProcess {
        fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
            None
        }

        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }

        fn list_modules(&self) -> Vec<ModuleInfo> {
            Vec::new()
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

    /// An executor with an installed Windows environment and the pages these
    /// cases use.
    fn executor() -> FunctionExecutor<'static> {
        let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
        executor.install_windows_environment().unwrap();

        let memory = &mut executor.vm_context.engine.memory;
        memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        memory
            .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory
            .map(PROTECT, 0x2000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory
            .map(TEB, TEB_SIZE, Permission::READ | Permission::WRITE)
            .unwrap();
        executor
    }

    /// The trampoline address of a registered API, which is what the guest
    /// `call`s.
    fn api(executor: &mut FunctionExecutor<'_>, name: &str) -> u64 {
        executor
            .windows_environment()
            .unwrap()
            .trampoline(name)
            .unwrap_or_else(|| panic!("`{name}` should be registered by default"))
    }

    fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(64).unwrap();
        build(&mut assembler).unwrap();
        assembler.assemble(CODE).unwrap()
    }

    /// A body that forwards its own arguments straight to `target` and returns
    /// what it returned.
    ///
    /// The executor marshals up to four arguments into RCX/RDX/R8/R9 with the
    /// real `setup_fastcall`, and nothing between the entry and the `call`
    /// touches them, so the API sees exactly the argument list the caller
    /// named. That is what lets one assembled body serve every fixed-arity
    /// case below.
    fn forwarding_thunk(target: u64) -> Vec<u8> {
        assemble(|a| {
            a.sub(rsp, 0x28)?;
            a.mov(rax, target)?;
            a.call(rax)?;
            a.add(rsp, 0x28)?;
            a.ret()
        })
    }

    /// Map `body` at [`CODE`], run it with `args`, and hand back RAX.
    fn run(
        executor: &mut FunctionExecutor<'_>,
        body: &[u8],
        args: Vec<ArgumentType>,
    ) -> Result<u64> {
        executor.vm_context.engine.memory.write(CODE, body)?;
        executor.execute_function(CODE, args)?;
        Ok(executor.get_return_value())
    }

    /// Call one emulated API with `args`, through the trampoline, exactly as
    /// compiled guest code would.
    fn call_api(
        executor: &mut FunctionExecutor<'_>,
        name: &str,
        args: Vec<ArgumentType>,
    ) -> Result<u64> {
        let target = api(executor, name);
        let body = forwarding_thunk(target);
        run(executor, &body, args)
    }

    fn guest_u64(executor: &FunctionExecutor<'_>, address: u64) -> u64 {
        executor.vm_context.engine.memory.read_u64(address).unwrap()
    }

    fn guest_u32(executor: &FunctionExecutor<'_>, address: u64) -> u32 {
        executor.vm_context.engine.memory.read_u32(address).unwrap()
    }

    fn write_wide(executor: &mut FunctionExecutor<'_>, address: u64, text: &str) {
        let mut bytes = Vec::new();
        for unit in wide(text) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        executor
            .vm_context
            .engine
            .memory
            .write(address, &bytes)
            .unwrap();
    }

    // =======================================================================
    // The heap
    // =======================================================================

    /// How many allocations each side makes when measuring alignment. Enough
    /// that a granularity coarser than the truth would have to survive 64
    /// independent chances to expose itself, and every size class from 1 to
    /// 442 in steps of 7 — coprime with 16, so every residue is covered.
    const ALIGNMENT_SAMPLES: u32 = 64;

    /// The alignment the host's heap actually guarantees, measured rather than
    /// looked up: the OR of many returned pointers has a zero in every bit
    /// position no allocation ever used, so its trailing-zero count *is* the
    /// guaranteed alignment.
    fn host_measured_heap_alignment() -> u32 {
        // SAFETY: every pointer is freed, and nothing is dereferenced.
        unsafe {
            let heap = win32::GetProcessHeap();
            let mut blocks = Vec::new();
            let mut merged = 0u64;
            for i in 0..ALIGNMENT_SAMPLES {
                let size = 1 + 7 * i as usize;
                let block = win32::HeapAlloc(heap, 0, size);
                assert!(!block.is_null(), "the host heap refused {size} bytes");
                merged |= block as u64;
                blocks.push(block);
            }
            for block in blocks {
                win32::HeapFree(heap, 0, block);
            }
            merged.trailing_zeros()
        }
    }

    #[test]
    fn every_block_the_shim_hands_out_meets_the_alignment_the_host_guarantees() {
        let host_alignment = host_measured_heap_alignment();
        assert!(
            host_alignment >= 4,
            "the host heap measured {}-bit alignment over {} allocations, which is less than \
             the 16 bytes x64 SSE code assumes; this oracle's premise is that the host is the \
             reference, so report this rather than relaxing it",
            host_alignment,
            ALIGNMENT_SAMPLES
        );

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");

        // The same measurement, made by the guest with the same sizes: OR every
        // returned pointer together and count how many low bits stayed clear.
        // Counting non-null results too, because an OR over a batch that
        // secretly failed would look beautifully aligned.
        let body = assemble(|a| {
            let mut top = a.create_label();
            a.push(rbx)?;
            a.push(rsi)?;
            a.push(rdi)?;
            a.push(r12)?;
            a.push(r13)?;
            a.sub(rsp, 0x30)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.xor(esi, esi)?; // OR of every returned pointer
            a.xor(edi, edi)?; // iteration counter
            a.xor(r12d, r12d)?; // how many were non-null
            a.mov(r13d, 1u32)?; // requested size, stepping by 7

            a.set_label(&mut top)?;
            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8d, r13d)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.or(rsi, rax)?;
            a.test(rax, rax)?;
            a.setne(r8b)?;
            a.movzx(r8d, r8b)?;
            a.add(r12d, r8d)?;
            a.add(r13d, 7u32)?;
            a.inc(edi)?;
            a.cmp(edi, ALIGNMENT_SAMPLES as i32)?;
            a.jb(top)?;

            a.mov(rcx, DATA)?;
            a.mov(qword_ptr(rcx), r12)?;
            a.mov(rax, rsi)?;

            a.add(rsp, 0x30)?;
            a.pop(r13)?;
            a.pop(r12)?;
            a.pop(rdi)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        let merged = run(&mut executor, &body, vec![]).unwrap();
        assert_eq!(
            guest_u64(&executor, DATA),
            u64::from(ALIGNMENT_SAMPLES),
            "the guest's alignment measurement is only meaningful if every allocation in it \
             succeeded; a NULL contributes no bits and would make any granularity look right"
        );
        assert!(
            merged.trailing_zeros() >= host_alignment,
            "the host's heap guarantees {}-byte alignment (measured over {} allocations), but \
             the shim handed out a block aligned to only {} bytes. Hand-written x64 SSE code \
             out of a dump takes that alignment for granted",
            1u64 << host_alignment,
            ALIGNMENT_SAMPLES,
            1u64 << merged.trailing_zeros()
        );
    }

    /// `HeapSize` on the host, for a block of exactly `bytes`.
    fn host_heap_size(bytes: usize) -> usize {
        // SAFETY: the block is allocated, measured and freed here.
        unsafe {
            let heap = win32::GetProcessHeap();
            let block = win32::HeapAlloc(heap, 0, bytes);
            assert!(!block.is_null(), "the host heap refused {bytes} bytes");
            let size = win32::HeapSize(heap, 0, block);
            win32::HeapFree(heap, 0, block);
            size
        }
    }

    /// The measurement that corrected this crate's documentation.
    ///
    /// `heap_api::size` carried a "Divergence from Windows" note claiming the
    /// shim reports the *committed* size where `RtlSizeHeap` reports the
    /// requested one, and `winapi_test.rs` pinned that: 20 bytes in, 32 out.
    /// The note was right about the direction and wrong about it being
    /// acceptable, and the *brief* for this task predicted the opposite
    /// again — that the host would report a usable size larger than the
    /// request. It does not. This host returns the request back, to the byte,
    /// for every size including zero, and that is the rule the guest sees.
    #[test]
    fn heap_size_reports_the_requested_size_exactly_as_the_host_does() {
        // Sizes chosen to straddle the 16-byte granularity in every direction:
        // exact multiples, one under, one over, and zero.
        const REQUESTS: &[u64] = &[0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 48, 64, 100, 1000];

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");
        let heap_size = api(&mut executor, "HeapSize");

        // The requested size arrives in RCX and is carried in RSI across the
        // three calls; the block address comes back in RDI.
        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.push(rdi)?;
            a.sub(rsp, 0x20)?;

            a.mov(rsi, rcx)?;
            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, rsi)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.mov(rdi, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, rdi)?;
            a.mov(rax, heap_size)?;
            a.call(rax)?;

            a.add(rsp, 0x20)?;
            a.pop(rdi)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        for &request in REQUESTS {
            let host = host_heap_size(request as usize) as u64;
            assert_eq!(
                host, request,
                "the host's own HeapSize did not return the request for {request} bytes; the \
                 rule this case compares against is whatever this line measured, so a host \
                 that rounds needs this test rewritten around what it does, not around what \
                 MSDN says"
            );

            let guest = run(&mut executor, &body, vec![ArgumentType::Integer(request)]).unwrap();
            assert_eq!(
                guest, host,
                "HeapSize({request}) is {host} on this host and {guest} under the shim. A guest \
                 that sizes a copy or a loop from HeapSize walks a different number of bytes \
                 than it would on Windows"
            );
        }
    }

    #[test]
    fn a_zero_byte_request_gets_a_distinct_non_null_block_on_both_sides() {
        // SAFETY: both blocks are freed below and neither is dereferenced.
        let (host_first, host_second, host_size) = unsafe {
            let heap = win32::GetProcessHeap();
            let first = win32::HeapAlloc(heap, 0, 0);
            let second = win32::HeapAlloc(heap, 0, 0);
            let size = win32::HeapSize(heap, 0, first);
            let answer = (first as u64, second as u64, size as u64);
            win32::HeapFree(heap, 0, first);
            win32::HeapFree(heap, 0, second);
            answer
        };
        assert_ne!(host_first, 0, "the host answers a zero-byte request");
        assert_ne!(
            host_first, host_second,
            "the host hands out distinct zero-byte blocks"
        );
        assert_eq!(host_size, 0, "and reports their size as the request");

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");

        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.xor(r8d, r8d)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.mov(rsi, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.xor(r8d, r8d)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;

            a.mov(rcx, DATA)?;
            a.mov(qword_ptr(rcx), rsi)?;
            a.mov(qword_ptr(rcx + 8), rax)?;
            a.mov(rax, rsi)?;

            a.add(rsp, 0x28)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        run(&mut executor, &body, vec![]).unwrap();
        let (first, second) = (guest_u64(&executor, DATA), guest_u64(&executor, DATA + 8));
        assert_ne!(
            first, 0,
            "the host answers HeapAlloc(0) with a real pointer, so a NULL here would send the \
             guest down an out-of-memory path Windows never takes"
        );
        assert_ne!(
            first, second,
            "two zero-byte blocks alias under the shim but not on the host, so a guest holding \
             both would see one write through the other"
        );
    }

    #[test]
    fn an_impossible_request_is_null_on_both_sides_rather_than_a_wrapped_pointer() {
        // SAFETY: nothing is dereferenced; the call is expected to fail.
        let host = unsafe { win32::HeapAlloc(win32::GetProcessHeap(), 0, usize::MAX) };
        assert!(
            host.is_null(),
            "the host refuses a SIZE_MAX request, which is the answer this case compares against"
        );

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");

        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, u64::MAX)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;

            a.add(rsp, 0x28)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        assert_eq!(
            run(&mut executor, &body, vec![]).unwrap(),
            0,
            "a request that cannot be honoured is NULL on Windows; anything else here is a \
             pointer produced by a wrap, and both the free list and the bump path would \
             happily service it"
        );
    }

    #[test]
    fn freeing_null_succeeds_on_both_sides() {
        // SAFETY: freeing NULL is the documented no-op and is what is measured.
        let host = unsafe { win32::HeapFree(win32::GetProcessHeap(), 0, core::ptr::null_mut()) };
        assert_ne!(
            host, 0,
            "RtlFreeHeap(NULL) succeeds on this host, which is the answer compared against"
        );

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_free = api(&mut executor, "HeapFree");

        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.xor(r8d, r8d)?;
            a.mov(rax, heap_free)?;
            a.call(rax)?;

            a.add(rsp, 0x28)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        assert_ne!(
            run(&mut executor, &body, vec![]).unwrap(),
            0,
            "HeapFree(NULL) is a successful no-op on the host; failing it here would make a \
             guest's cleanup path report an error Windows never reports"
        );
    }

    /// Whether the host's `HEAP_ZERO_MEMORY` really clears a block that was
    /// dirtied and returned. Repeated, because a single round could be a fresh
    /// page that was zero anyway.
    fn host_zero_memory_always_clears() -> bool {
        // SAFETY: every block is written only within its own length and freed.
        unsafe {
            let heap = win32::GetProcessHeap();
            for round in 0..200usize {
                let bytes = 64 + (round % 8) * 16;
                let dirty = win32::HeapAlloc(heap, 0, bytes);
                core::ptr::write_bytes(dirty, 0xAA, bytes);
                win32::HeapFree(heap, 0, dirty);

                let cleared = win32::HeapAlloc(heap, HEAP_ZERO_MEMORY as u32, bytes);
                let seen = core::slice::from_raw_parts(cleared, bytes);
                let all_zero = seen.iter().all(|&byte| byte == 0);
                win32::HeapFree(heap, 0, cleared);
                if !all_zero {
                    return false;
                }
            }
            true
        }
    }

    #[test]
    fn heap_zero_memory_clears_a_reused_block_as_the_host_does() {
        assert!(
            host_zero_memory_always_clears(),
            "HEAP_ZERO_MEMORY did not clear a reused block on this host, over 200 rounds. That \
             would make the flag's meaning a host question rather than a contract, and this \
             case would have to be rewritten around what was measured"
        );

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");
        let heap_free = api(&mut executor, "HeapFree");

        // Allocate 64 bytes, fill them with 0xAA, free them, allocate 64 bytes
        // again with HEAP_ZERO_MEMORY, and OR the eight qwords together. Both
        // addresses go to DATA so the case can prove the block really was
        // reused — zeroing an untouched block proves nothing.
        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.push(rdi)?;
            a.push(r12)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8d, 64u32)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.mov(r12, rax)?;

            a.mov(rdi, 0xAAAA_AAAA_AAAA_AAAAu64)?;
            for slot in 0..8i32 {
                a.mov(qword_ptr(r12 + slot * 8), rdi)?;
            }

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, r12)?;
            a.mov(rax, heap_free)?;
            a.call(rax)?;

            a.mov(rcx, rbx)?;
            a.mov(edx, HEAP_ZERO_MEMORY as u32)?;
            a.mov(r8d, 64u32)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.mov(rsi, rax)?;

            a.xor(edi, edi)?;
            for slot in 0..8i32 {
                a.or(rdi, qword_ptr(rsi + slot * 8))?;
            }

            a.mov(rcx, DATA)?;
            a.mov(qword_ptr(rcx), r12)?;
            a.mov(qword_ptr(rcx + 8), rsi)?;
            a.mov(rax, rdi)?;

            a.add(rsp, 0x28)?;
            a.pop(r12)?;
            a.pop(rdi)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        let merged = run(&mut executor, &body, vec![]).unwrap();
        assert_eq!(
            guest_u64(&executor, DATA),
            guest_u64(&executor, DATA + 8),
            "this case only means anything if the dirtied block was the one handed back; if \
             the allocator stopped reusing, the zeroing below is being checked on a block \
             nothing ever wrote to"
        );
        assert_eq!(
            merged, 0,
            "HEAP_ZERO_MEMORY left {merged:#x} of the previous owner's 0xAA pattern in the \
             block. The host clears it every time"
        );
    }

    /// The one heap failure whose host answer is *undefined behaviour*, so it
    /// is checked as a deliberate divergence rather than compared.
    ///
    /// Freeing a pointer the heap never handed out corrupts the NT heap or
    /// raises, depending on the heap's debug settings — there is no value to
    /// read off the host. The shim refuses loudly, which is this project's
    /// "refuse rather than guess", and this is the case that would fail if it
    /// ever started quietly succeeding.
    #[test]
    fn the_shim_refuses_where_windows_would_be_undefined() {
        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_free = api(&mut executor, "HeapFree");

        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, DATA)?; // mapped, readable, and not a heap block
            a.mov(rax, heap_free)?;
            a.call(rax)?;

            a.add(rsp, 0x28)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        let error = run(&mut executor, &body, vec![])
            .expect_err("freeing a foreign pointer must end the run")
            .to_string();
        assert!(
            error.contains("not a live block"),
            "the refusal must name what went wrong, but said: {error}"
        );
    }

    // =======================================================================
    // Page protection
    // =======================================================================

    /// Commit `pages` pages of read/write memory on the host, run `body` over
    /// the base address, and release it again.
    fn with_host_pages<T>(pages: usize, body: impl FnOnce(*mut u8) -> T) -> T {
        // SAFETY: the region is committed here, used only through `body`, and
        // released before returning.
        unsafe {
            let base = win32::VirtualAlloc(
                core::ptr::null_mut(),
                pages * 0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            assert!(!base.is_null(), "the host refused to commit {pages} pages");
            let answer = body(base);
            win32::VirtualFree(base, 0, MEM_RELEASE);
            answer
        }
    }

    /// The protection and region size the host reports for the page at
    /// `address`.
    fn host_query(address: *const u8) -> (u64, usize, u32) {
        let mut info = win32::MemoryBasicInformation::default();
        // SAFETY: `info` is the right size and `address` is a committed page.
        unsafe {
            win32::VirtualQuery(
                address,
                &mut info,
                size_of::<win32::MemoryBasicInformation>(),
            )
        };
        (info.base_address, info.region_size, info.protect)
    }

    /// The page size the host rounds a protection change out to, measured:
    /// re-protect one byte and see how far the change reached.
    fn host_measured_protection_granularity() -> u64 {
        with_host_pages(4, |base| {
            let mut old = 0u32;
            // SAFETY: `base` is four committed pages; one byte inside the first
            // is re-protected and the result is read back through VirtualQuery.
            let ok = unsafe {
                win32::VirtualProtect(base.wrapping_add(0x10), 1, PAGE_READONLY, &mut old)
            };
            assert_ne!(ok, 0, "the host refused a one-byte protection change");
            let (changed_base, changed_size, changed_protect) = host_query(base);
            assert_eq!(changed_base, base as u64);
            assert_eq!(
                changed_protect, PAGE_READONLY,
                "the byte's own page must carry the new protection"
            );
            let (_, _, neighbour) = host_query(base.wrapping_add(changed_size));
            assert_eq!(
                neighbour, PAGE_READWRITE,
                "the change must stop at the page boundary, or this measurement is measuring \
                 the whole reservation rather than the rounding"
            );
            changed_size as u64
        })
    }

    #[test]
    fn a_sub_page_protection_change_covers_exactly_one_page_on_both_sides() {
        let granularity = host_measured_protection_granularity();
        assert!(
            granularity.is_power_of_two(),
            "a protection granularity of {granularity} is not a page size; the comparison below \
             assumes the host rounds to a power of two"
        );

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        // One byte, sixteen bytes into the first of two mapped pages.
        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT + 0x10),
                ArgumentType::Integer(1),
                ArgumentType::Integer(u64::from(PAGE_READONLY)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        assert_ne!(ok, 0, "the shim refused a one-byte protection change");

        let memory = &executor.vm_context.engine.memory;
        assert_eq!(
            memory.permissions(PROTECT).unwrap().bits(),
            Permission::READ.bits(),
            "the byte's own page must take the new protection"
        );
        assert_eq!(
            memory.permissions(PROTECT + granularity).unwrap().bits(),
            (Permission::READ | Permission::WRITE).bits(),
            "the host stops a one-byte change at the {granularity:#x} boundary; a shim that \
             re-protects further has silently taken write access away from memory the guest \
             still owns"
        );
        assert_eq!(
            guest_u32(&executor, DATA),
            PAGE_READWRITE,
            "the old protection reported must be the page's previous one"
        );
    }

    /// One `VirtualProtect` round trip on the host: set `first`, then set
    /// `PAGE_READONLY` and report what the second call named as the old value.
    fn host_protect_roundtrip(first: u32) -> (bool, u32) {
        with_host_pages(1, |base| {
            let mut ignored = 0u32;
            let mut old = 0u32;
            // SAFETY: `base` is a committed page; both calls stay inside it.
            unsafe {
                let ok = win32::VirtualProtect(base, 0x1000, first, &mut ignored) != 0;
                if !ok {
                    return (false, 0);
                }
                win32::VirtualProtect(base, 0x1000, PAGE_READONLY, &mut old);
            }
            (true, old)
        })
    }

    /// The same round trip under the shim.
    fn guest_protect_roundtrip(first: u32) -> (bool, u32) {
        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(first)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        if ok == 0 {
            return (false, 0);
        }
        run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(PAGE_READONLY)),
                ArgumentType::Pointer(DATA + 0x40),
            ],
        )
        .unwrap();
        (true, guest_u32(&executor, DATA + 0x40))
    }

    /// The `PAGE_*` values whose meaning the emulator's three permission bits
    /// can carry without loss, so a round trip through the shim must name the
    /// same constant the host names.
    ///
    /// `PAGE_WRITECOPY` and `PAGE_EXECUTE_WRITECOPY` are absent on purpose:
    /// this host rejects both on private memory, which is a fact about *which
    /// kind of page the probe allocated*, not about the constant.
    ///
    /// `PAGE_EXECUTE` is absent too, and for a reason this oracle found rather
    /// than assumed — see
    /// [`page_execute_is_reported_back_as_page_execute_read`].
    const ROUND_TRIPPABLE: &[u32] = &[
        PAGE_NOACCESS,
        PAGE_READONLY,
        PAGE_READWRITE,
        PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE,
    ];

    #[test]
    fn the_old_protection_a_change_reports_is_the_one_the_host_reports() {
        for &protection in ROUND_TRIPPABLE {
            let (host_ok, host_old) = host_protect_roundtrip(protection);
            assert!(
                host_ok,
                "the host refused to set {protection:#x} on a committed private page, so it \
                 cannot be the reference for it; move it out of ROUND_TRIPPABLE and say why"
            );

            let (guest_ok, guest_old) = guest_protect_roundtrip(protection);
            assert!(
                guest_ok,
                "the host accepts {protection:#x} and the shim refused it; a guest unpacking \
                 itself would stop where Windows carried on"
            );
            assert_eq!(
                guest_old, host_old,
                "after setting {protection:#x}, the host's next VirtualProtect reports \
                 {host_old:#x} as the old protection and the shim reports {guest_old:#x}. A \
                 guest that saves and restores protection around a write would restore the \
                 wrong one"
            );
        }
    }

    /// A divergence this oracle found on its first run, and the reason
    /// `PAGE_EXECUTE` is not in [`ROUND_TRIPPABLE`].
    ///
    /// Windows remembers the *name* a page was protected with: set
    /// `PAGE_EXECUTE`, and the next `VirtualProtect` reports `0x10` back. The
    /// shim cannot, and the inability is structural rather than an oversight.
    /// `Permission` has three bits; `protection_to_permission` maps
    /// `PAGE_EXECUTE` to `READ | EXEC` **deliberately** — x86-64 paging has no
    /// execute-only bit without EPT/MBEC, so a `PAGE_EXECUTE` page really is
    /// readable on the machine the dump came from, and translating it to `EXEC`
    /// alone once made such a region unfetchable. `PAGE_EXECUTE_READ` maps to
    /// the same two bits, and `permission_to_protection` has to pick one name
    /// for them.
    ///
    /// So the *rights* agree exactly and only the reported constant differs.
    /// A guest that saves `old` and restores it gets the same page it had; a
    /// guest that compares `old == PAGE_EXECUTE` does not. Closing it needs a
    /// per-page record of the last `PAGE_*` value set — in the protect path and
    /// in `MinidumpMemory`, which would have to keep the dump's raw protection
    /// alongside the translated permission — and that is a larger change than
    /// this slice. Pinned here so it stays a decision.
    #[test]
    fn page_execute_is_reported_back_as_page_execute_read() {
        let (host_ok, host_old) = host_protect_roundtrip(PAGE_EXECUTE);
        assert!(host_ok, "this host accepts PAGE_EXECUTE on a private page");
        assert_eq!(
            host_old, PAGE_EXECUTE,
            "this host reports PAGE_EXECUTE back by name; if it stopped, this divergence would \
             have closed itself and PAGE_EXECUTE belongs in ROUND_TRIPPABLE"
        );

        let (guest_ok, guest_old) = guest_protect_roundtrip(PAGE_EXECUTE);
        assert!(
            guest_ok,
            "the shim accepts it too — the rights are the same"
        );
        assert_eq!(
            guest_old, PAGE_EXECUTE_READ,
            "the shim reconstructs the old protection from three permission bits, and \
             PAGE_EXECUTE and PAGE_EXECUTE_READ share both of theirs. If this ever reports \
             PAGE_EXECUTE, the per-page record described above has been added and this case \
             should move into ROUND_TRIPPABLE rather than being relaxed"
        );
    }

    /// `VirtualProtect` on the host, reported as `(succeeded, GetLastError)`.
    ///
    /// The error code is captured because the failure *codes* are part of what
    /// this file records, and a code read here is measured rather than quoted.
    /// The shim does not model `GetLastError` for these paths at all — it
    /// returns `FALSE` and leaves `TEB.LastErrorValue` as it found it — which
    /// is a divergence the report names. It is deliberately not pinned, so that
    /// closing it later does not have to fight a test.
    fn host_protect_failure(protection: u32, size: usize, old: Option<&mut u32>) -> (bool, u32) {
        with_host_pages(1, |base| {
            let old_pointer = match old {
                Some(slot) => slot as *mut u32,
                None => core::ptr::null_mut(),
            };
            // SAFETY: `base` is a committed page and the out-parameter is
            // either a live `u32` or the null this case is about.
            unsafe {
                win32::SetLastError(0);
                let ok = win32::VirtualProtect(base, size, protection, old_pointer) != 0;
                (ok, win32::GetLastError())
            }
        })
    }

    #[test]
    fn a_null_old_protect_pointer_fails_on_both_sides() {
        let (host_ok, host_error) = host_protect_failure(PAGE_READONLY, 0x1000, None);
        assert!(
            !host_ok,
            "this host refuses VirtualProtect with a null lpflOldProtect, which is the answer \
             this case compares against"
        );
        assert_ne!(
            host_error, 0,
            "and it says why; the code itself is recorded in the report rather than pinned"
        );

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(PAGE_READONLY)),
                ArgumentType::Pointer(0),
            ],
        )
        .unwrap();
        assert_eq!(
            ok, 0,
            "the host fails this call, so a shim that succeeds tells the guest a protection \
             changed that it never wrote anywhere"
        );
        assert_eq!(
            executor
                .vm_context
                .engine
                .memory
                .permissions(PROTECT)
                .unwrap()
                .bits(),
            (Permission::READ | Permission::WRITE).bits(),
            "a call the host rejects must also leave the page alone"
        );
    }

    #[test]
    fn a_zero_length_protection_change_fails_on_both_sides() {
        let mut old = 0u32;
        let (host_ok, host_error) = host_protect_failure(PAGE_READONLY, 0, Some(&mut old));
        assert!(
            !host_ok,
            "this host refuses a zero-length VirtualProtect, which is the reference here"
        );
        assert_ne!(host_error, 0, "and it says why");

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);
        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0),
                ArgumentType::Integer(u64::from(PAGE_READONLY)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        assert_eq!(ok, 0, "a zero-length range changes nothing on the host");
    }

    #[test]
    fn protecting_memory_the_guest_does_not_own_fails_on_both_sides() {
        // A reservation with nothing committed in it is the host's closest
        // analogue of an address remu64 has no mapping for: the address is
        // legal, and there is no page there to re-protect.
        // SAFETY: reserved and released here; never dereferenced.
        let (host_ok, host_error) = unsafe {
            let reserved =
                win32::VirtualAlloc(core::ptr::null_mut(), 0x10000, MEM_RESERVE, PAGE_NOACCESS);
            assert!(!reserved.is_null(), "the host refused a reservation");
            let mut old = 0u32;
            win32::SetLastError(0);
            let ok = win32::VirtualProtect(reserved, 0x1000, PAGE_READWRITE, &mut old);
            let error = win32::GetLastError();
            win32::VirtualFree(reserved, 0, MEM_RELEASE);
            (ok, error)
        };
        assert_ne!(
            host_error, 0,
            "the host says why the range cannot be protected"
        );
        assert_eq!(
            host_ok, 0,
            "the host refuses to protect reserved-but-uncommitted memory, which is the \
             reference for a range the guest has not mapped"
        );

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);
        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(0x3_0000_0000),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(PAGE_READWRITE)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        assert_eq!(
            ok, 0,
            "a shim that reports success for a range it never protected leaves the guest \
             writing to a page it believes it has just made writable"
        );
    }

    /// The protection *values* this host rejects outright, and the shim must
    /// too — the "succeeds where Windows fails" direction, for the argument
    /// most likely to be mis-decoded.
    ///
    /// `PAGE_WRITECOPY` (`0x08`) and `PAGE_EXECUTE_WRITECOPY` (`0x80`) are
    /// **not** in this list even though this host rejects them, because it
    /// rejects them only for *private* memory: on a file-backed section both
    /// are legal. The emulator models one kind of page, so either answer would
    /// be pinning a property of the probe's allocation. That is the
    /// `SLDT`/`SMSW` line — a host policy, not a contract — and it is left
    /// unpinned deliberately.
    const REFUSED_BY_THE_HOST: &[(u32, &str)] = &[
        (0x0000_0000, "no access bits at all"),
        (
            0x0000_0003,
            "READONLY|READWRITE, which is not a PAGE_ value",
        ),
        (0x0000_0005, "READWRITE|NOACCESS"),
        (0x0000_0006, "READWRITE|WRITECOPY"),
        (0x0000_0099, "a value with no PAGE_ meaning"),
        (0x0000_0100, "PAGE_GUARD with no access bits"),
        (0x0000_0200, "PAGE_NOCACHE with no access bits"),
        (0x0000_1000, "a modifier bit outside the access byte"),
    ];

    #[test]
    fn page_protection_values_the_host_refuses_outright() {
        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        for &(protection, what) in REFUSED_BY_THE_HOST {
            let host_ok = with_host_pages(1, |base| {
                let mut old = 0u32;
                // SAFETY: `base` is a committed page and the call is expected
                // to fail; if it does not, the assertion below reports it.
                unsafe { win32::VirtualProtect(base, 0x1000, protection, &mut old) }
            });
            assert_eq!(
                host_ok, 0,
                "this host *accepts* {protection:#x} ({what}); the list this case walks is \
                 supposed to be the values it refuses, so move this one out and say what it \
                 does instead"
            );

            let ok = run(
                &mut executor,
                &body,
                vec![
                    ArgumentType::Pointer(PROTECT),
                    ArgumentType::Integer(0x1000),
                    ArgumentType::Integer(u64::from(protection)),
                    ArgumentType::Pointer(DATA),
                ],
            )
            .unwrap();
            assert_eq!(
                ok, 0,
                "VirtualProtect({protection:#x}, {what}) fails on the host and succeeded under \
                 the shim. Every unrecognised constant that is quietly accepted becomes some \
                 permission the guest did not ask for"
            );
        }
    }

    /// The modifier bits the host *does* accept alongside real access bits,
    /// and which the shim is documented to accept and drop.
    ///
    /// `PAGE_GUARD` is deliberately absent: the host accepts `PAGE_GUARD |
    /// PAGE_READWRITE` and the shim refuses it. See
    /// [`page_guard_is_refused_although_the_host_accepts_it`], which pins that
    /// divergence rather than hiding it here.
    #[test]
    fn cache_modifiers_are_accepted_and_dropped_on_both_sides() {
        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        for (modifier, what) in [(0x200u32, "PAGE_NOCACHE"), (0x400, "PAGE_WRITECOMBINE")] {
            let requested = modifier | PAGE_READWRITE;
            let host_ok = with_host_pages(1, |base| {
                let mut old = 0u32;
                // SAFETY: `base` is a committed page.
                unsafe { win32::VirtualProtect(base, 0x1000, requested, &mut old) }
            });
            assert_ne!(
                host_ok, 0,
                "this host refuses {what}|PAGE_READWRITE, so it is not an 'accepted and \
                 dropped' modifier here and this case needs rewriting around what it does"
            );

            let ok = run(
                &mut executor,
                &body,
                vec![
                    ArgumentType::Pointer(PROTECT),
                    ArgumentType::Integer(0x1000),
                    ArgumentType::Integer(u64::from(requested)),
                    ArgumentType::Pointer(DATA),
                ],
            )
            .unwrap();
            assert_ne!(
                ok, 0,
                "the host accepts {what}|PAGE_READWRITE and the shim refused it"
            );
            assert_eq!(
                executor
                    .vm_context
                    .engine
                    .memory
                    .permissions(PROTECT)
                    .unwrap()
                    .bits(),
                (Permission::READ | Permission::WRITE).bits(),
                "{what} carries no access rights of its own, so the page must end up with \
                 exactly PAGE_READWRITE's"
            );
        }
    }

    /// A divergence, pinned rather than papered over.
    ///
    /// This host **accepts** `PAGE_GUARD | PAGE_READWRITE` and keeps the guard
    /// bit (`VirtualQuery` reads `0x104` back). The shim refuses the call:
    /// `protection_to_permission` collapses any guard protection to
    /// `Permission::NONE`, and `memory::protect` turns an empty permission that
    /// is not `PAGE_NOACCESS` into `STATUS_INVALID_PAGE_PROTECTION`.
    ///
    /// That is the *safe* direction — the shim fails loudly where Windows
    /// succeeds — and it is the right answer for remu64, whose `Permission` has
    /// no one-shot guard semantics: "accepting and dropping" the bit would hand
    /// the guest a fully accessible page and silently never fire the guard,
    /// while honouring it as `Permission::NONE` would trap every access instead
    /// of the first. But `winapi/memory.rs`'s module docs claimed the bit was
    /// "accepted and dropped", which is what the code does for `PAGE_NOCACHE`
    /// and `PAGE_WRITECOMBINE` and is not what it does for this one. The
    /// documentation has been corrected; this case is what keeps it true.
    #[test]
    fn page_guard_is_refused_although_the_host_accepts_it() {
        const PAGE_GUARD: u32 = 0x100;
        let requested = PAGE_GUARD | PAGE_READWRITE;

        let host_ok = with_host_pages(1, |base| {
            let mut old = 0u32;
            // SAFETY: `base` is a committed page. It is released without ever
            // being touched afterwards, so the armed guard never fires.
            unsafe { win32::VirtualProtect(base, 0x1000, requested, &mut old) }
        });
        assert_ne!(
            host_ok, 0,
            "this host refuses PAGE_GUARD|PAGE_READWRITE, so the divergence this case records \
             no longer exists and it should be folded into the agreeing cases above"
        );

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);
        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(requested)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        assert_eq!(
            ok, 0,
            "the shim has no guard-page semantics to offer, so it must refuse rather than \
             quietly hand back a page whose guard will never fire"
        );
        assert_eq!(
            executor
                .vm_context
                .engine
                .memory
                .permissions(PROTECT)
                .unwrap()
                .bits(),
            (Permission::READ | Permission::WRITE).bits(),
            "a refused change must leave the page as it was"
        );
    }

    // =======================================================================
    // Module lookup
    // =======================================================================

    /// A module of this process, as a minidump would record it: the full path
    /// the loader knows it by, and the base address `GetModuleHandleW` returns.
    fn host_module(name: &str) -> ModuleInfo {
        // SAFETY: the handle is a pseudo-handle that needs no release, and the
        // buffer is sized for the call.
        let (handle, path) = unsafe {
            let handle = win32::GetModuleHandleW(wide(name).as_ptr());
            assert!(
                !handle.is_null(),
                "this host has no `{name}` loaded, so it cannot be the reference"
            );
            let mut buffer = [0u16; 512];
            let len = win32::GetModuleFileNameW(handle, buffer.as_mut_ptr(), 512);
            assert!(len > 0 && (len as usize) < buffer.len());
            (
                handle as u64,
                String::from_utf16_lossy(&buffer[..len as usize]),
            )
        };
        ModuleInfo {
            name: path,
            base_address: handle,
            size: 0x10_0000,
            path: None,
        }
    }

    /// What the host's `GetModuleHandleW` answers for `name`.
    fn host_module_handle(name: &str) -> u64 {
        // SAFETY: `name` is NUL-terminated by `wide`.
        unsafe { win32::GetModuleHandleW(wide(name).as_ptr()) as u64 }
    }

    /// An executor whose emulated module list is this host's real modules, at
    /// their real paths and their real base addresses.
    ///
    /// That is what makes the comparison below a comparison of *values* rather
    /// than of verdicts: the shim answering `kernel32`'s host base address is
    /// the same `u64` the host's `GetModuleHandleW` returned.
    fn executor_with_host_modules() -> FunctionExecutor<'static> {
        let mut executor = executor();
        executor
            .windows_environment()
            .expect("install_windows_environment has run")
            .state_mut()
            .modules = vec![host_module("kernel32.dll"), host_module("ntdll.dll")];
        executor
    }

    /// Names whose answer depends on the *loader's search path* rather than on
    /// the name itself, so the emulated list — which has no search path — is
    /// not expected to reproduce the host's verdict.
    ///
    /// Windows resolves `..\System32\kernel32.dll` and `System32\kernel32.dll`
    /// to the loaded module by walking the DLL search order. The shim can only
    /// compare against paths a dump recorded, so it answers NULL. That is the
    /// safe direction, and it is excluded from the agreement check and covered
    /// by the one-way check instead.
    const NEEDS_A_SEARCH_PATH: &[&str] = &[
        "..\\System32\\kernel32.dll",
        "System32\\kernel32.dll",
        ".\\kernel32.dll",
    ];

    /// Every shape of module name worth asking both sides about. Filled in
    /// with this host's real `kernel32` path at run time where `{k32}` appears.
    const MODULE_PROBES: &[&str] = &[
        "kernel32.dll",
        "KERNEL32.DLL",
        "kernel32",
        "KeRnEl32",
        "Kernel32.Dll",
        "kernel32.",
        "kernel32.dll.dll",
        "kernel32.dll ",
        " kernel32.dll",
        "ntdll",
        "ntdll.dll",
        "NTDLL",
        "ntdll.exe",
        "C:\\Nonexistent\\kernel32.dll",
        "C:\\Windows\\SysWOW64\\kernel32.dll",
        "C:\\Program Files\\kernel32.dll",
        "D:\\kernel32.dll",
        "nonexistentdir\\kernel32.dll",
        "definitely-not-loaded.dll",
        "..\\System32\\kernel32.dll",
        "System32\\kernel32.dll",
        ".\\kernel32.dll",
    ];

    /// Ask the emulated `GetModuleHandleW` about `name`, through the
    /// trampoline, exactly as guest code would.
    fn guest_module_handle(executor: &mut FunctionExecutor<'_>, name: &str) -> u64 {
        write_wide(executor, DATA, name);
        let target = api(executor, "GetModuleHandleW");
        let body = forwarding_thunk(target);
        run(executor, &body, vec![ArgumentType::Pointer(DATA)]).unwrap()
    }

    /// The one-way check, and the reason this file exists in the shape it does.
    ///
    /// For **every** probe string, without exception and without a
    /// search-path carve-out: if the host says the module is not there, the
    /// shim must say so too. A shim that resolves a module Windows does not
    /// hands emulated code a base address the real process never had, and
    /// every offset computed from it is confidently wrong.
    ///
    /// This is the case that caught `normalise_module_name` reducing
    /// `C:\Nonexistent\kernel32.dll` to `kernel32` and answering with the real
    /// kernel32's base.
    #[test]
    fn the_shim_never_resolves_a_module_the_host_refuses() {
        let mut executor = executor_with_host_modules();
        let mut probes: Vec<String> = MODULE_PROBES.iter().map(|&s| s.to_string()).collect();
        // The host's own full path, and two spellings of it, so the strict
        // half of the rule is exercised as well as the loose half.
        let k32 = host_module("kernel32.dll").name;
        probes.push(k32.clone());
        probes.push(k32.to_uppercase());
        probes.push(k32.replace('\\', "/"));
        probes.push(format!("{}\\..\\..\\Nowhere\\kernel32.dll", k32));

        for name in &probes {
            let host = host_module_handle(name);
            if host != 0 {
                continue;
            }
            let guest = guest_module_handle(&mut executor, name);
            assert_eq!(
                guest, 0,
                "GetModuleHandleW({name:?}) is NULL on this host and {guest:#x} under the shim. \
                 A guest told a module is loaded when it is not proceeds to compute every \
                 offset from a base address the process never had"
            );
        }
    }

    /// The agreeing half: for names whose answer does not depend on the DLL
    /// search path, the shim must return the *same base address* the host
    /// returned, not merely the same verdict.
    #[test]
    fn module_names_the_host_resolves_resolve_to_the_same_base_under_the_shim() {
        let mut executor = executor_with_host_modules();
        let mut probes: Vec<String> = MODULE_PROBES
            .iter()
            .filter(|&&name| !NEEDS_A_SEARCH_PATH.contains(&name))
            .map(|&s| s.to_string())
            .collect();
        let k32 = host_module("kernel32.dll").name;
        probes.push(k32.clone());
        probes.push(k32.to_uppercase());
        probes.push(k32.replace('\\', "/"));

        let mut resolved = 0usize;
        for name in &probes {
            let host = host_module_handle(name);
            if host == 0 {
                continue;
            }
            resolved += 1;
            let guest = guest_module_handle(&mut executor, name);
            assert_eq!(
                guest, host,
                "GetModuleHandleW({name:?}) is {host:#x} on this host and {guest:#x} under the \
                 shim. Case-insensitivity, the optional `.dll`, and a full path that really is \
                 the module's are all the host's rules, not this crate's"
            );
        }
        assert!(
            resolved >= 8,
            "only {resolved} of the {} probes resolved on the host, which is too few for this \
             case to be checking the normalisation at all",
            probes.len()
        );
    }

    /// `GetModuleHandleW(NULL)` asks for the process image, which a minidump
    /// writes as the first entry in its module list.
    #[test]
    fn a_null_module_name_asks_for_the_image_on_both_sides() {
        let host = host_module_handle_null();
        assert_ne!(host, 0, "the host always has an image");

        let mut executor = executor_with_host_modules();
        let target = api(&mut executor, "GetModuleHandleW");
        let body = forwarding_thunk(target);
        let guest = run(&mut executor, &body, vec![ArgumentType::Pointer(0)]).unwrap();

        let first = executor
            .windows_environment()
            .unwrap()
            .state()
            .modules
            .first()
            .unwrap()
            .base_address;
        assert_eq!(
            guest, first,
            "a null name is the image, which for a dump is the module list's first entry"
        );
    }

    fn host_module_handle_null() -> u64 {
        // SAFETY: a null name is the documented way to ask for the image.
        unsafe { win32::GetModuleHandleW(core::ptr::null()) as u64 }
    }

    /// Two `GetProcAddress` behaviours the shim deliberately does **not**
    /// reproduce, pinned so the divergence stays a decision rather than a
    /// discovery.
    ///
    /// On this host, `GetProcAddress(kernel32, "NoSuchExport")` is NULL with
    /// `ERROR_PROC_NOT_FOUND`, and resolution by ordinal works. The shim fails
    /// the run for both: there is no export directory behind an emulated
    /// import table, so an ordinal cannot be resolved without guessing, and a
    /// name with no handler is an import nobody registered rather than an
    /// export that does not exist. `loader.rs` documents both. This case is
    /// what would notice if either started answering NULL instead — which is
    /// the "quiet zero" the whole layer is built to avoid.
    #[test]
    fn get_proc_address_refuses_where_the_host_would_answer() {
        // SAFETY: `kernel32` is loaded and the names are NUL-terminated.
        let (host_missing, host_ordinal) = unsafe {
            let k32 = win32::GetModuleHandleW(wide("kernel32.dll").as_ptr());
            (
                win32::GetProcAddress(k32, c"NoSuchExportHere".as_ptr().cast()) as u64,
                // `MAKEINTRESOURCE(1)`: the Win32 convention is that a "pointer"
                // whose high bits are all zero is an ordinal, not a string, so this
                // is the integer 1 rather than an address anything may be read from.
                win32::GetProcAddress(k32, core::ptr::without_provenance(1)) as u64,
            )
        };
        assert_eq!(
            host_missing, 0,
            "the host answers a missing export with NULL"
        );
        assert_ne!(
            host_ordinal, 0,
            "the host resolves ordinal #1 of kernel32, which is what the shim declines to guess"
        );

        let mut executor = executor_with_host_modules();
        let target = api(&mut executor, "GetProcAddress");
        let body = forwarding_thunk(target);

        // An ANSI name the shim has no handler for.
        executor
            .vm_context
            .engine
            .memory
            .write(DATA, b"NoSuchExportHere\0")
            .unwrap();
        let error = run(
            &mut executor,
            &body,
            vec![ArgumentType::Integer(0), ArgumentType::Pointer(DATA)],
        )
        .expect_err("an unregistered import must end the run rather than answer NULL")
        .to_string();
        assert!(
            error.contains("no emulated import named"),
            "the refusal must name the import, but said: {error}"
        );

        let error = run(
            &mut executor,
            &body,
            vec![ArgumentType::Integer(0), ArgumentType::Pointer(1)],
        )
        .expect_err("an ordinal must end the run rather than be guessed at")
        .to_string();
        assert!(
            error.contains("ordinal"),
            "the refusal must say it was an ordinal, but said: {error}"
        );
    }

    // =======================================================================
    // The TEB: last error and TLS
    // =======================================================================

    /// Find the byte offset inside this thread's TEB at which `value` appears
    /// as a `u32`, requiring exactly one match so the answer is not a
    /// coincidence.
    fn find_u32_in_host_teb(value: u32) -> usize {
        let mut hits = Vec::new();
        for offset in (0..TEB_SEARCH_BYTES).step_by(4) {
            if host_teb_u32(offset) == value {
                hits.push(offset);
            }
        }
        assert_eq!(
            hits.len(),
            1,
            "the sentinel {value:#x} appears at {hits:x?} in the TEB; a search that finds none \
             or several has not located the field"
        );
        hits[0]
    }

    /// As [`find_u32_in_host_teb`], for a `u64`.
    fn find_u64_in_host_teb(value: u64) -> usize {
        let mut hits = Vec::new();
        for offset in (0..TEB_SEARCH_BYTES).step_by(8) {
            if host_teb_u64(offset) == value {
                hits.push(offset);
            }
        }
        assert_eq!(
            hits.len(),
            1,
            "the sentinel {value:#x} appears at {hits:x?} in the TEB; a search that finds none \
             or several has not located the slot"
        );
        hits[0]
    }

    /// Where `TEB.LastErrorValue` really is, found rather than declared: write
    /// a sentinel through `SetLastError` and see which word of the TEB changed.
    #[test]
    fn the_last_error_field_is_where_the_host_puts_it() {
        const SENTINEL: u32 = 0xDEAD_1234;
        // SAFETY: SetLastError only writes this thread's own TEB field.
        unsafe { win32::SetLastError(SENTINEL) };
        assert_eq!(
            // SAFETY: as above.
            unsafe { win32::GetLastError() },
            SENTINEL,
            "the host's own pair must round-trip, or the word found below is not the field \
             GetLastError reads"
        );
        let offset = find_u32_in_host_teb(SENTINEL);
        assert_eq!(
            u64::try_from(offset).unwrap(),
            TEB_LAST_ERROR_OFFSET,
            "SetLastError wrote TEB+{offset:#x} on this host and rdex looks at \
             TEB+{TEB_LAST_ERROR_OFFSET:#x}. Optimised code reads gs:[{TEB_LAST_ERROR_OFFSET:#x}] \
             inline instead of calling GetLastError, so the two must be the same byte"
        );

        // And the same field, through the emulated pair, landing in the guest
        // TEB at the offset just measured.
        let mut executor = executor();
        call_api(
            &mut executor,
            "SetLastError",
            vec![ArgumentType::Integer(u64::from(SENTINEL))],
        )
        .unwrap();
        assert_eq!(
            guest_u32(&executor, TEB + offset as u64),
            SENTINEL,
            "SetLastError must write the byte the host writes, so that a guest reading \
             gs:[{offset:#x}] directly sees the same value the API reports"
        );
        assert_eq!(
            call_api(&mut executor, "GetLastError", vec![]).unwrap(),
            u64::from(SENTINEL),
            "and GetLastError must read it back"
        );
    }

    /// Where `TEB.TlsSlots` really is and how far apart its entries are, found
    /// rather than declared.
    ///
    /// Two indices are used, not one: a single hit fixes the array's base only
    /// if the stride is already known, and the stride is exactly the sort of
    /// thing a shim gets wrong.
    #[test]
    fn the_tls_slots_are_where_and_how_far_apart_the_host_puts_them() {
        // SAFETY: every index is allocated to this thread here and freed below.
        unsafe {
            let first = win32::TlsAlloc();
            let second = win32::TlsAlloc();
            assert_ne!(first, u32::MAX);
            assert_ne!(second, u32::MAX);

            let first_value = 0x5A5A_0000_0000_0001u64;
            let second_value = 0x5A5A_0000_0000_0002u64;
            win32::TlsSetValue(first, first_value as *mut u8);
            win32::TlsSetValue(second, second_value as *mut u8);

            let first_offset = find_u64_in_host_teb(first_value);
            let second_offset = find_u64_in_host_teb(second_value);

            win32::TlsFree(first);
            win32::TlsFree(second);

            let stride = (second_offset - first_offset) / (second - first) as usize;
            assert_eq!(
                stride, 8,
                "the host's TLS slots are {stride} bytes apart; rdex indexes them by 8"
            );

            let base = first_offset - stride * first as usize;
            assert_eq!(
                u64::try_from(base).unwrap(),
                TEB_TLS_SLOTS_OFFSET,
                "the host's TlsSlots array starts at TEB+{base:#x} and rdex uses \
                 TEB+{TEB_TLS_SLOTS_OFFSET:#x}. Optimised code reads \
                 gs:[{TEB_TLS_SLOTS_OFFSET:#x} + 8*index] inline, so a wrong base makes the \
                 inline and the called paths disagree"
            );
            assert_eq!(
                slot_address(TEB, first).unwrap(),
                TEB + first_offset as u64,
                "and rdex's own slot_address must land on the byte the host used for that index"
            );
        }
    }

    /// `TLS_MINIMUM_AVAILABLE`, measured: the first index whose value the host
    /// does *not* keep in the inline `TlsSlots` array is where the expansion
    /// array begins, and that boundary is the number of inline slots.
    #[test]
    fn the_number_of_inline_tls_slots_is_the_one_the_host_has() {
        // Enough indices to be sure of crossing the boundary even if this
        // process already holds some.
        const CLAIMED: usize = 96;

        // SAFETY: every index is this thread's, and all are freed below.
        let boundary = unsafe {
            let mut indices = Vec::new();
            for _ in 0..CLAIMED {
                let index = win32::TlsAlloc();
                if index == u32::MAX {
                    break;
                }
                indices.push(index);
            }
            assert!(
                indices
                    .iter()
                    .any(|&i| i as u64 >= TLS_MINIMUM_AVAILABLE_U64),
                "this host handed out only {:?}.. — none past the inline array — so the \
                 boundary cannot be measured",
                indices.first()
            );

            for (nth, &index) in indices.iter().enumerate() {
                win32::TlsSetValue(
                    index,
                    (0x5A5A_0000_0000_0000u64 | (nth as u64 + 1)) as *mut u8,
                );
            }

            // The *lowest* index whose value is not in the inline array, not
            // the first one in allocation order: TlsAlloc hands out increasing
            // indices from a fresh process but nothing promises it, and the
            // boundary is a property of the array rather than of the order.
            let mut boundary: Option<u32> = None;
            for (nth, &index) in indices.iter().enumerate() {
                let expected = 0x5A5A_0000_0000_0000u64 | (nth as u64 + 1);
                let offset = TEB_TLS_SLOTS_OFFSET as usize + 8 * index as usize;
                let inline = offset + 8 <= TEB_SEARCH_BYTES && host_teb_u64(offset) == expected;
                if !inline {
                    boundary = Some(boundary.map_or(index, |lowest| lowest.min(index)));
                }
            }
            for index in indices {
                win32::TlsFree(index);
            }
            boundary
        };

        let boundary = boundary.expect(
            "every index this host handed out was in the inline array, so there is no boundary \
             to compare against",
        );
        assert_eq!(
            u64::from(boundary),
            TLS_MINIMUM_AVAILABLE_U64,
            "the host's inline TlsSlots array holds {boundary} entries and rdex backs \
             {TLS_MINIMUM_AVAILABLE_U64}. Backing more would write past the array into whatever \
             the TEB keeps after it; backing fewer would refuse indices the host serves inline"
        );
    }

    /// `TLS_MINIMUM_AVAILABLE` as a `u64`, since the comparisons above are all
    /// against index values.
    const TLS_MINIMUM_AVAILABLE_U64: u64 = rdex::winapi::TLS_MINIMUM_AVAILABLE as u64;

    /// The `TlsAlloc`/`TlsSetValue`/`TlsGetValue`/`TlsFree` contract, verdict
    /// for verdict against the host.
    ///
    /// Which *index* `TlsAlloc` returns is policy — it depends on what the rest
    /// of the process has claimed — so only the properties a guest can rely on
    /// are compared: a fresh slot reads zero, a written slot reads back, a
    /// first free succeeds, a second fails, and an out-of-range free fails.
    #[test]
    fn the_tls_lifecycle_matches_the_hosts_verdict_for_verdict() {
        // SAFETY: the index is this thread's for the whole sequence.
        let host = unsafe {
            let index = win32::TlsAlloc();
            assert_ne!(index, u32::MAX, "the host had no free TLS index");
            let fresh = win32::TlsGetValue(index) as u64;
            win32::TlsSetValue(index, 0x1234_5678_9abc_def0u64 as *mut u8);
            let written = win32::TlsGetValue(index) as u64;
            let first_free = win32::TlsFree(index) != 0;
            let second_free = win32::TlsFree(index) != 0;
            let huge_free = win32::TlsFree(u32::MAX) != 0;
            (fresh, written, first_free, second_free, huge_free)
        };
        assert_eq!(host.0, 0, "a fresh host slot reads zero");
        assert_eq!(
            host.1, 0x1234_5678_9abc_def0,
            "and a written slot reads back"
        );
        assert!(host.2, "the first TlsFree succeeds on the host");
        assert!(!host.3, "the second does not");
        assert!(!host.4, "nor does freeing an index nobody allocated");

        let mut executor = executor();
        let index = call_api(&mut executor, "TlsAlloc", vec![]).unwrap();
        assert_ne!(
            index, 0xFFFF_FFFF,
            "the shim had no free TLS index, so nothing below is being checked"
        );

        assert_eq!(
            call_api(
                &mut executor,
                "TlsGetValue",
                vec![ArgumentType::Integer(index)]
            )
            .unwrap(),
            host.0,
            "a slot nobody has written reads zero on the host, and Windows guarantees that to \
             every guest that never initialises one"
        );

        call_api(
            &mut executor,
            "TlsSetValue",
            vec![
                ArgumentType::Integer(index),
                ArgumentType::Integer(0x1234_5678_9abc_def0),
            ],
        )
        .unwrap();
        assert_eq!(
            call_api(
                &mut executor,
                "TlsGetValue",
                vec![ArgumentType::Integer(index)]
            )
            .unwrap(),
            host.1,
            "a written slot must read back the value that was written"
        );
        assert_eq!(
            guest_u64(&executor, slot_address(TEB, index as u32).unwrap()),
            host.1,
            "and it must live in the TEB where inlined `mov rax, gs:[0x1480+8*i]` finds it, \
             not in a host-side table only TlsGetValue can see"
        );

        assert_ne!(
            call_api(&mut executor, "TlsFree", vec![ArgumentType::Integer(index)]).unwrap(),
            0,
            "the first TlsFree succeeds on the host"
        );
        assert_eq!(
            call_api(&mut executor, "TlsFree", vec![ArgumentType::Integer(index)]).unwrap(),
            0,
            "and the second fails there, so a shim that succeeds twice hides a double free"
        );
        assert_eq!(
            call_api(
                &mut executor,
                "TlsFree",
                vec![ArgumentType::Integer(0xFFFF_FFFF)]
            )
            .unwrap(),
            0,
            "freeing an index nobody allocated fails on the host"
        );
    }

    /// A TLS index the host serves out of its *expansion* array, which this
    /// environment does not model.
    ///
    /// The host answers `TlsGetValue(64)` from `TEB.TlsExpansionSlots`, an
    /// array the kernel allocates lazily and which a dump may or may not have
    /// captured. `tls::slot_address` refuses rather than inventing a pointer.
    /// That is a deliberate divergence — the failing direction, which costs a
    /// run and says why — and this case is what keeps it from silently
    /// becoming a read of whatever sits after the inline array.
    #[test]
    fn an_expansion_array_index_is_refused_rather_than_read_past_the_inline_array() {
        let index = TLS_MINIMUM_AVAILABLE_U64;
        assert!(
            slot_address(TEB, index as u32).is_err(),
            "index {index} is the first of the expansion array; computing an address for it \
             would read {} bytes past the end of TlsSlots",
            8
        );

        let mut executor = executor();
        let error = call_api(
            &mut executor,
            "TlsGetValue",
            vec![ArgumentType::Integer(index)],
        )
        .expect_err("an expansion-array index must end the run rather than read past the array")
        .to_string();
        assert!(
            error.contains("expansion"),
            "the refusal must name the expansion array, but said: {error}"
        );
    }
}
