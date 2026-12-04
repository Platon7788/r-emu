//! 32-bit SEH — the `FS:[0]` handler chain — against a real 32-bit Windows
//! thread running the same handlers.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference is Windows' own x86 `RtlDispatchException` and `RtlUnwind`,
//! in a WoW64 child process built from `rdex/tests/win32_fixture/seh32.rs`,
//! and what is compared is `rdex::winapi::exceptions`' walk of the same chain
//! over the same bytes. A red case is a **dispatcher / shim** defect (the
//! record built for a fault, the order the chain is walked in, the unwind
//! pass, the context a continue restores) until a single instruction has
//! been shown to diverge on a bare `remu64::Engine`; the instruction oracle
//! for that is `remu64/tests/differential/`.
//!
//! # Why a child process
//!
//! The reason `win32_join_oracle.rs` gives: `FS` inside a compatibility-mode
//! excursion of this 64-bit process does not describe a readable 32-bit
//! TEB, and the whole of 32-bit SEH is reached through `FS:[0]`. So the
//! fixture is a real 32-bit program: it registers handlers with the
//! `push handler; push fs:[0]; mov fs:[0], esp` prologue MSVC emits for
//! `__try`, provokes the fault, and every handler writes what it was handed
//! into one results buffer. The native run prints the buffer after each
//! case; the emulated run loads the **same executable** through
//! [`PeProcess`] (the synthetic 32-bit TEB, `FS` pointed at it, the imports
//! bound to the environment's trampolines), calls the same function with
//! `Abi::Cdecl32`, and reads the buffer out of guest memory. Nothing here
//! writes an expected number down.
//!
//! # What was measured, and where the host overruled the brief (2026-09-18)
//!
//! - The x86 `CONTEXT` offsets `rdex::winapi::context` states are the ones
//!   the child's own `RtlCaptureContext` writes to: `Edi 0x9c`, `Esi 0xa0`,
//!   `Ebx 0xa4`, `Edx 0xa8`, `Ecx 0xac`, `Eax 0xb0`, `Ebp 0xb4`, `Eip 0xb8`,
//!   `Esp 0xc4`, `ContextFlags 0x0`; the capture writes `0x10007`
//!   (`CONTEXT_FULL`) and stops at `0xcc` — `ExtendedRegisters` is not
//!   written.
//! - A hardware exception's context carries `ContextFlags` **`0x1007f`**
//!   (`CONTEXT_ALL | CONTEXT_XSTATE`), and so does `RaiseException`'s — one
//!   value on x86 where x64 has two.
//! - **`RaiseException`'s `ExceptionFlags` are `0` on x86**, not the
//!   `EXCEPTION_SOFTWARE_ORIGINATE` (`0x80`) the x64 host sets; the
//!   dispatcher's x86 path writes what this host wrote.
//! - `int3`: `ExceptionAddress` and `Eip` both on the `int3`, one
//!   parameter, as on x64.
//! - An access violation's `ExceptionInformation` is `[1, 0]` for the write
//!   to address zero, two parameters; the establisher frame is the faulting
//!   `esp` itself when the record was the last thing pushed.
//! - **`RtlUnwind` ignores `TargetIp` on x86**: it returns to its caller
//!   (through `NtContinue`, with `eax = ReturnValue` and `FS:[0]` =
//!   `TargetFrame`), and the handler makes the transfer to the landing pad
//!   itself, as the CRT's `_except_handler4` does. Each frame below the
//!   target has its handler called once with `EXCEPTION_UNWINDING` and the
//!   caller's captured context (`ContextFlags 0x10007`, `Eax = ReturnValue`),
//!   then is unlinked; the target frame's handler is not called; the
//!   callee-saved registers do not survive the call.
//! - Inside a handler the host's `FS:[0]` is **not** the frame being
//!   dispatched but a protector frame `RtlpExecuteHandlerForException`
//!   pushed below it; the emulator pushes none, so that word is pinned per
//!   side and not compared.
//! - The chain's last `Next` is a CRT frame on the host and
//!   `0xffffffff` under the emulator; pinned per side.
//!
//! Measured in fix round 1 (the same day), each first inferred and then
//! overruled or confirmed by the host:
//! - A frame handler continuing a `RaiseException(..,
//!   EXCEPTION_NONCONTINUABLE, ..)` gets `STATUS_NONCONTINUABLE_EXCEPTION`
//!   with flags **`0x1`** (no `0x80`, as for everything the x86 host
//!   raises), **chained to the first record** (x64's chains to nothing),
//!   `ContextFlags` **`0x1007f`** (not the capture's `0x10007` the x64
//!   path's rule predicted), no parameters, at an address inside ntdll.
//! - `RtlUnwind(frame, label, NULL, 0)` — the CRT's own call shape — hands
//!   the handlers a `STATUS_UNWIND` record, flags `0x2`, no parameters,
//!   chained to nothing, whose `ExceptionAddress` is `RtlUnwind`'s return
//!   address (the unwind context's `Eip`); the dispatcher's own record is
//!   left untouched. The unwind context's `Esp` is the caller's `esp` once
//!   the call has returned (pinned per side against the `esp` the fixture
//!   records right after the call).
//! - A chain head inside the image, under a vectored handler: the host
//!   calls the vectored handler with the record's flags still `0`, never
//!   calls the off-stack record's handler nor the top-level filter behind
//!   it, and ends the process with the fault's own code; the emulator
//!   calls the same vectored handler and refuses the record by name.
//!   `EXCEPTION_STACK_INVALID` on the record and `STATUS_BAD_STACK` from
//!   `RtlUnwind` stay inferred from ntdll, not measured.
//! - A record's `ExceptionInformation` slots past `NumberParameters` are
//!   whatever the host left there; only the counted ones are compared.
//!
//! # Host requirements
//!
//! Windows on x86-64 with the `i686-pc-windows-msvc` target installed for
//! the pinned toolchain, and the ability to start a WoW64 child. The gate
//! is `RDEX_REQUIRE_SEH32_ORACLE=1`, which turns the skip into a failure;
//! `cargo xtask gate` sets it. The fixture is linked `/SAFESEH:NO`, because
//! a SafeSEH image's dispatcher refuses any handler not in its handler
//! table, and hand-registered handlers are not in it — measured: the first
//! build died at the first fault.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many cases have skipped.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether a skip must be a failure.
fn strict() -> bool {
    std::env::var("RDEX_REQUIRE_SEH32_ORACLE").as_deref() == Ok("1")
}

/// The decision behind every gate below, taking both inputs as arguments so
/// the strict-mode panic can be exercised on a host that has the capability.
fn oracle_check(capable: bool, strict: bool, what: &str) -> bool {
    if capable {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_SEH32_ORACLE=1 but this host cannot {what}: the 32-bit SEH comparisons that depend on it did not run, so they verified nothing"
        );
    }
    eprintln!("skipping: this host cannot {what}");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true, "do the thing"));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false, "do the thing"));
}

#[test]
fn a_capable_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true, "do the thing"));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_seh32_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !oracle_check(
            cfg!(all(windows, target_arch = "x86_64")),
            strict(),
            "start a 32-bit Windows process"
        ),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

// ===========================================================================
// Host-free: the chain's refusals, on a bare 32-bit guest
// ===========================================================================

/// A 32-bit guest with nothing in it: a TEB page, a code page and the
/// environment. The cases below hand-assemble a fault under a chain they
/// build themselves.
mod bare {
    use rdex::process_trait::VmMemory;
    use rdex::{Abi, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait, ReturnKind};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait, OwnedMemory};

    pub const TEB: u64 = 0x7020_0000;
    pub const CODE: u64 = 0x0060_0000;

    pub struct Bare32;
    impl ProcessTrait for Bare32 {
        fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
            None
        }
        fn create_memory(&self) -> anyhow::Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> anyhow::Result<u64> {
            Ok(TEB)
        }
        fn get_architecture(&self) -> ProcessArchitecture {
            ProcessArchitecture::X86
        }
    }
    pub static PROCESS: Bare32 = Bare32;

    /// An executor over the bare process with the code page mapped and the
    /// chain's head set to the terminator.
    pub fn executor() -> FunctionExecutor<'static> {
        let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
        executor.install_windows_environment().unwrap();
        let memory = &mut executor.vm_context.engine.memory;
        memory.map(TEB, 0x2000, Permission::ALL).unwrap();
        memory.write_u32(TEB, 0xFFFF_FFFF).unwrap();
        memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        executor
    }

    /// Assemble 32-bit code at `address`.
    pub fn assemble(
        address: u64,
        build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
    ) -> Vec<u8> {
        let mut assembler = iced_x86::code_asm::CodeAssembler::new(32).unwrap();
        build(&mut assembler).unwrap();
        assembler.assemble(address).unwrap()
    }

    /// Run the code at [`CODE`] as a `__cdecl` function of no arguments.
    pub fn run(executor: &mut FunctionExecutor<'_>) -> anyhow::Result<u32> {
        Ok(executor
            .execute_win32_function(CODE, Abi::Cdecl32, vec![], ReturnKind::InRegister)?
            .eax)
    }
}

/// A record whose `Next` is itself: the walk must end by name, not spin.
/// This is the host-free twin of the chain walk's cycle refusal; the
/// stack-bounds refusal is beside it.
#[test]
fn a_chain_that_cycles_is_refused_by_name() {
    use iced_x86::code_asm::*;
    let mut executor = bare::executor();
    // `push handler; push esp+?`: a record whose Next points at itself.
    // The handler (never reached: the second visit is the refusal) is a
    // `ret`-only stub at CODE + 0x100 that answers ContinueSearch.
    let handler = bare::CODE + 0x100;
    let bytes = bare::assemble(bare::CODE, |a| {
        a.push(handler as u32 as i32)?;
        a.push(esp)?; // a placeholder Next, patched below
        a.mov(dword_ptr(esp), esp)?; // Next = the record itself
        a.mov(dword_ptr(0u32).fs(), esp)?;
        a.xor(eax, eax)?;
        a.mov(dword_ptr(eax), eax)?;
        a.ret()
    });
    let stub = bare::assemble(handler, |a| {
        a.mov(eax, 1u32)?;
        a.ret()
    });
    let memory = &mut executor.vm_context.engine.memory;
    use remu64::memory::MemoryTrait as _;
    memory.write(bare::CODE, &bytes).unwrap();
    memory.write(handler, &stub).unwrap();
    let error = bare::run(&mut executor)
        .expect_err("a chain that cycles must end the run by name")
        .to_string();
    for needle in [
        "EXCEPTION_REGISTRATION_RECORD",
        "cycle",
        "STATUS_ACCESS_VIOLATION",
    ] {
        assert!(
            error.contains(needle),
            "the refusal must say `{needle}`; it says: {error}"
        );
    }
}

/// A record `FS:[0]` names that lies outside the guest's stack is refused
/// by name, as the host's dispatcher refuses it (`STATUS_BAD_STACK`).
#[test]
fn a_record_off_the_stack_is_refused_by_name() {
    use iced_x86::code_asm::*;
    let mut executor = bare::executor();
    let bytes = bare::assemble(bare::CODE, |a| {
        // The chain head points into the code page, not the stack.
        a.mov(dword_ptr(0u32).fs(), (bare::CODE + 0x800) as u32)?;
        a.xor(eax, eax)?;
        a.mov(dword_ptr(eax), eax)?;
        a.ret()
    });
    use remu64::memory::MemoryTrait as _;
    executor
        .vm_context
        .engine
        .memory
        .write(bare::CODE, &bytes)
        .unwrap();
    let error = bare::run(&mut executor)
        .expect_err("a record off the stack must end the run by name")
        .to_string();
    for needle in ["EXCEPTION_REGISTRATION_RECORD", "stack", "STATUS_BAD_STACK"] {
        assert!(
            error.contains(needle),
            "the refusal must say `{needle}`; it says: {error}"
        );
    }
}

/// A record on the stack but not four-byte aligned is refused by name —
/// for the chain **head** (record 0), which the bounds test alone would
/// pass, so the alignment rule has to fire on its own. Controller probe at
/// the wave-5 merge: with the alignment test skipped for record 0 nothing in
/// the suite went red; this pins it.
#[test]
fn a_misaligned_chain_head_is_refused_by_name() {
    use iced_x86::code_asm::*;
    let mut executor = bare::executor();
    let bytes = bare::assemble(bare::CODE, |a| {
        // Build a well-formed record on the stack, then point FS:[0] one
        // byte past it: inside the stack, misaligned.
        a.push(bare::CODE as u32 as i32)?; // any handler address
        a.push(dword_ptr(0u32).fs())?;
        a.lea(eax, dword_ptr(esp + 1))?;
        a.mov(dword_ptr(0u32).fs(), eax)?;
        a.xor(eax, eax)?;
        a.mov(dword_ptr(eax), eax)?;
        a.ret()
    });
    use remu64::memory::MemoryTrait as _;
    executor
        .vm_context
        .engine
        .memory
        .write(bare::CODE, &bytes)
        .unwrap();
    let error = bare::run(&mut executor)
        .expect_err("a misaligned chain head must end the run by name")
        .to_string();
    for needle in [
        "EXCEPTION_REGISTRATION_RECORD",
        "record 0 of the FS:[0] chain",
        "not four-byte aligned",
    ] {
        assert!(
            error.contains(needle),
            "the refusal must say `{needle}`; it says: {error}"
        );
    }
}

/// A record inside the stack's bounds on a page that is not mapped — a
/// guard page, or a stack page a dump did not capture — is a refusal
/// naming the record and the chain, not the engine's raw read error.
#[test]
fn a_record_on_an_unmapped_stack_page_is_refused_naming_it() {
    use iced_x86::code_asm::*;
    let mut executor = bare::executor();
    // The lowest page of the layout's stack band, unmapped by hand.
    let page = 0x7FE0_0000u64;
    let bytes = bare::assemble(bare::CODE, |a| {
        a.mov(dword_ptr(0u32).fs(), page as u32)?;
        a.xor(eax, eax)?;
        a.mov(dword_ptr(eax), eax)?;
        a.ret()
    });
    use remu64::memory::MemoryTrait as _;
    let memory = &mut executor.vm_context.engine.memory;
    memory.write(bare::CODE, &bytes).unwrap();
    memory.unmap(page, 0x1000).unwrap();
    let error = bare::run(&mut executor)
        .expect_err("a record on an unmapped page must end the run by name")
        .to_string();
    for needle in [
        "the EXCEPTION_REGISTRATION_RECORD at 0x7fe00000 (record 0 of the FS:[0] chain) lies inside the thread's stack but its Next at 0x7fe00000 cannot be read",
        "STATUS_ACCESS_VIOLATION",
    ] {
        assert!(
            error.contains(needle),
            "the refusal must say `{needle}`; it says: {error}"
        );
    }
}

/// A well-formed record whose `Handler` is in no executable memory —
/// nothing mapped there, or a page mapped without execute permission — is
/// refused by name before any call: the host never calls such a handler
/// (its `RtlIsValidHandler` finds no image and no executable page there),
/// and calling it would only fault at its first fetch, dispatch that fault
/// to the same handler, and recurse to the depth limit. Task X86-FINISH:
/// SysWOW64 ntdll's `ExecuteHandler2@20`, probed with a sentinel `edx`,
/// registers exactly such a handler (a scratch sentinel page, mapped for
/// reading and writing).
#[test]
fn a_handler_in_no_executable_memory_is_refused_by_name_before_any_call() {
    use iced_x86::code_asm::*;
    use remu64::Permission;
    use remu64::memory::MemoryTrait as _;
    let handler = 0x5EED_0200u32;
    for (mapped, place) in [
        (None, "is not mapped"),
        (
            Some(Permission::READ | Permission::WRITE),
            "is mapped without execute permission",
        ),
    ] {
        let mut executor = bare::executor();
        let bytes = bare::assemble(bare::CODE, |a| {
            a.push(handler as i32)?;
            a.push(dword_ptr(0u32).fs())?;
            a.mov(dword_ptr(0u32).fs(), esp)?;
            a.xor(eax, eax)?;
            a.mov(dword_ptr(eax), eax)?;
            a.ret()
        });
        let memory = &mut executor.vm_context.engine.memory;
        memory.write(bare::CODE, &bytes).unwrap();
        if let Some(permissions) = mapped {
            memory
                .map(u64::from(handler) & !0xfff, 0x1000, permissions)
                .unwrap();
        }
        let error = bare::run(&mut executor)
            .expect_err("a handler in no executable memory must end the run by name")
            .to_string();
        for needle in [
            "the handler at 0x5eed0200 of the EXCEPTION_REGISTRATION_RECORD at",
            &format!("(record 0 of the FS:[0] chain) {place}"),
            "STATUS_ACCESS_VIOLATION",
        ] {
            assert!(
                error.contains(needle),
                "the refusal must say `{needle}`; it says: {error}"
            );
        }
        assert!(
            !error.contains("guest-call depth"),
            "the handler must not be called; it says: {error}"
        );
    }
}

/// The x86 `RtlUnwind` walks whatever record it is handed: `STATUS_LONGJUMP`
/// and `STATUS_UNWIND_CONSOLIDATE` are what the x64 `RtlUnwindEx` and
/// `RtlRestoreContext` act on, and the x86 shim has no such rule — a
/// 32-bit guest unwinding with a `STATUS_LONGJUMP` record to the head frame
/// continues in its caller with `eax = ReturnValue`.
#[test]
fn the_x86_rtl_unwind_takes_a_longjump_record_as_it_is() {
    use iced_x86::code_asm::*;
    let mut executor = bare::executor();
    let unwind = executor
        .windows_environment()
        .unwrap()
        .trampoline("RtlUnwind")
        .expect("RtlUnwind is registered");
    let record = bare::CODE + 0x800;
    let handler = bare::CODE + 0x100;
    let bytes = bare::assemble(bare::CODE, |a| {
        a.push(handler as u32 as i32)?;
        a.push(dword_ptr(0u32).fs())?;
        a.mov(dword_ptr(0u32).fs(), esp)?;
        // `RtlUnwind(TargetFrame = esp, TargetIp = 0, &record, ReturnValue = 0x55)`
        a.push(0x55u32)?;
        a.push(record as u32 as i32)?;
        a.push(0u32)?;
        a.push(esp)?;
        // The frame's address is the first argument: `esp` after its own
        // push points at the slot, so fix the slot to the frame itself.
        a.mov(ecx, esp)?;
        a.add(ecx, 16)?;
        a.mov(dword_ptr(esp), ecx)?;
        a.mov(edx, unwind as u32)?;
        a.call(edx)?;
        a.pop(dword_ptr(0u32).fs())?;
        a.add(esp, 4)?;
        a.ret()
    });
    let stub = bare::assemble(handler, |a| {
        a.mov(eax, 1u32)?;
        a.ret()
    });
    use remu64::memory::MemoryTrait as _;
    let memory = &mut executor.vm_context.engine.memory;
    memory.write(bare::CODE, &bytes).unwrap();
    memory.write(handler, &stub).unwrap();
    // An x86 `EXCEPTION_RECORD` carrying `STATUS_LONGJUMP`, no parameters.
    memory.write_u32(record, 0x8000_0026).unwrap();
    let value = bare::run(&mut executor).unwrap_or_else(|error| {
        panic!("the x86 RtlUnwind must take a STATUS_LONGJUMP record as it is: {error:#}")
    });
    assert_eq!(value, 0x55, "eax = ReturnValue once RtlUnwind has returned");
}

/// A handler answering `ExceptionNestedException`, `ExceptionCollidedUnwind`
/// or a value that is no disposition is refused by name, as on x64.
#[test]
fn a_handler_answering_no_disposition_is_refused_by_name() {
    use iced_x86::code_asm::*;
    for (answer, needle) in [
        (2u32, "ExceptionNestedException"),
        (3, "ExceptionCollidedUnwind"),
        (7, "STATUS_INVALID_DISPOSITION"),
    ] {
        let mut executor = bare::executor();
        let handler = bare::CODE + 0x100;
        let bytes = bare::assemble(bare::CODE, |a| {
            a.push(handler as u32 as i32)?;
            a.push(dword_ptr(0u32).fs())?;
            a.mov(dword_ptr(0u32).fs(), esp)?;
            a.xor(eax, eax)?;
            a.mov(dword_ptr(eax), eax)?;
            a.ret()
        });
        let stub = bare::assemble(handler, |a| {
            a.mov(eax, answer)?;
            a.ret()
        });
        use remu64::memory::MemoryTrait as _;
        let memory = &mut executor.vm_context.engine.memory;
        memory.write(bare::CODE, &bytes).unwrap();
        memory.write(handler, &stub).unwrap();
        let error = bare::run(&mut executor)
            .expect_err("a disposition the dispatcher does not model must end the run by name")
            .to_string();
        assert!(
            error.contains(needle) && error.contains("STATUS_ACCESS_VIOLATION"),
            "answer {answer}: the refusal must say `{needle}` and name the fault; it says: {error}"
        );
    }
}

/// The positive host-free case: a 32-bit guest's fault reaches the handler
/// its `FS:[0]` chain names, which continues with `Eip` moved past the
/// store, and the function returns what it put in `eax` after it.
#[test]
fn a_32_bit_guests_fault_reaches_its_fs0_handler() {
    use iced_x86::code_asm::*;
    let mut executor = bare::executor();
    let handler = bare::CODE + 0x100;
    let bytes = bare::assemble(bare::CODE, |a| {
        a.push(handler as u32 as i32)?;
        a.push(dword_ptr(0u32).fs())?;
        a.mov(dword_ptr(0u32).fs(), esp)?;
        a.xor(eax, eax)?;
        a.mov(dword_ptr(eax), eax)?; // 2 bytes: `89 00`
        a.mov(eax, 0x5EED_0032u32)?;
        a.pop(dword_ptr(0u32).fs())?;
        a.add(esp, 4)?;
        a.ret()
    });
    // `EXCEPTION_DISPOSITION handler(record, frame, context, dc)`: Eip += 2,
    // answer ExceptionContinueExecution.
    let stub = bare::assemble(handler, |a| {
        a.mov(ecx, dword_ptr(esp + 12))?; // CONTEXT*
        a.add(dword_ptr(ecx + 0xb8), 2)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    use remu64::memory::MemoryTrait as _;
    let memory = &mut executor.vm_context.engine.memory;
    memory.write(bare::CODE, &bytes).unwrap();
    memory.write(handler, &stub).unwrap();
    let value = bare::run(&mut executor).unwrap_or_else(|error| {
        panic!("the fault must reach the FS:[0] handler and continue: {error:#}")
    });
    assert_eq!(value, 0x5EED_0032);
}

/// The same case with a TEB whose `NtTib.StackBase/StackLimit` name a
/// range the run's stack is not in — a dumped thread's TEB, whose stack is
/// not where `FunctionExecutor` puts `esp` — must still reach the handler:
/// a record is accepted in the TEB's range **or** the layout's band. The
/// first draft took the TEB's range alone when it was set and refused every
/// record a dumped process pushed (review H1); `win32_join_oracle.rs`'s
/// dump cell is the product-path twin of this test.
#[test]
fn a_teb_naming_another_stack_does_not_refuse_a_record_on_the_bands_stack() {
    use iced_x86::code_asm::*;
    let mut executor = bare::executor();
    let handler = bare::CODE + 0x100;
    let bytes = bare::assemble(bare::CODE, |a| {
        a.push(handler as u32 as i32)?;
        a.push(dword_ptr(0u32).fs())?;
        a.mov(dword_ptr(0u32).fs(), esp)?;
        a.xor(eax, eax)?;
        a.mov(dword_ptr(eax), eax)?;
        a.mov(eax, 0x5EED_0033u32)?;
        a.pop(dword_ptr(0u32).fs())?;
        a.add(esp, 4)?;
        a.ret()
    });
    let stub = bare::assemble(handler, |a| {
        a.mov(ecx, dword_ptr(esp + 12))?;
        a.add(dword_ptr(ecx + 0xb8), 2)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    use remu64::memory::MemoryTrait as _;
    let memory = &mut executor.vm_context.engine.memory;
    memory.write(bare::CODE, &bytes).unwrap();
    memory.write(handler, &stub).unwrap();
    // `NtTib.StackBase` at +4 and `NtTib.StackLimit` at +8 of the x86 TEB:
    // a stack somewhere else entirely.
    memory.write_u32(bare::TEB + 4, 0x0080_0000).unwrap();
    memory.write_u32(bare::TEB + 8, 0x0070_0000).unwrap();
    let value = bare::run(&mut executor).unwrap_or_else(|error| {
        panic!(
            "a record on the layout's stack must be accepted although the TEB names another stack: {error:#}"
        )
    });
    assert_eq!(value, 0x5EED_0033);

    // And a record in neither range is refused naming both ranges.
    let mut executor = bare::executor();
    let bytes = bare::assemble(bare::CODE, |a| {
        a.mov(dword_ptr(0u32).fs(), (bare::CODE + 0x800) as u32)?;
        a.xor(eax, eax)?;
        a.mov(dword_ptr(eax), eax)?;
        a.ret()
    });
    let memory = &mut executor.vm_context.engine.memory;
    memory.write(bare::CODE, &bytes).unwrap();
    memory.write_u32(bare::TEB + 4, 0x0080_0000).unwrap();
    memory.write_u32(bare::TEB + 8, 0x0070_0000).unwrap();
    let error = bare::run(&mut executor)
        .expect_err("a record in neither range must end the run by name")
        .to_string();
    for needle in [
        "the layout's stack band 0x7fe00000..0x7ff00000",
        "the TEB's NtTib.StackLimit..StackBase 0x700000..0x800000",
        "inferred from ntdll",
    ] {
        assert!(
            error.contains(needle),
            "the refusal must say `{needle}`; it says: {error}"
        );
    }
}

// ===========================================================================
// The oracle
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It ties this module's `#[cfg]` to the gate that
    /// claims these comparisons are running (see `win32_join_oracle.rs`).
    pub(super) const COMPILED: () = ();

    use super::{oracle_check, strict};
    use rdex::win32_call::Abi;
    use rdex::winapi::UnhandledException;
    use rdex::winapi::context as ctx;
    use rdex::{FunctionExecutor, PeProcess, ReturnKind};
    use remu64::memory::MemoryTrait as _;
    use std::collections::HashMap;
    use std::io::BufRead;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;

    // -----------------------------------------------------------------------
    // The results buffer, as the fixture lays it out
    // -----------------------------------------------------------------------

    const RESULTS_WORDS: usize = 8 + 8 * 16;
    const ENTRY_WORDS: usize = 16;
    const FIRST_ENTRY: usize = 8;
    const MAX_ENTRIES: usize = 8;

    const EXCEPTION_UNWINDING: u32 = 0x2;
    const CHAIN_END: u32 = 0xFFFF_FFFF;
    const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
    const STATUS_BREAKPOINT: u32 = 0x8000_0003;
    const PRIVATE_CODE: u32 = 0xE0DE_0042;
    const PRIVATE_CODE_NONCONTINUABLE: u32 = 0xE0DE_0043;
    const STATUS_NONCONTINUABLE_EXCEPTION: u32 = 0xC000_0025;
    const STATUS_UNWIND: u32 = 0xC000_0027;
    const EXCEPTION_NONCONTINUABLE: u32 = 0x1;
    /// The fixture's tags for the entries the assertions below single out.
    const TAG_UNWIND_INNER: u32 = 6;
    const TAG_AFTER_UNWIND: u32 = 7;

    /// A record the host raised through `RtlRaiseException` rather than
    /// took from a trap: `RaiseException`'s, and the
    /// `STATUS_NONCONTINUABLE_EXCEPTION` the dispatcher raises when a frame
    /// handler continues a noncontinuable one. Their `ExceptionAddress` and
    /// `Eip` are inside kernelbase/ntdll on the host and the trampoline /
    /// the caller's return address under the emulator; pinned per side.
    fn software(code: u32) -> bool {
        matches!(
            code,
            PRIVATE_CODE | PRIVATE_CODE_NONCONTINUABLE | STATUS_NONCONTINUABLE_EXCEPTION
        )
    }

    fn tag_name(tag: u32) -> &'static str {
        match tag {
            1 => "av handler",
            2 => "inner",
            3 => "outer",
            4 => "int3 handler",
            5 => "raise handler",
            6 => "unwind(inner)",
            7 => "after RtlUnwind",
            8 => "top-level filter",
            9 => "noncontinuable(first)",
            10 => "noncontinuable(second)",
            11 => "veh",
            12 => "off-stack handler",
            13 => "x87 handler",
            _ => "?",
        }
    }

    /// One handler invocation, as the fixture recorded it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Entry {
        tag: u32,
        code: u32,
        flags: u32,
        address: u32,
        number_parameters: u32,
        information: [u32; 2],
        context_flags: u32,
        eip: u32,
        esp: u32,
        eax: u32,
        establisher: u32,
        next: u32,
        disposition: u32,
        chained_code: u32,
        fs0: u32,
    }

    impl Entry {
        fn from_words(words: &[u32]) -> Self {
            Entry {
                tag: words[0],
                code: words[1],
                flags: words[2],
                address: words[3],
                number_parameters: words[4],
                information: [words[5], words[6]],
                context_flags: words[7],
                eip: words[8],
                esp: words[9],
                eax: words[10],
                establisher: words[11],
                next: words[12],
                disposition: words[13],
                chained_code: words[14],
                fs0: words[15],
            }
        }

        fn unwinding(&self) -> bool {
            self.flags & EXCEPTION_UNWINDING != 0
        }
    }

    /// What one side recorded.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Recorded {
        count: u32,
        extras: [u32; 7],
        entries: Vec<Entry>,
    }

    impl Recorded {
        fn from_words(words: &[u32]) -> Self {
            assert_eq!(
                words.len(),
                RESULTS_WORDS,
                "a results buffer is {RESULTS_WORDS} words"
            );
            let count = words[0];
            let mut extras = [0u32; 7];
            extras.copy_from_slice(&words[1..8]);
            let entries = (0..(count as usize).min(MAX_ENTRIES))
                .map(|index| {
                    let at = FIRST_ENTRY + index * ENTRY_WORDS;
                    Entry::from_words(&words[at..at + ENTRY_WORDS])
                })
                .collect();
            Recorded {
                count,
                extras,
                entries,
            }
        }

        fn tags(&self) -> Vec<&'static str> {
            self.entries
                .iter()
                .map(|entry| tag_name(entry.tag))
                .collect()
        }
    }

    // -----------------------------------------------------------------------
    // The fixture: built once, run once natively
    // -----------------------------------------------------------------------

    pub struct Fixture {
        measurements: HashMap<String, String>,
        /// The executable's bytes as they are on disk, for `PeProcess`.
        file: Vec<u8>,
        /// How the child ended: the exit code Windows reported. Case (i)
        /// is expected to end it with the fault's own code — a measurement,
        /// read by its test.
        exit_code: Option<i32>,
    }

    impl Fixture {
        fn measured(&self, key: &str) -> &str {
            self.measurements.get(key).unwrap_or_else(|| {
                panic!(
                    "the fixture printed no `{key}`; it printed {:?}",
                    self.measurements.keys().collect::<Vec<_>>()
                )
            })
        }

        fn number(&self, key: &str) -> u64 {
            let value = self.measured(key);
            u64::from_str_radix(value.trim_start_matches("0x"), 16)
                .unwrap_or_else(|_| panic!("`{key}` is not a hex number: {value}"))
        }

        fn rva(&self, name: &str) -> u64 {
            self.number(&format!("{name}_rva"))
        }

        /// The child's image base, for turning the addresses it recorded
        /// into RVAs.
        fn host_base(&self) -> u32 {
            self.number("image_base") as u32
        }

        /// What the native run recorded for `case`.
        fn host_results(&self, case: &str) -> Recorded {
            let line = self.measured(&format!("{case}_results"));
            let words: Vec<u32> = line
                .split_whitespace()
                .map(|word| {
                    u32::from_str_radix(word.trim_start_matches("0x"), 16)
                        .unwrap_or_else(|_| panic!("`{case}_results` holds a non-hex word {word}"))
                })
                .collect();
            Recorded::from_words(&words)
        }

        fn host_answer(&self, case: &str) -> u32 {
            self.number(&format!("{case}_answer")) as u32
        }
    }

    static FIXTURE: OnceLock<Result<Fixture, String>> = OnceLock::new();

    fn fixture() -> Option<&'static Fixture> {
        match FIXTURE.get_or_init(build_fixture) {
            Ok(fixture) => Some(fixture),
            Err(reason) => {
                oracle_check(
                    false,
                    strict(),
                    &format!("build and run the 32-bit SEH fixture ({reason})"),
                );
                None
            }
        }
    }

    const SWEEP_AFTER: std::time::Duration = std::time::Duration::from_secs(600);

    fn scratch_directory() -> PathBuf {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("seh32-host-oracle");
        std::fs::create_dir_all(&root).expect("CARGO_TARGET_TMPDIR must be writable");
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let stale = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .map(|when| when.elapsed().map(|age| age > SWEEP_AFTER).unwrap_or(false))
                    .unwrap_or(false);
                if stale {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let mine = root.join(format!("run-{}", std::process::id()));
        std::fs::create_dir_all(&mine).expect("the per-run directory must be creatable");
        mine
    }

    /// Cross-compile the fixture: one `rustc` invocation, the shape
    /// `win32_join_oracle.rs` uses, plus `/SAFESEH:NO` — a SafeSEH image's
    /// dispatcher refuses a handler that is not in its handler table, and
    /// hand-registered ones are not.
    fn build_fixture_exe(directory: &Path) -> Result<PathBuf, String> {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("win32_fixture")
            .join("seh32.rs");
        let exe = directory.join("seh32.exe");

        let output = Command::new("rustc")
            .args(["--edition", "2024"])
            .args(["--target", "i686-pc-windows-msvc"])
            .arg("-O")
            .args(["-C", "debuginfo=0"])
            .args(["-C", "link-arg=/DEBUG:NONE"])
            .args(["-C", "link-arg=/SAFESEH:NO"])
            .arg(&source)
            .arg("-o")
            .arg(&exe)
            .output()
            .map_err(|error| format!("rustc could not be run at all: {error}"))?;

        if !output.status.success() {
            return Err(format!(
                "rustc could not build the 32-bit SEH fixture for i686-pc-windows-msvc, so there is no real 32-bit thread to compare against. `rustup target add i686-pc-windows-msvc` for this repo's pinned toolchain is what it wants. rustc exited {} and said:\n{}{}",
                output.status,
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout),
            ));
        }
        Ok(exe)
    }

    fn build_fixture() -> Result<Fixture, String> {
        let directory = scratch_directory();
        let exe = build_fixture_exe(&directory)?;
        let file = std::fs::read(&exe)
            .map_err(|error| format!("reading the fixture back off disk: {error}"))?;

        let mut child = Command::new(&exe)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|error| format!("the 32-bit fixture could not be started: {error}"))?;

        let mut measurements = HashMap::new();
        let mut reached_last_case = false;
        {
            let stdout = child.stdout.take().expect("stdout was piped");
            let reader = std::io::BufReader::new(stdout);
            for line in reader.lines() {
                let line =
                    line.map_err(|error| format!("reading the fixture's output: {error}"))?;
                let line = line.trim();
                if line == "i_veh_done" {
                    reached_last_case = true;
                    continue;
                }
                let (key, value) = line.split_once(' ').unwrap_or((line, ""));
                measurements.insert(key.to_string(), value.to_string());
            }
        }
        let status = child
            .wait()
            .map_err(|error| format!("waiting for the fixture: {error}"))?;
        // Every case up to (i)'s vectored handler must have run; how the
        // process ended after that is case (i)'s measurement, not a build
        // failure.
        if !reached_last_case {
            return Err(format!(
                "the 32-bit fixture ended with {status} before case (i)'s vectored handler ran — a case faulted where Windows' own dispatcher did not deliver it as the fixture expected; it printed {measurements:?}"
            ));
        }
        let nested = Command::new(&exe)
            .arg("nested-one")
            .output()
            .map_err(|error| format!("nested fixture: {error}"))?;
        for line in String::from_utf8_lossy(&nested.stdout).lines() {
            if let Some((key, value)) = line.split_once(' ') {
                if key == "image_base" {
                    measurements.insert("j_base".into(), value.into());
                }
                if key == "j_results" {
                    measurements.insert(key.into(), value.into());
                }
            }
        }
        measurements.insert(
            "j_exit".into(),
            format!("{:#x}", nested.status.code().unwrap_or(0) as u32),
        );
        Ok(Fixture {
            measurements,
            file,
            exit_code: status.code(),
        })
    }

    // -----------------------------------------------------------------------
    // The emulated side
    // -----------------------------------------------------------------------

    /// One case run under the emulator out of the PE: the run's outcome
    /// (`eax`, or the error), the buffer read back, and the base the loader
    /// chose.
    struct Emulated {
        outcome: anyhow::Result<u32>,
        recorded: Recorded,
        base: u32,
        /// The trampoline `RaiseException` reaches, for the per-side pin.
        raise_trampoline: u32,
    }

    fn run_emulated(fixture: &Fixture, case: &str) -> Emulated {
        run_emulated_with_path(fixture, case, false)
    }
    fn run_emulated_with_path(fixture: &Fixture, case: &str, plain: bool) -> Emulated {
        let process = PeProcess::from_bytes("seh32.exe", &fixture.file)
            .expect("PeProcess must load the 32-bit fixture");
        let mut executor = FunctionExecutor::new(&process).expect("a 32-bit executor");
        executor
            .install_windows_environment()
            .expect("the environment installs");
        executor
            .bind_pe_imports(process.image())
            .expect("the fixture's imports bind");
        let raise_trampoline = executor
            .windows_environment()
            .unwrap()
            .trampoline("RaiseException")
            .expect("RaiseException is registered") as u32;
        // The context offsets the handlers read through: the child's `main`
        // measured them with the host's `RtlCaptureContext` and wrote them
        // into its own table; the cases run here without `main`, so the same
        // measured numbers go into the guest's copy of the table.
        let offsets_at = process.base() + fixture.rva("offsets");
        for (index, name) in ["context_flags", "eax", "eip", "esp"].iter().enumerate() {
            executor
                .vm_context
                .engine
                .memory
                .write_u32(
                    offsets_at + index as u64 * 4,
                    fixture.number(&format!("ctx_off_{name}")) as u32,
                )
                .expect("the offset table is inside the image");
        }
        let entry = process.base() + fixture.rva(case);
        let outcome = if plain {
            let sentinel = executor.vm_context.layout.return_sentinel();
            rdex::setup_win32_call(
                &mut executor.vm_context,
                Abi::Cdecl32,
                vec![],
                sentinel,
                ReturnKind::InRegister,
            )
            .unwrap();
            let mut tracer = rdex::tracer::InstructionTracer::new(false);
            let mut hooks = rdex::ExecutionHooks::new(&process, &mut tracer, None)
                .with_environment(executor.environment.as_mut().unwrap());
            rdex::ExecutionController::execute_with_hooks_outcome(
                &mut executor.vm_context.engine,
                entry,
                sentinel,
                &mut hooks,
            )
            .and_then(|outcome| Ok(outcome.require_return()?))
            .map(|()| executor.vm_context.engine.reg_read(remu64::Register::EAX) as u32)
        } else {
            executor
                .execute_win32_function(entry, Abi::Cdecl32, vec![], ReturnKind::InRegister)
                .map(|outcome| outcome.eax)
        };
        let mut bytes = vec![0u8; RESULTS_WORDS * 4];
        executor
            .vm_context
            .engine
            .memory
            .read(process.base() + fixture.rva("results"), &mut bytes)
            .expect("the results buffer is inside the image");
        let words: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_le_bytes(*chunk))
            .collect();
        Emulated {
            outcome,
            recorded: Recorded::from_words(&words),
            base: process.base() as u32,
            raise_trampoline,
        }
    }

    // -----------------------------------------------------------------------
    // The comparison
    // -----------------------------------------------------------------------

    /// Compare what the host's handlers recorded with what the emulator's
    /// did: the order of invocations, every record field, the context's
    /// flags, the addresses as RVAs, the stack distances, the dispositions.
    fn assert_agree(case: &str, fixture: &Fixture, theirs: &Recorded, ours: &Emulated) {
        let mine = &ours.recorded;
        assert_eq!(
            mine.tags(),
            theirs.tags(),
            "{case}: the order of handler invocations under the emulator (left) is not the host's (right)"
        );
        assert_eq!(
            mine.count, theirs.count,
            "{case}: the number of handler invocations"
        );
        // Extra 3 is a stack address (`esp` after `RtlUnwind`), compared
        // per side against the unwind entry's `Esp` below; the rest are
        // values the case computed to be the same on both sides.
        let comparable = |extras: &[u32; 7]| {
            let mut extras = *extras;
            extras[3] = 0;
            extras
        };
        assert_eq!(
            comparable(&mine.extras),
            comparable(&theirs.extras),
            "{case}: the case's own extras"
        );
        let host_base = fixture.host_base();
        for (index, (m, t)) in mine.entries.iter().zip(&theirs.entries).enumerate() {
            let what = format!("{case} entry {index} ({})", tag_name(t.tag));
            assert_eq!(m.code, t.code, "{what}: ExceptionCode");
            assert_eq!(m.flags, t.flags, "{what}: ExceptionFlags");
            assert_eq!(
                m.number_parameters, t.number_parameters,
                "{what}: NumberParameters"
            );
            // Only the parameters the record counts: the slots past
            // `NumberParameters` are whatever the host left there (measured:
            // garbage after `RaiseException(.., 0, NULL)`).
            let counted = t.number_parameters.min(2) as usize;
            assert_eq!(
                m.information[..counted],
                t.information[..counted],
                "{what}: ExceptionInformation"
            );
            assert_eq!(m.context_flags, t.context_flags, "{what}: ContextFlags");
            assert_eq!(
                m.disposition, t.disposition,
                "{what}: the disposition returned"
            );
            assert_eq!(m.chained_code, t.chained_code, "{what}: the chained record");
            let host_in_image = t.address.wrapping_sub(host_base) < 0x10_0000;
            if software(t.code) {
                // `RaiseException`, and the record the dispatcher raises
                // when a frame handler continues a noncontinuable one: the
                // host's address and `Eip` are inside kernelbase (or
                // ntdll); the emulator's address is the trampoline and its
                // `Eip` the caller's return address (see the x64 oracle for
                // the same rule).
                assert!(
                    !host_in_image,
                    "{what}: the host's ExceptionAddress {:#x} should be inside kernelbase or ntdll, not the image at {host_base:#x}",
                    t.address
                );
                assert_eq!(
                    t.eip, t.address,
                    "{what}: the host's Eip is its ExceptionAddress"
                );
                assert_eq!(
                    m.address, ours.raise_trampoline,
                    "{what}: the emulator's ExceptionAddress is the trampoline"
                );
                assert!(
                    m.eip.wrapping_sub(ours.base) < 0x10_0000,
                    "{what}: the emulator's Eip {:#x} is the caller's return address inside the image at {:#x}",
                    m.eip,
                    ours.base
                );
            } else {
                assert!(
                    host_in_image,
                    "{what}: the host's ExceptionAddress {:#x} is not inside the image at {host_base:#x}",
                    t.address
                );
                assert_eq!(
                    m.address.wrapping_sub(ours.base),
                    t.address.wrapping_sub(host_base),
                    "{what}: ExceptionAddress as an RVA"
                );
                assert_eq!(
                    m.eip.wrapping_sub(ours.base),
                    t.eip.wrapping_sub(host_base),
                    "{what}: the context's Eip as an RVA"
                );
            }
            if !t.unwinding() && !software(t.code) && t.establisher != 0 {
                // The dispatch pass of a hardware exception: the frame's
                // distance from the faulting stack pointer is a property of
                // the case's own code.
                assert_eq!(
                    m.establisher.wrapping_sub(m.esp),
                    t.establisher.wrapping_sub(t.esp),
                    "{what}: the establisher frame's distance above the fault's Esp"
                );
                assert_eq!(m.eax, t.eax, "{what}: the context's Eax at the fault");
            }
            if t.tag == TAG_UNWIND_INNER {
                assert_eq!(
                    m.eax, t.eax,
                    "{what}: the context's Eax on the unwind pass (ReturnValue)"
                );
                // The unwind context's `Esp` is the caller's stack pointer
                // once `RtlUnwind` has returned — the fixture records that
                // `esp` right after the call (extra 3) — on each side: the
                // host's capture plus its argument pop, the emulator's
                // `entry_rsp + 4 + callee_pop`.
                assert_eq!(
                    t.esp, theirs.extras[3],
                    "{what}: the host's unwind context Esp is its esp after RtlUnwind returned"
                );
                assert_eq!(
                    m.esp, mine.extras[3],
                    "{what}: the emulator's unwind context Esp is its esp after RtlUnwind returned"
                );
            }
            // `Next`: an inner frame's is the outer frame (a fixed distance
            // away); the outermost frame's is a CRT frame on the host and
            // the chain's end under the emulator.
            let host_next_is_ours = theirs.entries.iter().any(|e| e.establisher == t.next);
            if host_next_is_ours {
                assert_eq!(
                    m.next.wrapping_sub(m.establisher),
                    t.next.wrapping_sub(t.establisher),
                    "{what}: Next's distance from the frame"
                );
            } else if t.establisher != 0 {
                assert_ne!(
                    t.next, CHAIN_END,
                    "{what}: the host's outermost frame chains to the CRT's"
                );
                assert_eq!(
                    m.next, CHAIN_END,
                    "{what}: the emulator's outermost frame chains to the terminator"
                );
            }
            // `FS:[0]` inside a handler the dispatcher is calling: the
            // host's is a protector frame below the dispatched one; the
            // emulator pushes none, so it is the chain's head as the fault
            // left it. After `RtlUnwind` has returned to the handler that
            // called it (`after RtlUnwind`), `FS:[0]` is the target frame —
            // the handler's own — on both sides.
            if t.tag == TAG_AFTER_UNWIND {
                assert_eq!(
                    t.fs0, t.establisher,
                    "{what}: the host's FS:[0] after RtlUnwind is the target frame"
                );
                assert_eq!(
                    m.fs0, m.establisher,
                    "{what}: the emulator's FS:[0] after RtlUnwind is the target frame"
                );
            } else if t.establisher != 0 {
                assert!(
                    t.fs0 < t.establisher,
                    "{what}: the host's FS:[0] inside the handler ({:#x}) is a protector frame below the dispatched frame {:#x}",
                    t.fs0,
                    t.establisher
                );
                if !t.unwinding() {
                    assert!(
                        m.fs0 <= m.establisher,
                        "{what}: the emulator's FS:[0] inside the handler ({:#x}) is the chain head, at or below the dispatched frame {:#x}",
                        m.fs0,
                        m.establisher
                    );
                }
            }
        }
    }

    #[test]
    fn plain_hooks_reset_keeps_the_x86_nested_protector_flags() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("p");
        let ours = run_emulated_with_path(fixture, "case_p", true);
        eprintln!(
            "plain x86 HOST: {theirs:?}; GUEST: {:?}; {:?}",
            ours.recorded, ours.outcome
        );
        assert_eq!(ours.recorded.tags(), theirs.tags());
        assert_eq!(
            ours.recorded
                .entries
                .iter()
                .map(|e| e.flags)
                .collect::<Vec<_>>(),
            theirs.entries.iter().map(|e| e.flags).collect::<Vec<_>>()
        );
        assert_eq!(ours.outcome.unwrap(), fixture.host_answer("p"));
    }

    #[test]
    fn faults_inside_chain_handlers_match_the_native_protector() {
        let Some(fixture) = ready() else {
            return;
        };
        let mut differences = Vec::new();
        for (case, key) in [("case_k", "k"), ("case_j", "j")] {
            let theirs = fixture.host_results(key);
            eprintln!("nested {key} HOST: {theirs:?}");
            let ours = run_emulated(fixture, case);
            eprintln!("nested {key} GUEST: {:?} {:?}", ours.recorded, ours.outcome);
            assert_eq!(ours.recorded.tags(), theirs.tags(), "handler order {key}");
            let base = if key == "j" {
                fixture.number("j_base") as u32
            } else {
                fixture.host_base()
            };
            for (m, t) in ours.recorded.entries.iter().zip(&theirs.entries) {
                if (m.code, m.flags) != (t.code, t.flags) {
                    differences.push(format!(
                        "{key}: guest code/flags {:#x}/{:#x}, host {:#x}/{:#x}",
                        m.code, m.flags, t.code, t.flags
                    ));
                }
                assert_eq!(
                    m.address.wrapping_sub(ours.base),
                    t.address.wrapping_sub(base),
                    "fault RVA {key}"
                );
            }
            if key == "j" {
                assert_eq!(fixture.number("j_exit") as u32, STATUS_ACCESS_VIOLATION);
                assert!(
                    ours.outcome
                        .unwrap_err()
                        .to_string()
                        .contains("STATUS_ACCESS_VIOLATION")
                );
            } else {
                assert_eq!(ours.outcome.unwrap(), fixture.host_answer(key));
            }
        }
        assert!(differences.is_empty(), "{}", differences.join("; "));
    }

    #[test]
    fn searched_registrations_follow_the_native_protector_boundary() {
        let Some(fixture) = ready() else {
            return;
        };
        let mut flag_differences = Vec::new();
        for key in ["o", "o_above"] {
            let theirs = fixture.host_results(key);
            eprintln!(
                "FINAL x86 HOST {key}: {theirs:?}; returned={:#x}",
                fixture.host_answer(key)
            );
            let ours = run_emulated(fixture, &format!("case_{key}"));
            eprintln!(
                "FINAL x86 GUEST {key}: {:?}; {:?}",
                ours.recorded, ours.outcome
            );
            assert_eq!(ours.recorded.tags(), theirs.tags(), "{key} order");
            if ours
                .recorded
                .entries
                .iter()
                .map(|e| (e.code, e.flags))
                .collect::<Vec<_>>()
                != theirs
                    .entries
                    .iter()
                    .map(|e| (e.code, e.flags))
                    .collect::<Vec<_>>()
            {
                flag_differences.push(key);
            }
            assert_eq!(
                ours.outcome.unwrap(),
                fixture.host_answer(key),
                "{key} landing"
            );
        }
        assert!(
            flag_differences.is_empty(),
            "native flag differences: {flag_differences:?}"
        );
    }

    #[test]
    fn a_handlers_own_called_try_registration_has_native_flags() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("l");
        eprintln!(
            "S8fix x86 HOST handler-called try: {theirs:?}; returned={:#x}",
            fixture.host_answer("l")
        );
        let ours = run_emulated(fixture, "case_l");
        eprintln!(
            "S8fix x86 GUEST handler-called try: {:?}; {:?}",
            ours.recorded, ours.outcome
        );
        assert_eq!(ours.recorded.tags(), theirs.tags());
        assert_eq!(
            ours.recorded
                .entries
                .iter()
                .map(|e| e.flags)
                .collect::<Vec<_>>(),
            theirs.entries.iter().map(|e| e.flags).collect::<Vec<_>>()
        );
        assert_eq!(ours.outcome.unwrap(), fixture.host_answer("l"));
    }

    #[test]
    fn continue_search_preserves_the_previous_handlers_record_edits_native() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("m");
        eprintln!(
            "S8fix x86 HOST record edits: {theirs:?}; returned={:#x}",
            fixture.host_answer("m")
        );
        let ours = run_emulated(fixture, "case_m");
        eprintln!(
            "S8fix x86 GUEST record edits: {:?}; {:?}",
            ours.recorded, ours.outcome
        );
        assert_eq!(ours.recorded.tags(), theirs.tags());
        assert_eq!(
            ours.recorded
                .entries
                .iter()
                .map(|e| e.information)
                .collect::<Vec<_>>(),
            theirs
                .entries
                .iter()
                .map(|e| e.information)
                .collect::<Vec<_>>()
        );
        assert_eq!(ours.outcome.unwrap(), fixture.host_answer("m"));
    }

    #[test]
    fn unwind_past_executing_handlers_does_not_taint_the_next_fault_native() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("n");
        eprintln!(
            "S8fix x86 HOST unwind past active handlers: {theirs:?}; returned={:#x}",
            fixture.host_answer("n")
        );
        let ours = run_emulated(fixture, "case_n");
        eprintln!(
            "S8fix x86 GUEST unwind past active handlers: {:?}; {:?}",
            ours.recorded, ours.outcome
        );
        assert_eq!(ours.recorded.tags(), theirs.tags());
        assert_eq!(
            ours.recorded
                .entries
                .iter()
                .map(|e| (e.code, e.flags))
                .collect::<Vec<_>>(),
            theirs
                .entries
                .iter()
                .map(|e| (e.code, e.flags))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            theirs.entries.last().unwrap().flags,
            0,
            "a fresh registration after unwind is not nested"
        );
        assert_eq!(ours.outcome.unwrap(), fixture.host_answer("n"));
    }

    fn ready() -> Option<&'static Fixture> {
        fixture()
    }

    /// The x86 `CONTEXT` layout `rdex::winapi::context` states, against the
    /// slots the child's own `RtlCaptureContext` wrote its sentinels to.
    #[test]
    fn the_x86_context_layout_is_the_hosts() {
        let Some(fixture) = ready() else {
            return;
        };
        for (name, stated) in [
            ("context_flags", ctx::CONTEXT32_FLAGS),
            ("eax", ctx::CONTEXT32_EAX),
            ("ebx", ctx::CONTEXT32_EBX),
            ("ecx", ctx::CONTEXT32_ECX),
            ("edx", ctx::CONTEXT32_EDX),
            ("esi", ctx::CONTEXT32_ESI),
            ("edi", ctx::CONTEXT32_EDI),
            ("ebp", ctx::CONTEXT32_EBP),
            ("esp", ctx::CONTEXT32_ESP),
            ("eip", ctx::CONTEXT32_EIP),
        ] {
            assert_eq!(
                stated,
                fixture.number(&format!("ctx_off_{name}")),
                "the x86 CONTEXT offset of {name} rdex states is not where the host's RtlCaptureContext wrote it"
            );
        }
        assert_eq!(
            u64::from(ctx::CAPTURED_CONTEXT32_FLAGS),
            fixture.number("ctx_captured_flags"),
            "ContextFlags as the host's x86 RtlCaptureContext writes it"
        );
        assert_eq!(
            ctx::CONTEXT32_EXTENDED_REGISTERS,
            fixture.number("ctx_written_end"),
            "the capture writes up to ExtendedRegisters and no further"
        );
        eprintln!(
            "seh32 oracle (x86 CONTEXT): the ten offsets and the capture's ContextFlags {:#x} agree with the child's RtlCaptureContext",
            ctx::CAPTURED_CONTEXT32_FLAGS
        );
    }

    /// (a) One handler, a write to address zero, continued with `Eax`
    /// redirected at a scratch word.
    #[test]
    fn an_access_violation_under_one_handler_is_continued_with_the_fixed_context() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("a");
        assert_eq!(theirs.tags(), ["av handler"]);
        assert_eq!(theirs.entries[0].code, STATUS_ACCESS_VIOLATION);
        assert_eq!(theirs.entries[0].information, [1, 0]);
        assert_eq!(theirs.entries[0].number_parameters, 2);
        let ours = run_emulated(fixture, "case_a");
        let eax = ours.outcome.as_ref().unwrap_or_else(|error| {
            panic!("the emulator did not continue past the fault: {error:#}")
        });
        assert_eq!(*eax, fixture.host_answer("a"), "the case's return value");
        assert_agree("a", fixture, &theirs, &ours);
        let entry = &theirs.entries[0];
        eprintln!(
            "seh32 oracle (AV, one handler): STATUS_ACCESS_VIOLATION at rva {:#x}, flags {:#x}, {} parameter(s) {:?}, ContextFlags {:#x}, the frame {} bytes above Esp, continued with eax {eax:#x} on both sides",
            entry.address.wrapping_sub(fixture.host_base()),
            entry.flags,
            entry.number_parameters,
            entry.information,
            entry.context_flags,
            entry.establisher.wrapping_sub(entry.esp)
        );
    }

    /// (b) Two frames: the inner declines, the outer continues.
    #[test]
    fn two_handlers_the_inner_declines_and_the_outer_continues() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("b");
        assert_eq!(theirs.tags(), ["inner", "outer"]);
        let ours = run_emulated(fixture, "case_b");
        let eax = ours.outcome.as_ref().unwrap_or_else(|error| {
            panic!("the emulator did not continue past the fault: {error:#}")
        });
        assert_eq!(*eax, fixture.host_answer("b"), "the case's return value");
        assert_agree("b", fixture, &theirs, &ours);
        eprintln!(
            "seh32 oracle (two handlers): {:?} on both sides, the inner's Next is the outer frame {} bytes above it, returned {eax:#x}",
            theirs.tags(),
            theirs.entries[0]
                .next
                .wrapping_sub(theirs.entries[0].establisher)
        );
    }

    /// (c) `int3`, continued by moving `Eip` to a label after it.
    #[test]
    fn int3_is_continued_past_by_moving_eip() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("c");
        assert_eq!(theirs.tags(), ["int3 handler"]);
        let entry = &theirs.entries[0];
        assert_eq!(entry.code, STATUS_BREAKPOINT);
        let ours = run_emulated(fixture, "case_c");
        let eax = ours
            .outcome
            .as_ref()
            .unwrap_or_else(|error| panic!("the emulator did not continue past int3: {error:#}"));
        assert_eq!(*eax, fixture.host_answer("c"), "the case's return value");
        assert_agree("c", fixture, &theirs, &ours);
        eprintln!(
            "seh32 oracle (int3): STATUS_BREAKPOINT, ExceptionAddress rva {:#x}, Eip rva {:#x} ({}), {} parameter(s) {:?}; both sides continue at the label with eax {eax:#x}",
            entry.address.wrapping_sub(fixture.host_base()),
            entry.eip.wrapping_sub(fixture.host_base()),
            if entry.eip == entry.address {
                "on the int3"
            } else {
                "past it"
            },
            entry.number_parameters,
            &entry.information[..entry.number_parameters.min(2) as usize]
        );
    }

    /// (q) A pending x87 exception: the handler finds the x87 state in both
    /// of the context's copies, edits both, and the thread continues with the
    /// `ExtendedRegisters` one.
    #[test]
    fn a_pending_x87_exception_continues_with_the_extended_registers() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("q");
        assert_eq!(theirs.tags(), ["x87 handler"]);
        assert_eq!(theirs.entries[0].code, 0xC000_008E, "divide by zero");
        assert_eq!(theirs.entries[0].eip, theirs.entries[0].address);
        let ours = run_emulated(fixture, "case_q");
        let eax = ours
            .outcome
            .as_ref()
            .unwrap_or_else(|error| panic!("the emulator did not continue: {error:#}"));
        // The digests of both copies are header words, compared here too.
        assert_agree("q", fixture, &theirs, &ours);
        assert_eq!(
            *eax,
            fixture.host_answer("q"),
            "digest of the x87 state after the continue"
        );
    }

    /// (d) `RaiseException` with a private code and two arguments, continued
    /// with `Eax` set by the handler.
    #[test]
    fn raise_exception_with_a_private_code_reaches_the_handler_and_continues() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("d");
        assert_eq!(theirs.tags(), ["raise handler"]);
        let entry = &theirs.entries[0];
        assert_eq!(entry.code, PRIVATE_CODE);
        assert_eq!(entry.information, [0x1234, 0x5678]);
        let ours = run_emulated(fixture, "case_d");
        let eax = ours.outcome.as_ref().unwrap_or_else(|error| {
            panic!("the emulator did not continue past RaiseException: {error:#}")
        });
        assert_eq!(
            *eax,
            fixture.host_answer("d"),
            "eax after RaiseException returned"
        );
        assert_agree("d", fixture, &theirs, &ours);
        eprintln!(
            "seh32 oracle (RaiseException): code {:#x}, flags {:#x}, {} parameter(s) [{:#x}, {:#x}], ContextFlags {:#x}; the host's address {:#x} is inside kernelbase and the emulator's {:#x} is the trampoline; both continue with eax {eax:#x}",
            entry.code,
            entry.flags,
            entry.number_parameters,
            entry.information[0],
            entry.information[1],
            entry.context_flags,
            entry.address,
            ours.recorded.entries[0].address
        );
    }

    /// (e) Two frames; the outer handler calls `RtlUnwind` to its own frame
    /// and transfers to the landing pad itself.
    #[test]
    fn a_handler_calling_rtl_unwind_runs_the_unwind_pass_and_lands() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("e");
        assert_eq!(
            theirs.tags(),
            ["inner", "outer", "unwind(inner)", "after RtlUnwind"],
            "the host: the dispatch pass over both frames, the unwind pass over the inner, then RtlUnwind returned to the outer handler"
        );
        assert_eq!(
            theirs.entries[2].flags & EXCEPTION_UNWINDING,
            EXCEPTION_UNWINDING
        );
        assert_eq!(
            theirs.entries[2].eax, 0x77,
            "ReturnValue in the unwind context's Eax"
        );
        assert_eq!(theirs.extras[1], 0x77, "eax after RtlUnwind returned");
        assert_eq!(
            theirs.extras[2], 0,
            "FS:[0] at the landing pad is the target frame"
        );
        let ours = run_emulated(fixture, "case_e");
        let eax = ours
            .outcome
            .as_ref()
            .unwrap_or_else(|error| panic!("the emulator did not land: {error:#}"));
        assert_eq!(*eax, fixture.host_answer("e"), "the case's return value");
        assert_agree("e", fixture, &theirs, &ours);
        eprintln!(
            "seh32 oracle (RtlUnwind): {:?} on both sides; the unwind pass handed the inner handler flags {:#x}, ContextFlags {:#x} and Eax {:#x}, RtlUnwind returned to its caller with eax {:#x} (TargetIp ignored) and FS:[0] at the target frame, landed with eax {eax:#x}",
            theirs.tags(),
            theirs.entries[2].flags,
            theirs.entries[2].context_flags,
            theirs.entries[2].eax,
            theirs.extras[1]
        );
    }

    /// (f) A write to address zero with no frame of its own: the host's
    /// top-level filter records it; the emulator reports it unhandled with
    /// the same record.
    #[test]
    fn an_access_violation_with_no_frame_is_unhandled_with_the_hosts_record() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("f");
        assert_eq!(theirs.tags(), ["top-level filter"]);
        let entry = &theirs.entries[0];
        assert_eq!(entry.code, STATUS_ACCESS_VIOLATION);
        let ours = run_emulated(fixture, "case_f");
        let error = ours.outcome.as_ref().expect_err(
            "with no frame registered the emulator must report the exception unhandled",
        );
        let unhandled = error
            .downcast_ref::<UnhandledException>()
            .unwrap_or_else(|| panic!("the run's error is not an UnhandledException: {error:#}"));
        assert_eq!(unhandled.record.code, entry.code, "code");
        assert_eq!(unhandled.record.flags, entry.flags, "flags");
        assert_eq!(
            unhandled.record.address as u32 - ours.base,
            entry.address - fixture.host_base(),
            "address as an RVA"
        );
        assert_eq!(
            unhandled.record.information,
            entry.information[..entry.number_parameters as usize]
                .iter()
                .map(|&value| u64::from(value))
                .collect::<Vec<_>>(),
            "the parameters"
        );
        assert_eq!(unhandled.depth, 0);
        assert!(
            unhandled.frames.is_empty(),
            "no frame is on the chain under the emulator: {:?}",
            unhandled.frames
        );
        let text = error.to_string();
        for needle in [
            "unhandled exception STATUS_ACCESS_VIOLATION (0xc0000005)",
            "0 frame(s) walked",
            "FS:[0]",
        ] {
            assert!(
                text.contains(needle),
                "the error must say `{needle}`; it says: {text}"
            );
        }
        assert!(
            ours.recorded.entries.is_empty(),
            "no handler ran under the emulator: {:?}",
            ours.recorded.tags()
        );
        eprintln!(
            "seh32 oracle (no frame): the host's top-level filter saw STATUS_ACCESS_VIOLATION at rva {:#x}, flags {:#x}, {} parameter(s) {:?}, ContextFlags {:#x} — the emulator's Unhandled record, with no frame walked",
            entry.address.wrapping_sub(fixture.host_base()),
            entry.flags,
            entry.number_parameters,
            entry.information,
            entry.context_flags
        );
    }

    /// The cases above are the whole table, and the table is exactly what
    /// the fixture prints: a case added to the fixture without a test here
    /// is a red line, and so is one that stopped being printed. And the
    /// host's chain head is what it was before the cases ran — no case
    /// leaked a frame.
    #[test]
    fn every_case_the_fixture_prints_is_compared() {
        let Some(fixture) = ready() else {
            return;
        };
        let mut printed: Vec<&str> = fixture
            .measurements
            .keys()
            .filter_map(|key| key.strip_suffix("_results"))
            .collect();
        printed.sort_unstable();
        assert_eq!(
            printed,
            [
                "a", "b", "c", "d", "e", "f", "f_filter", "g", "h", "i_veh", "j", "k", "l", "m",
                "n", "o", "o_above", "p", "q"
            ],
            "the results the fixture printed are not the ones this file compares (`i` itself is printed only if the host survives case (i), which it does not — see that case)"
        );
        assert_eq!(
            fixture.host_answer("f"),
            0xF000_0001,
            "case (f) returned after the top-level filter continued it"
        );
        assert_eq!(
            fixture.number("fs0_before"),
            fixture.number("fs0_after"),
            "FS:[0] after the cases is not what it was before them: a case leaked a frame"
        );
    }

    /// (g) `RaiseException(code, EXCEPTION_NONCONTINUABLE, 0, NULL)` under
    /// a frame handler that answers `ExceptionContinueExecution`: the host
    /// raises `STATUS_NONCONTINUABLE_EXCEPTION` to the same chain, and the
    /// handler unwinds to its own frame to get out.
    #[test]
    fn a_frame_handler_continuing_a_noncontinuable_exception_gets_the_second_record() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("g");
        assert_eq!(
            theirs.tags(),
            [
                "noncontinuable(first)",
                "noncontinuable(second)",
                "after RtlUnwind"
            ]
        );
        let first = &theirs.entries[0];
        let second = &theirs.entries[1];
        assert_eq!(first.code, PRIVATE_CODE_NONCONTINUABLE);
        assert_eq!(first.flags, EXCEPTION_NONCONTINUABLE);
        assert_eq!(second.code, STATUS_NONCONTINUABLE_EXCEPTION);
        assert_eq!(
            second.chained_code, PRIVATE_CODE_NONCONTINUABLE,
            "the host's second record chains to the first"
        );
        let ours = run_emulated(fixture, "case_g");
        let eax = ours
            .outcome
            .as_ref()
            .unwrap_or_else(|error| panic!("the emulator did not land: {error:#}"));
        assert_eq!(*eax, fixture.host_answer("g"), "the case's return value");
        assert_agree("g", fixture, &theirs, &ours);
        eprintln!(
            "seh32 oracle (noncontinuable, frame-handler continue): the host answers the continue with STATUS_NONCONTINUABLE_EXCEPTION, flags {:#x}, {} parameter(s), chained to the first record ({:#x}), ContextFlags {:#x}, at {:#x} (inside ntdll); {:?} on both sides, landed with eax {eax:#x}",
            second.flags,
            second.number_parameters,
            second.chained_code,
            second.context_flags,
            second.address,
            theirs.tags()
        );
    }

    /// (h) Case (e) as the CRT calls it: `RtlUnwind(frame, label, NULL, 0)`
    /// — the inner handler sees the `STATUS_UNWIND` record the host builds.
    #[test]
    fn rtl_unwind_with_no_record_builds_status_unwind_as_the_host_does() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("h");
        assert_eq!(
            theirs.tags(),
            ["inner", "outer", "unwind(inner)", "after RtlUnwind"]
        );
        let unwind = &theirs.entries[2];
        assert_eq!(unwind.tag, TAG_UNWIND_INNER);
        assert_eq!(unwind.code, STATUS_UNWIND);
        assert_eq!(unwind.flags, EXCEPTION_UNWINDING);
        assert_eq!(unwind.number_parameters, 0);
        assert_eq!(unwind.chained_code, 0);
        assert_eq!(
            unwind.address, unwind.eip,
            "the STATUS_UNWIND record's address is RtlUnwind's return address, the context's Eip"
        );
        assert_eq!(theirs.entries[3].tag, TAG_AFTER_UNWIND);
        assert_eq!(
            theirs.entries[3].flags, 0,
            "the dispatcher's own record is untouched when NULL is passed"
        );
        let ours = run_emulated(fixture, "case_h");
        let eax = ours
            .outcome
            .as_ref()
            .unwrap_or_else(|error| panic!("the emulator did not land: {error:#}"));
        assert_eq!(*eax, fixture.host_answer("h"), "the case's return value");
        assert_agree("h", fixture, &theirs, &ours);
        eprintln!(
            "seh32 oracle (RtlUnwind, NULL record): the inner handler saw STATUS_UNWIND, flags {:#x}, {} parameter(s), ExceptionAddress = Eip = the return address into the outer handler (rva {:#x}), ContextFlags {:#x}, Eax {:#x} on both sides; the dispatcher's record kept flags {:#x}",
            unwind.flags,
            unwind.number_parameters,
            unwind.address.wrapping_sub(fixture.host_base()),
            unwind.context_flags,
            unwind.eax,
            theirs.entries[3].flags
        );
    }

    /// (i) The chain head is a record inside the image, under a vectored
    /// handler. Measured: the host calls the vectored handler with the
    /// record's flags still `0`, never calls the off-stack record's handler
    /// nor the top-level filter behind it, and ends the process with the
    /// fault's own code. The emulator calls the same vectored handler and
    /// then refuses the record by name.
    #[test]
    fn a_record_off_the_stack_is_never_called_on_either_side() {
        let Some(fixture) = ready() else {
            return;
        };
        let theirs = fixture.host_results("i_veh");
        assert_eq!(
            theirs.tags(),
            ["veh"],
            "the host: the vectored handler, and nothing else, saw the fault"
        );
        assert_eq!(theirs.entries[0].code, STATUS_ACCESS_VIOLATION);
        assert_eq!(
            theirs.entries[0].flags, 0,
            "the record's flags as the vectored handler saw them, before the chain walk"
        );
        assert!(
            !fixture.measurements.contains_key("i_answer"),
            "the host survived case (i): the off-stack record did not end the process, so the dispatcher's refusal models something the host no longer does"
        );
        assert_eq!(
            fixture.exit_code,
            Some(STATUS_ACCESS_VIOLATION as i32),
            "the host ended the process with the fault's own code (second chance)"
        );
        let ours = run_emulated(fixture, "case_i");
        let error = ours
            .outcome
            .as_ref()
            .expect_err("the emulator must refuse the off-stack record by name")
            .to_string();
        for needle in [
            "EXCEPTION_REGISTRATION_RECORD at",
            "record 0 of the FS:[0] chain",
            "lies outside the thread's stack",
            "STATUS_ACCESS_VIOLATION",
        ] {
            assert!(
                error.contains(needle),
                "the refusal must say `{needle}`; it says: {error}"
            );
        }
        let off_stack = ours.base + fixture.rva("off_stack_record") as u32;
        assert!(
            error.contains(&format!("{off_stack:#x}")),
            "the refusal must name the record at {off_stack:#x}; it says: {error}"
        );
        assert_agree("i", fixture, &theirs, &ours);
        eprintln!(
            "seh32 oracle (record off the stack): both sides call the vectored handler with flags {:#x}; the host never calls the off-stack record's handler and ends the process with {:#x}, the emulator refuses the record by name",
            theirs.entries[0].flags,
            fixture.exit_code.unwrap_or(0) as u32
        );
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
