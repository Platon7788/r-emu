//! **The same function, from a PE and from a dump, has to give the same
//! answer.** That is production plan item **X8**'s deliverable, and this file is
//! it.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' loader, its dumps, its ABI, its API — and what is being
//! compared is `rdex`'s reading of it. A red case in this file is a
//! **loader / ABI / shim** defect until a *single instruction or short
//! sequence* has been shown to diverge on a bare `remu64::Engine` with no PE
//! and no dump behind it; the instruction oracle for that is
//! `remu64/tests/differential/`, and `docs/CLAIMS.md` draws the line. Fix the
//! machine layer first, and go into `remu64/src/engine` only with that bare
//! reproduction in hand.
//!
//! # What is being compared, and why it is not a unit test
//!
//! `rdex` has two process sources. A minidump records a TEB a real thread
//! really had, so a guest that executes
//!
//! ```text
//! mov rax, gs:[0x60]     ; TEB.ProcessEnvironmentBlock
//! mov rax, [rax+0x10]    ; PEB.ImageBaseAddress
//! ret
//! ```
//!
//! gets the dumped process's own image base. A PE file records none of that, so
//! `PeProcess` invents a TEB — and before X8 there was nothing behind that
//! field, so the *same fourteen bytes* either faulted on the dereference or
//! read an invented zero, depending only on which file the analyst happened to
//! have. Two inputs, one function, two answers: that is the disagreement the
//! finish-line 2×2 exists to prevent, and no unit test of either half can see
//! it, because each half is self-consistent.
//!
//! So both halves run here, in one file, over the same instruction bytes, and
//! each is required to answer **its own** image base.
//!
//! # The two references
//!
//! - **PE half.** The expected answer is the base `PeProcess` mapped the image
//!   at, which the test also varies: the fixture is loaded at its preferred
//!   base *and* relocated, and the answer has to move with it. An
//!   `ImageBaseAddress` that stayed at the preferred base through a relocation
//!   would be exactly the "off by the relocation delta" mutation X8 names.
//! - **Dump half.** The dump is written by **Windows itself**
//!   (`MiniDumpWriteDump` on this live process) and the expected answer is the
//!   host's own `GetModuleHandleW(NULL)`. Nothing here asserts a value because
//!   a fixture put it there; the reference is the operating system's answer
//!   about the operating system's own process. `MiniDumpWithProcessThreadData`
//!   is what puts the PEB and every thread's TEB in the file, and if it did not
//!   the test fails loudly rather than skipping.
//!
//! ## The one asymmetry, stated rather than hidden
//!
//! In the PE half the fourteen bytes come out of the image's `.text`. In the
//! dump half they are mapped into the engine's copy-on-write overlay by the
//! test, because a dump of a live Rust test binary has no convenient
//! `PAGE_EXECUTE_READ` page with our thunk in it. That is deliberate and it does
//! not weaken the comparison: what is under test is the **PEB each process
//! source provides**, not where the instruction bytes came from, and
//! `minidump_context_test.rs` already runs code that came out of a dump's own
//! read-only executable pages.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` with exactly one `#[allow]`ed block and
//! nothing here changes that. `tests/` is a separate crate and is deliberately
//! exempt: the dump half asks the host for its own image base, and the writer
//! it reads the dump from is `dump_fixture/` — the copy of the
//! `MiniDumpWriteDump` call every self-dumping `rdex` test shares (the WOW64
//! oracle keeps its own for the child process it dumps). Until hardening wave 4
//! this file kept the last private copy, with a null callback where the fixture
//! offers one; the two produce the same stream set (measured, see
//! `dump_half::shared_dump`), so the fixture's `write_dump` with no extra
//! ranges carries the same streams; the bytes differ where a live process
//! differs between two writes, which nothing this oracle asserts depends on.

mod dump_fixture;
mod pe_fixture;

use pe_fixture::{Fixture, IMAGE_REL_BASED_ABSOLUTE, PREFERRED_BASE_64, Section, TEXT_RVA};
use rdex::process_trait::ProcessTrait;
use rdex::{FunctionExecutor, PeProcess};
use remu64::memory::MemoryTrait as _;

// ---------------------------------------------------------------------------
// The function under test. Hand-assembled rather than built with `code_asm`,
// because these exact bytes are the subject: a decoder that got the segment
// prefix or the displacement wrong would produce a *different* comparison that
// still passed.
// ---------------------------------------------------------------------------

/// `mov rax, gs:[0x60]` — the standard inlined "where is my PEB" on x64.
const LOAD_PEB: [u8; 9] = [0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00];
/// `mov rax, [rax+0x10]` — `PEB.ImageBaseAddress`.
const LOAD_IMAGE_BASE: [u8; 4] = [0x48, 0x8B, 0x40, 0x10];
/// `mov rax, [rax+0x18]` — `PEB.Ldr`, which this layer refuses by name.
const LOAD_LDR: [u8; 4] = [0x48, 0x8B, 0x40, 0x18];
/// `mov rax, [rax+0x30]` — `PEB.ProcessHeap`.
const LOAD_PROCESS_HEAP: [u8; 4] = [0x48, 0x8B, 0x40, 0x30];
const RET: [u8; 1] = [0xC3];

/// `mov rax, gs:[0x60]; mov rax, [rax + offset]; ret`.
fn thunk(second: &[u8]) -> Vec<u8> {
    let mut code = LOAD_PEB.to_vec();
    code.extend_from_slice(second);
    code.extend_from_slice(&RET);
    code
}

// ---------------------------------------------------------------------------
// The PE half. Pure emulation, so it runs on every host the workspace builds
// on — there is no reason to gate it behind Windows.
// ---------------------------------------------------------------------------

/// A `PeProcess` over a fixture whose `.text` is `code`, at `base` if given.
fn pe_process(code: Vec<u8>, base: Option<u64>) -> PeProcess {
    // A `.reloc` section with two `IMAGE_REL_BASED_ABSOLUTE` padding entries:
    // the image relocates nothing (the thunk holds no absolute address), but it
    // carries the directory, so `PeImage` will move it. Without one, loading at
    // another base is refused — correctly — and the relocated half of this
    // comparison could not be written at all.
    let bytes = Fixture::x64()
        .section(Section::text(code))
        .reloc_block(
            TEXT_RVA,
            &[(IMAGE_REL_BASED_ABSOLUTE, 0), (IMAGE_REL_BASED_ABSOLUTE, 0)],
        )
        .build();
    match base {
        Some(base) => PeProcess::from_bytes_at("x8-fixture.exe", &bytes, base).unwrap(),
        None => PeProcess::from_bytes("x8-fixture.exe", &bytes).unwrap(),
    }
}

fn run_pe(code: Vec<u8>, base: Option<u64>) -> Result<u64, String> {
    let process = pe_process(code, base);
    let entry = process.base() + u64::from(TEXT_RVA);
    let mut executor = FunctionExecutor::new(&process).map_err(|e| e.to_string())?;
    executor
        .execute_function(entry, Vec::new())
        .map_err(|e| format!("{e:#}"))?;
    Ok(executor.get_return_value())
}

/// The PE half of the deliverable, at the preferred base.
#[test]
fn a_pe_loaded_process_reads_its_own_image_base_through_the_peb() {
    let answer = run_pe(thunk(&LOAD_IMAGE_BASE), None)
        .expect("GS:[0x60] now names a PEB, so this dereference resolves");
    assert_eq!(
        answer, PREFERRED_BASE_64,
        "the function read PEB.ImageBaseAddress and must get the base the image was mapped at"
    );
}

/// The same function, same bytes, image somewhere else. This is the half that
/// catches an `ImageBaseAddress` written from the *preferred* base rather than
/// the actual one — the mutation X8 names, and the one a fixture loaded only at
/// its preferred base cannot see.
#[test]
fn the_answer_moves_with_the_image_when_it_is_relocated() {
    const ELSEWHERE: u64 = 0x0002_8000_0000;
    let answer = run_pe(thunk(&LOAD_IMAGE_BASE), Some(ELSEWHERE))
        .expect("a relocated image still has a PEB");
    assert_eq!(
        answer, ELSEWHERE,
        "PEB.ImageBaseAddress must be where the image really is, not where it wanted to be"
    );
    assert_ne!(
        answer, PREFERRED_BASE_64,
        "the two bases must differ or this test proves nothing"
    );
}

/// The refusal, end to end and through a real guest instruction: a field this
/// layer does not model fails the run **naming the field**, rather than
/// answering with the mapped zero.
#[test]
fn a_guest_read_of_an_unmodelled_peb_field_fails_the_run_naming_it() {
    let error = run_pe(thunk(&LOAD_LDR), None)
        .expect_err("PEB.Ldr is not modelled and must not answer with a zero");
    assert!(
        error.contains("PEB.Ldr"),
        "the failure must name the field the guest asked for, but said: {error}"
    );
    assert!(
        error.contains("refused") || error.contains("no dependent DLL") || error.contains("Ldr"),
        "the failure must explain itself: {error}"
    );
}

/// `PEB.ProcessHeap` and `GetProcessHeap` are one number, not two that happen
/// to agree. A guest that allocates through one and frees through the other has
/// to reach the same allocator.
#[test]
fn the_process_heap_in_the_peb_is_the_handle_the_environment_hands_out() {
    let process = pe_process(thunk(&LOAD_PROCESS_HEAP), None);
    let entry = process.base() + u64::from(TEXT_RVA);
    let mut executor = FunctionExecutor::new(&process).unwrap();
    let handle = executor
        .install_windows_environment()
        .unwrap()
        .state()
        .heap
        .handle();

    executor.execute_function(entry, Vec::new()).unwrap();
    assert_eq!(
        executor.get_return_value(),
        handle,
        "the guest's inline PEB.ProcessHeap read and GetProcessHeap must be the same handle"
    );
}

// ---------------------------------------------------------------------------
// H10 fix round 1 (I1, I2): the heap *moves* when the process holds its band,
// and `PEB.ProcessHeap` has to move with it on every path that installs it.
// ---------------------------------------------------------------------------

/// Where the 64-bit and 32-bit layouts prefer the heap. An image mapped there
/// forces `VMContext::new` and `WindowsEnvironment::from_process` to place it
/// somewhere else, while `PeProcess` wrote its PEB from the default band.
const DEFAULT_HEAP_BASE_64: u64 = 0x0000_7FFC_0000_0000;
const DEFAULT_HEAP_BASE_32: u64 = 0x7000_0000;

/// `mov eax, fs:[0x30]; mov eax, [eax + 0x18]; ret` — `PEB32.ProcessHeap`.
const LOAD_PROCESS_HEAP_32: [u8; 10] = [0x64, 0xA1, 0x30, 0x00, 0x00, 0x00, 0x8B, 0x40, 0x18, 0xC3];

/// A PE32 process over `code`, mapped at `base`.
fn pe32_process(code: Vec<u8>, base: u64) -> PeProcess {
    let bytes = Fixture::x86()
        .section(Section::text(code))
        .reloc_block(
            TEXT_RVA,
            &[(IMAGE_REL_BASED_ABSOLUTE, 0), (IMAGE_REL_BASED_ABSOLUTE, 0)],
        )
        .build();
    PeProcess::from_bytes_at("x8-fixture32.exe", &bytes, base).unwrap()
}

/// Both processes whose image sits on the default heap base, with the
/// guest's inline read of `PEB.ProcessHeap` as their code, the PEB field's
/// offset and width, and a name for the failure message.
fn processes_over_the_heap_band() -> [(PeProcess, u64, &'static str); 2] {
    [
        (
            pe_process(thunk(&LOAD_PROCESS_HEAP), Some(DEFAULT_HEAP_BASE_64)),
            0x30,
            "x64",
        ),
        (
            pe32_process(LOAD_PROCESS_HEAP_32.to_vec(), DEFAULT_HEAP_BASE_32),
            0x18,
            "x86",
        ),
    ]
}

/// **I2, the executor path.** The image is on the default heap base, so the
/// heap moves; the guest's own inline `PEB.ProcessHeap` read and
/// `GetProcessHeap`'s handle must still be one number, at both widths.
#[test]
fn a_moved_heap_is_what_the_peb_names_through_the_executor() {
    for (process, _, width) in processes_over_the_heap_band() {
        let entry = process.base() + u64::from(TEXT_RVA);
        let mut executor = FunctionExecutor::new(&process).unwrap();
        let handle = executor
            .install_windows_environment()
            .unwrap()
            .state()
            .heap
            .handle();
        assert_ne!(
            handle,
            process.peb().process_heap(),
            "{width}: the heap did not move off the image, so this case measured nothing"
        );
        assert_eq!(handle, executor.vm_context.layout.heap().base);

        executor
            .execute_function(entry, Vec::new())
            .unwrap_or_else(|error| panic!("{width}: {error:#}"));
        assert_eq!(
            executor.get_return_value(),
            handle,
            "{width}: the guest's inline PEB.ProcessHeap read and GetProcessHeap disagree once the heap has moved"
        );
    }
}

/// **I1's red, the manual path.** A caller that builds the environment with
/// `WindowsEnvironment::from_process` and installs it into its own
/// `VMContext` — the route `from_process`'s docs name for moving the heap —
/// gets a PEB whose `ProcessHeap` is the heap that was installed. Before the
/// republish moved into `WindowsEnvironment::install` the field kept the
/// default band's base, which is where the image is.
#[test]
fn a_moved_heap_is_what_the_peb_names_through_from_process_and_install() {
    for (process, offset, width) in processes_over_the_heap_band() {
        let mut environment = rdex::WindowsEnvironment::from_process(&process).unwrap();
        let mut context = rdex::VMContext::new(&process).unwrap();
        environment.install(&mut context.engine).unwrap();
        let handle = environment.state().heap.handle();
        assert_ne!(
            handle,
            process.peb().process_heap(),
            "{width}: the heap did not move off the image, so this case measured nothing"
        );

        let field = process.peb().base() + offset;
        let in_the_peb = if width == "x64" {
            context.engine.memory.read_u64(field).unwrap()
        } else {
            u64::from(context.engine.memory.read_u32(field).unwrap())
        };
        assert_eq!(
            in_the_peb, handle,
            "{width}: PEB.ProcessHeap is {in_the_peb:#x} but the installed heap is {handle:#x}"
        );
    }
}
/// `IsDebuggerPresent` now goes *through* the synthetic PEB rather than
/// short-circuiting on a null pointer, and the two paths a guest can take —
/// calling the shim, or inlining the same byte read — agree.
///
/// The answer is `FALSE` either way, which is why the interesting half is the
/// second assertion: flipping `PEB.BeingDebugged` in guest memory has to change
/// the shim's answer. Before X8 it could not, because `being_debugged` saw a
/// zero PEB pointer and returned `false` without reading anything. A test that
/// only checked the `FALSE` would have passed against both.
#[test]
fn is_debugger_present_reads_the_synthetic_peb_rather_than_short_circuiting() {
    use rdex::winapi::TebLayout;
    use rdex::winapi::environment::{PEB_BEING_DEBUGGED_OFFSET, being_debugged};

    let process = pe_process(thunk(&LOAD_IMAGE_BASE), None);
    let mut executor = FunctionExecutor::new(&process).unwrap();
    let teb = process.get_teb_address().unwrap();
    // Stage 6.3 replaced the standalone TEB offset constants with an
    // architecture-chosen layout, so the offset comes from there now.
    let layout = TebLayout::for_architecture(process.get_architecture()).unwrap();

    assert_ne!(
        executor
            .vm_context
            .engine
            .memory
            .read_u64(layout.peb(teb))
            .unwrap(),
        0,
        "the TEB must name a PEB, or the shim answers FALSE without reading a thing"
    );
    assert!(
        !being_debugged(&executor.vm_context.engine, &layout, teb).unwrap(),
        "nothing is debugging this guest: remu64 is an emulator, not a debugger, and \
         rdex/src/peb.rs argues that zero rather than defaulting to it"
    );

    let peb = process.synthetic_peb().unwrap().base();
    executor
        .vm_context
        .engine
        .memory
        .write_u8(peb + PEB_BEING_DEBUGGED_OFFSET, 1)
        .unwrap();
    assert!(
        being_debugged(&executor.vm_context.engine, &layout, teb).unwrap(),
        "the shim must be reading that byte out of the synthetic PEB — if it still answers FALSE \
         it is short-circuiting on the pointer instead"
    );
}

/// The X8 sub-case that is in scope even though SEH dispatch is not: a 32-bit
/// `__try` prologue writes `FS:[0]` and its epilogue restores it, with no
/// exception involved. `PeProcess` refuses PE32 today (item X6), so the guest
/// half of that cannot run yet — what *can* be checked is the value the
/// architecture-aware writer puts there, which is the half that has to be right
/// before the guest arrives.
#[test]
fn the_exception_chain_terminator_is_the_one_a_try_prologue_expects() {
    use rdex::peb::{EXCEPTION_CHAIN_END, teb_link};
    use rdex::process_trait::ProcessArchitecture;

    assert_eq!(
        EXCEPTION_CHAIN_END, 0xFFFF_FFFF,
        "a __try prologue saves this and its epilogue restores it; anything else corrupts the \
         chain a real thread starts with"
    );
    let narrow = teb_link(ProcessArchitecture::X86).unwrap();
    assert_eq!(narrow.exception_list, 0, "NtTib.ExceptionList is FS:[0]");
    assert!(
        u32::try_from(EXCEPTION_CHAIN_END).is_ok(),
        "the terminator has to fit the four bytes a 32-bit TIB gives it"
    );

    // And the x64 side of the same field, which is a *different* honest answer:
    // x64 SEH is table-driven and Windows leaves NtTib.ExceptionList zero, so
    // the synthetic TEB does too. The mapped page holds that zero, and it is
    // readable and writable, which is all a guest can ask of it.
    let process = pe_process(thunk(&LOAD_IMAGE_BASE), None);
    let memory = process.create_memory().unwrap();
    let teb = process.get_teb_address().unwrap();
    let wide = teb_link(ProcessArchitecture::X64).unwrap();
    assert_eq!(
        memory.read_u64(teb + wide.exception_list).unwrap(),
        0,
        "x64 Windows leaves NtTib.ExceptionList zero, so inventing a chain here would be a lie"
    );
}

/// The TEB's PEB pointer is written at the offset *this* guest reads it from,
/// and it names the band the address-space layout chose rather than a constant
/// beside `PeProcess`.
#[test]
fn the_teb_names_the_peb_at_the_offset_this_architecture_reads() {
    use rdex::address_space::AddressSpaceLayout;
    use rdex::peb::teb_link;
    use rdex::process_trait::ProcessArchitecture;

    let process = pe_process(thunk(&LOAD_IMAGE_BASE), None);
    let memory = process.create_memory().unwrap();
    let teb = process.get_teb_address().unwrap();
    let link = teb_link(ProcessArchitecture::X64).unwrap();
    let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();

    let peb = memory.read_u64(teb + link.peb_pointer).unwrap();
    assert_ne!(
        peb, 0,
        "X8: this field used to be zero, and that was the bug"
    );
    assert_eq!(
        peb,
        layout.peb().base,
        "the PEB's placement comes from the address-space layout, not from a second constant"
    );
    assert_eq!(
        process.synthetic_peb().map(|peb| peb.base()),
        Some(peb),
        "and the process's own account of its PEB must name the same address"
    );
}

// ---------------------------------------------------------------------------
// The dump half. Windows x86-64 only, gated the same way
// `minidump_host_oracle.rs` gates its comparisons and for the same reason: a
// skip and a pass print the identical `ok`.
// ---------------------------------------------------------------------------

/// The strict-mode variable — **shared with `minidump_host_oracle.rs`**, not
/// this file's own: both files' references are `MiniDumpWriteDump` on this
/// live process, and `xtask`'s `ORACLE_STRICT_ENV` paragraph for
/// `RDEX_REQUIRE_MINIDUMP_ORACLE` says it gates two files for that reason. A
/// skip here loses the whole point of the file — one input format checked out
/// of two — so under `RDEX_REQUIRE_MINIDUMP_ORACLE=1` it is a failure.
const REQUIRE_MINIDUMP_ORACLE: &str = "RDEX_REQUIRE_MINIDUMP_ORACLE";

/// Whether this machine can run the dump half at all: the shared gate in
/// `dump_fixture`, under the variable above. The skip is counted there and
/// the strict-mode panic is exercised there, by
/// `dump_fixture::strict_mode_panics_on_skip` and its siblings in this binary.
///
/// Carries an `allow` for the host builds where nothing calls it: on a Windows
/// x86-64 host the module-level `#[cfg]` has already decided, and a runtime
/// call there would be an always-false condition.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_ORACLE)
}

/// On a host that cannot run the dump half, the only thing left to check is
/// that the gate says so, rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_dump_half_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod dump_half {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so
    /// a host the gate says can run the oracle whose comparisons are
    /// nonetheless not compiled is a named build error rather than a binary
    /// that reports `ok` having compared nothing.
    ///
    /// Measured, not feared: adding one false term to this module's
    /// `#[cfg]` took this file from its full comparison count down to the
    /// gate's own unit tests (then three of this file's own, now the
    /// fixture's), and it still reported `ok` with all twenty-seven
    /// strict-mode variables set.
    pub(super) const COMPILED: () = ();
    use super::dump_fixture::{
        self, Handle, MINIDUMP_NORMAL, MINIDUMP_WITH_PROCESS_THREAD_DATA, write_dump,
    };
    use super::{LOAD_IMAGE_BASE, thunk};

    use std::path::{Path, PathBuf};

    use rdex::process_trait::ProcessTrait;
    use rdex::{FunctionExecutor, MinidumpLoader};
    use remu64::Permission;
    use remu64::memory::MemoryTrait as _;

    /// `MiniDumpNormal` plus `MiniDumpWithProcessThreadData`.
    ///
    /// The second flag is the whole reason the dump half works: it is what puts
    /// the **process environment block and every thread's environment block**
    /// into the file. Without it the dump has thread stacks and nothing this
    /// comparison needs, and the failure would look like a loader bug.
    const DUMP_TYPE: u32 = MINIDUMP_NORMAL | MINIDUMP_WITH_PROCESS_THREAD_DATA;

    // The one host call the fixture does not make for this file: the
    // reference for what the dump's PEB must say.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Handle;
    }

    /// The image base the **host** reports for this process. `GetModuleHandleW(NULL)`
    /// is documented to return the base of the executable, which is the same
    /// pointer the kernel wrote into `PEB.ImageBaseAddress`.
    fn host_image_base() -> u64 {
        // SAFETY: a host call with a null argument, which is the documented way
        // to ask for this process's own module handle.
        let handle = unsafe { GetModuleHandleW(std::ptr::null()) };
        assert!(!handle.is_null(), "GetModuleHandleW(NULL) cannot fail");
        handle as u64
    }

    /// Put `code` at `at` in the engine's copy-on-write overlay, and leave the
    /// page **not writable**.
    ///
    /// The write needs `WRITE` and the run needs `EXEC`; leaving both on would
    /// let the function under test run out of a page no real dumped function
    /// ever runs out of, and `minidump_context_test.rs` has already caught one
    /// bug that only appears on a page whose rights are the real ones.
    fn map_code(executor: &mut FunctionExecutor<'_>, at: u64, code: &[u8]) {
        let memory = &mut executor.vm_context.engine.memory;
        memory
            .map(at, 0x1000, Permission::ALL)
            .expect("a free page for the function under test");
        memory.write(at, code).expect("the page was just mapped");
        memory
            .protect(at, 0x1000, Permission::READ | Permission::EXEC)
            .expect("the page was just mapped");
    }

    /// The one dump this binary writes, written once.
    ///
    /// `libtest` runs these tests in parallel and `MiniDumpWriteDump` suspends
    /// every other thread in the process while it works, so two overlapping
    /// calls are two writers each capturing the other mid-suspend. That is not
    /// a hypothetical: the second dump came back with a null TEB on thread 0
    /// and the run failed reading `GS:[0x60]` at address `0x60`, which looks
    /// exactly like the loader bug this file exists to disprove. One dump,
    /// behind a `OnceLock`, and both tests read it.
    ///
    /// Written by the fixture with no extra ranges. Before hardening wave 4
    /// this file's own writer passed a **null** `CallbackParam` where the
    /// fixture passes one that offers nothing; measured on this host
    /// (2026-09-18), the two dumps carry the same stream set at this
    /// `DUMP_TYPE` — the memory callback only ever *adds* ranges, and every
    /// other callback type is answered with `dbghelp`'s own defaults — so no
    /// null-callback variant of `write_dump` was needed.
    fn shared_dump() -> &'static Path {
        static DUMP: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        DUMP.get_or_init(|| {
            let path =
                dump_fixture::dump_directory("rdex-peb-cross-format-").join("cross-format.dmp");
            write_dump(&path, DUMP_TYPE, Vec::new());
            path
        })
        .as_path()
    }

    /// The dump half of the deliverable: the **same fourteen bytes**, over a
    /// dump Windows wrote of a process Windows was running, answering the image
    /// base the host itself reports.
    #[test]
    fn a_dump_backed_process_reads_the_real_image_base_through_the_real_peb() {
        let expected = host_image_base();

        let loader = MinidumpLoader::load(shared_dump()).expect("a dump this process just wrote");

        // The dump's PEB is real, so the process source declares no synthetic
        // one — and the read guard therefore does nothing here. That asymmetry
        // is the point: rdex is not entitled to an opinion about which fields
        // of a captured PEB are meaningful.
        assert!(
            loader.synthetic_peb().is_none(),
            "a dump's PEB was captured, not invented; claiming otherwise would let this layer \
             refuse a field the process really had"
        );

        let teb = loader.get_teb_address().expect("the dump lists threads");
        assert_ne!(
            teb, 0,
            "MiniDumpWithProcessThreadData records each thread's TEB"
        );

        let mut executor = FunctionExecutor::new(&loader).expect("an engine over the dump");

        // The thunk is mapped into the copy-on-write overlay rather than found
        // in the dump. See this file's module doc for why that does not weaken
        // the comparison.
        const CODE: u64 = 0x0000_1000_0000;
        let code = thunk(&LOAD_IMAGE_BASE);
        map_code(&mut executor, CODE, &code);

        executor
            .execute_function(CODE, Vec::new())
            .unwrap_or_else(|error| {
                panic!(
                    "the same function that ran against a PE failed against a dump: {error:#}. \
                     If this is an unmapped read of the TEB or the PEB, the dump did not carry \
                     MiniDumpWithProcessThreadData's structures and the comparison measured \
                     nothing"
                )
            });

        assert_eq!(
            executor.get_return_value(),
            expected,
            "the dump path must answer the image base the host reports for this very process"
        );
    }

    /// The claim the whole file is for, stated as one assertion: the two input
    /// formats now agree about this function, each modulo its own base.
    ///
    /// The PE half is re-run here rather than referenced, so that the two
    /// answers are produced in one test and a future change that breaks only
    /// one of them cannot pass by being reported as an unrelated failure.
    #[test]
    fn the_two_input_formats_agree_about_the_same_function() {
        let from_pe =
            super::run_pe(thunk(&LOAD_IMAGE_BASE), None).expect("the PE half of the comparison");
        assert_eq!(from_pe, super::PREFERRED_BASE_64);

        let loader = MinidumpLoader::load(shared_dump()).expect("a dump this process just wrote");
        let mut executor = FunctionExecutor::new(&loader).unwrap();

        const CODE: u64 = 0x0000_1000_0000;
        let code = thunk(&LOAD_IMAGE_BASE);
        map_code(&mut executor, CODE, &code);
        executor.execute_function(CODE, Vec::new()).unwrap();
        let from_dump = executor.get_return_value();

        assert_eq!(from_dump, host_image_base());
        assert_ne!(
            from_pe, from_dump,
            "each input answers its own base, so the two must differ — an equality here would \
             mean one of them answered the other's process"
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[dump_half::COMPILED];
