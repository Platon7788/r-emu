//! Running a function out of a PE file: `PeProcess`, its synthetic TEB, and the
//! end-to-end path this wave exists to deliver.
//!
//! # What the end-to-end case shows, and what it does not
//!
//! [`a_function_in_a_pe_calls_an_import_and_returns_the_right_answer`] loads a
//! hand-built PE **at a base it did not ask for**, installs the emulated Windows
//! environment, binds the image's imports to trampolines, calls a function
//! inside the image, and checks the value it returns. That value is the sum of
//! two things chosen so that neither can be right by accident:
//!
//! - `GetCurrentThreadId()`, called through the import address table, which is
//!   only correct if the IAT slot was bound, if the trampoline trapped, and if
//!   the shim read the *synthetic* TEB this process built; and
//! - a global holding an absolute address, which is only correct if the DIR64
//!   base relocation moved it by the load delta.
//!
//! **What it does not show.** It is one hand-built image, so it proves the
//! mechanism and not that any real binary loads: no CRT, no `DllMain`, no TLS
//! callback, no dependent DLL, no exception handling — the Stage 5 non-goals,
//! all of them still true. ("No PEB" used to be on that list and is not any
//! more: production item **X8** landed one, with eight measured fields modelled
//! and every other field refused by name. See `rdex/src/peb.rs`, and
//! `rdex/tests/peb_cross_format_oracle.rs` for the comparison it exists to
//! make.) It says nothing about whether the image
//! this loader produces matches the one Windows would produce; that is 5.6's
//! oracle, and `rdex/tests/pe_process_host_oracle.rs` is where it lives — at
//! both widths, as of X6.
//!
//! # The 32-bit cases here are about the *loader*, not about running
//!
//! Production item **X6** lifted the PE32 refusal, so
//! [`a_thirty_two_bit_process_takes_every_band_from_the_layout`] and
//! [`a_thirty_two_bit_tebs_pointers_are_stored_four_bytes_wide`] pin the two
//! things Stage 6.2 and X8 handed X6 by name: the synthetic TEB and PEB come
//! from [`AddressSpaceLayout`] for the image's own architecture, and every
//! pointer stored into a 32-bit TEB is stored four bytes wide rather than
//! spilling into the field after it. **Calling** a function in a 32-bit image
//! is Stage 6.5-6.7's ABI work and is not attempted here.

mod pe_fixture;

use pe_fixture::*;
use rdex::{AddressSpaceLayout, FunctionExecutor, PeProcess, ProcessArchitecture, ProcessTrait};
use remu64::Permission;
use remu64::memory::MemoryTrait as _;

/// Where the function that calls a shimmed import starts.
const SUM_RVA: u32 = TEXT_RVA;
/// Where the function that calls an import with no shim starts. Far enough
/// along that the first function's bytes cannot run into it.
const UNSHIMMED_RVA: u32 = TEXT_RVA + 0x40;

/// The absolute address the fixture's global holds *before* relocation: the
/// image's own `.text`, at its preferred base. After a load at base `B` a
/// correct loader leaves `B + TEXT_RVA` there.
const GLOBAL_AT_PREFERRED_BASE: u64 = PREFERRED_BASE_64 + TEXT_RVA as u64;

/// An import the environment implements, and one it does not — the second being
/// the common case for a real binary.
fn libraries() -> Vec<Library> {
    vec![Library::new(
        "KERNEL32.dll",
        &[
            Wanted::Name("GetCurrentThreadId"),
            Wanted::Name("SomeApiNobodyHasWritten"),
        ],
    )]
}

/// The fixture: two functions, an import directory, a relocated global.
///
/// ```text
/// sum():                       unshimmed():
///   sub  rsp, 0x28               sub  rsp, 0x28
///   call [GetCurrentThreadId]    call [SomeApiNobodyHasWritten]
///   mov  rcx, [global]           add  rsp, 0x28
///   add  rax, rcx                ret
///   add  rsp, 0x28
///   ret
/// ```
fn fixture() -> (Vec<u8>, ImportBlob) {
    let blob = build_import_blob(RDATA_RVA, 8, &libraries());

    let mut sum = Asm::at(SUM_RVA);
    sum.sub_rsp(0x28)
        .call_indirect(blob.slot_of("GetCurrentThreadId"))
        .mov_rcx_from(DATA_RVA)
        .add_rax_rcx()
        .add_rsp(0x28)
        .ret();
    let mut text = sum.finish();
    assert!(
        text.len() <= (UNSHIMMED_RVA - TEXT_RVA) as usize,
        "the first function has grown into the second"
    );
    text.resize((UNSHIMMED_RVA - TEXT_RVA) as usize, 0xCC);

    let mut unshimmed = Asm::at(UNSHIMMED_RVA);
    unshimmed
        .sub_rsp(0x28)
        .call_indirect(blob.slot_of("SomeApiNobodyHasWritten"))
        .add_rsp(0x28)
        .ret();
    text.extend_from_slice(&unshimmed.finish());

    let file = Fixture::x64()
        .section(Section::text(text))
        .imports(&blob)
        .section(Section::data(
            GLOBAL_AT_PREFERRED_BASE.to_le_bytes().to_vec(),
        ))
        .reloc_block(
            DATA_RVA,
            &[(IMAGE_REL_BASED_DIR64, 0), (IMAGE_REL_BASED_ABSOLUTE, 0)],
        )
        .build();
    (file, blob)
}

/// A base the fixture did not ask for, so every case below runs with a non-zero
/// relocation delta. A test that only ever loaded at the preferred base would
/// pass with the relocation code deleted.
const MOVED_BASE: u64 = 0x0001_8000_0000;

fn moved_process() -> PeProcess {
    let (file, _) = fixture();
    let process = PeProcess::from_bytes_at("fixture.dll", &file, MOVED_BASE)
        .expect("this fixture is well formed and carries relocations");
    assert_ne!(
        process.image().relocation_delta(),
        0,
        "these cases are only meaningful with the image moved"
    );
    process
}

// ---------------------------------------------------------------------------
// The address space
// ---------------------------------------------------------------------------

#[test]
fn the_sections_are_mapped_at_their_rvas_with_the_rights_the_section_table_asked_for() {
    let process = moved_process();
    let memory = process.create_memory().unwrap();
    let base = process.base();

    assert_eq!(
        memory
            .permissions(base + u64::from(TEXT_RVA))
            .unwrap()
            .bits(),
        (Permission::READ | Permission::EXEC).bits()
    );
    assert_eq!(
        memory
            .permissions(base + u64::from(RDATA_RVA))
            .unwrap()
            .bits(),
        Permission::READ.bits()
    );
    assert_eq!(
        memory
            .permissions(base + u64::from(DATA_RVA))
            .unwrap()
            .bits(),
        (Permission::READ | Permission::WRITE).bits()
    );
    assert_eq!(
        memory.permissions(base).unwrap().bits(),
        Permission::READ.bits(),
        "the headers are mapped read-only: `GetModuleHandle` semantics and the export-directory \
         reader both expect to find the `MZ` in guest memory"
    );

    assert!(
        !process.protections_are_synthetic(),
        "a PE's page rights come from its section characteristics, so they are recorded rather \
         than guessed — collapsing that into a dump's missing-memory-info case would tell an \
         analyst their conclusions are worthless when they are not"
    );
}

/// The load-bearing clause, asserted at the sharpest available point: the
/// relocated value is in the memory `PeProcess` hands out, **before any engine
/// exists**.
///
/// A loader that relocated through the engine — into the copy-on-write overlay —
/// would pass every check that runs an engine, and fail this one. It would also
/// fail silently on the first `reset_for_reuse`, which is what
/// [`the_answer_survives_reset_for_reuse`] covers from the other end.
#[test]
fn the_relocated_global_is_in_the_memory_the_process_hands_out() {
    let process = moved_process();
    let memory = process.create_memory().unwrap();

    assert_eq!(
        memory
            .read_u64(process.base() + u64::from(DATA_RVA))
            .unwrap(),
        MOVED_BASE + u64::from(TEXT_RVA),
        "the DIR64 relocation must have moved the global by the load delta, in the owned image \
         and not in an overlay that `reset_for_reuse` throws away"
    );
}

/// The same image at its preferred base leaves the global exactly as the file
/// wrote it — so the case above is testing the relocation and not the fixture.
#[test]
fn the_same_image_at_its_preferred_base_leaves_the_global_alone() {
    let (file, _) = fixture();
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    assert_eq!(process.base(), PREFERRED_BASE_64);
    assert_eq!(process.image().relocation_delta(), 0);

    let memory = process.create_memory().unwrap();
    assert_eq!(
        memory
            .read_u64(process.base() + u64::from(DATA_RVA))
            .unwrap(),
        GLOBAL_AT_PREFERRED_BASE
    );
}

// ---------------------------------------------------------------------------
// The synthetic TEB
// ---------------------------------------------------------------------------

#[test]
fn the_teb_is_built_and_says_so() {
    let process = moved_process();
    assert!(
        process.teb_is_synthetic(),
        "a caller holding only `&dyn ProcessTrait` has to be able to ask, or `recorded as \
         synthetic` is just a comment"
    );

    let memory = process.create_memory().unwrap();
    let teb = process.get_teb_address().unwrap();

    assert_eq!(
        memory.read_u64(teb + 0x30).unwrap(),
        teb,
        "TEB.NtTib.Self must point at the TEB: `mov rax, gs:[0x30]` is how code finds itself"
    );
    assert_eq!(
        memory.read_u64(teb + 0x48).unwrap(),
        rdex::pe_process::DEFAULT_SYNTHETIC_THREAD_ID,
        "ClientId.UniqueThread is what both `GetCurrentThreadId` and an inlined `gs:[0x48]` read"
    );
    assert_eq!(
        memory.read_u64(teb + 0x40).unwrap(),
        rdex::pe_process::DEFAULT_SYNTHETIC_PROCESS_ID
    );
    // Production item **X8** filled this in. It used to be zero, and that zero
    // was the whole defect: the same function reached from a dump got the
    // process's real PEB and reached from a PE got a null it faulted on.
    let peb = process
        .synthetic_peb()
        .expect("a PE-loaded process builds a PEB and reports it as built");
    assert_eq!(
        memory.read_u64(teb + 0x60).unwrap(),
        peb.base(),
        "TEB.ProcessEnvironmentBlock must name the synthetic PEB: `mov rax, gs:[0x60]` is how \
         code finds it, and a zero here is the X8 defect"
    );
    assert_eq!(
        memory.read_u64(peb.base() + 0x10).unwrap(),
        process.base(),
        "PEB.ImageBaseAddress must be where the image really is — this process was *moved*, so a \
         value taken from the preferred base rather than the actual one shows up right here"
    );
    assert_eq!(
        memory.read_u64(peb.base() + 0x18).unwrap(),
        0,
        "PEB.Ldr is deliberately not modelled, so it stays the mapped zero and a guest read of \
         it fails naming the field — see rdex/src/peb.rs"
    );
    assert_eq!(
        memory.read_u64(teb + 0x08).unwrap(),
        0,
        "NtTib.StackBase is left at zero: the stack is mapped by FunctionExecutor, a layer this \
         type does not know about, so filling it would mean guessing an extent"
    );
}

#[test]
fn a_dump_backed_process_still_reports_its_teb_as_real() {
    // The default on the trait is what a source with a captured TEB answers, and
    // `PeProcess` is the only implementation that overrides it. Asserting the
    // default here is what stops the override from being copied into the wrong
    // place later.
    struct Captured;
    impl ProcessTrait for Captured {
        fn get_module_by_name(&self, _: &str) -> Option<rdex::ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<rdex::ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(&self, _: u64) -> Option<rdex::ModuleHit> {
            None
        }
        fn create_memory(&self) -> anyhow::Result<rdex::process_trait::VmMemory> {
            Ok(std::sync::Arc::new(remu64::memory::OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> anyhow::Result<u64> {
            Ok(0x1000)
        }
        fn get_architecture(&self) -> rdex::ProcessArchitecture {
            rdex::ProcessArchitecture::X64
        }
    }
    assert!(!Captured.teb_is_synthetic());
}

// ---------------------------------------------------------------------------
// captured_ranges
// ---------------------------------------------------------------------------

/// The whole image span, gaps included, plus the TEB.
///
/// The empty default means "nothing is protected" to the zero-page filler, which
/// would then answer any fault inside the image with an invented page — erasing
/// exactly the finding `PeImage` arranged to produce by leaving unclaimed
/// address space unmapped.
#[test]
fn captured_ranges_covers_the_whole_image_and_the_teb() {
    let process = moved_process();
    let ranges = ProcessTrait::captured_ranges(&process);

    let base = process.base();
    let size = process.image().size_of_image();
    assert!(
        ranges.contains(&(base, base + size)),
        "the image span must be reported whole: {ranges:x?}"
    );

    let teb = process.get_teb_address().unwrap();
    assert!(
        ranges.iter().any(|&(start, end)| start == teb && end > teb),
        "the synthetic TEB is memory this process really owns: {ranges:x?}"
    );

    // And so is the synthetic PEB. If it were missing here, the zero-page
    // filler would treat its page as fair game to invent — which would turn
    // every refusal in `peb.rs` into a page of zeroes answered on the fly, the
    // exact failure that whole module exists to remove.
    let peb = process
        .synthetic_peb()
        .expect("X8: a PE-loaded process has one");
    assert!(
        ranges.contains(&(peb.base(), peb.end())),
        "the synthetic PEB is memory this process really owns: {ranges:x?}"
    );
}

/// And the consequence, run rather than asserted: a read of address space the
/// image declares and no section claims is **refused** by the zero-page filler
/// and fails the run, instead of quietly reading invented zeroes.
#[test]
fn the_zero_filler_declines_a_gap_the_image_declares_but_no_section_claims() {
    // Only `.text`, so everything from 0x2000 to SizeOfImage is declared and
    // unmapped.
    let unclaimed = 0x3000u32;
    let mut code = Asm::at(TEXT_RVA);
    code.mov_rcx_from(unclaimed).ret();
    let file = Fixture::x64().section(Section::text(code.finish())).build();

    let process = PeProcess::from_bytes("gappy.dll", &file).unwrap();
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.enable_zero_fill_from_process();

    let base = process.base();
    let error = executor
        .execute_function(base + u64::from(TEXT_RVA), Vec::new())
        .expect_err("the gap must not be answered with an invented page");

    assert!(
        !executor.declined_pages().is_empty(),
        "the filler must record that it refused, but declined: {:?}, synthesized: {:?} ({error})",
        executor.declined_pages(),
        executor.synthesized_pages()
    );
    assert!(
        executor.synthesized_pages().is_empty(),
        "nothing inside the image may be invented"
    );
}

// ---------------------------------------------------------------------------
// The module list
// ---------------------------------------------------------------------------

#[test]
fn the_module_list_holds_exactly_this_image_under_the_name_it_was_given() {
    let process = moved_process();
    let modules = process.list_modules();
    assert_eq!(modules.len(), 1, "Stage 5 loads no dependent DLLs");
    assert_eq!(modules[0].name, "fixture.dll");
    assert_eq!(modules[0].base_address, MOVED_BASE);
    assert_eq!(modules[0].size, process.image().size_of_image());

    // The same name rule the dump path uses, which is the one measured against
    // the host: a missing `.dll` is tolerated, a trailing dot is not.
    assert!(process.get_module_by_name("fixture").is_some());
    assert!(process.get_module_by_name("FIXTURE.DLL").is_some());
    assert!(process.get_module_by_name("fixture.").is_none());
    assert!(process.get_module_by_name("kernel32.dll").is_none());

    // `offset` is the distance into the image, never its size: the handoff
    // had to warn about the unlabelled tuple, and the field name plus this
    // line are what replaced the warning (a `size` returned there is
    // `0x5000`, not `0x1234`).
    assert_eq!(
        process.find_module_for_address(MOVED_BASE + 0x1234),
        Some(rdex::ModuleHit {
            name: "fixture.dll".to_string(),
            base: MOVED_BASE,
            offset: 0x1234,
        })
    );
    assert_eq!(process.find_module_for_address(0x1000), None);
}

// ---------------------------------------------------------------------------
// The end-to-end case
// ---------------------------------------------------------------------------

/// Set up the whole path: load moved, install the environment, bind imports.
fn ready(process: &PeProcess) -> FunctionExecutor<'_> {
    let mut executor = FunctionExecutor::new(process).expect("the process maps");
    executor
        .install_windows_environment()
        .expect("the environment installs");
    executor
        .bind_pe_imports(process.image())
        .expect("every import gets a trampoline");
    executor
}

/// The value the fixture's `sum()` must return.
fn expected(process: &PeProcess) -> u64 {
    rdex::pe_process::DEFAULT_SYNTHETIC_THREAD_ID + process.base() + u64::from(TEXT_RVA)
}

#[test]
fn a_function_in_a_pe_calls_an_import_and_returns_the_right_answer() {
    let process = moved_process();
    let mut executor = ready(&process);

    executor
        .execute_function(process.base() + u64::from(SUM_RVA), Vec::new())
        .expect("the call runs to its return address");

    assert_eq!(
        executor.get_return_value(),
        expected(&process),
        "the return value is GetCurrentThreadId() — read through a bound IAT slot, an INT3 \
         trampoline and the synthetic TEB — plus a global a DIR64 relocation moved by the load \
         delta. Neither half can be right by accident."
    );
}

/// The gate on "relocations are applied before the memory is handed out".
///
/// `reset_for_reuse` resets the copy-on-write overlay to the base and drops the
/// environment. Run the same function again after re-installing and re-binding:
/// the answer has to be identical. It is not, if the relocations were in the
/// overlay — the global goes back to its preferred-base value and the sum is
/// short by exactly the load delta, with nothing faulting and nothing logged.
#[test]
fn the_answer_survives_reset_for_reuse() {
    let process = moved_process();
    let mut executor = ready(&process);
    let entry = process.base() + u64::from(SUM_RVA);

    executor.execute_function(entry, Vec::new()).unwrap();
    let first = executor.get_return_value();
    assert_eq!(first, expected(&process));

    executor.reset_for_reuse().expect("the overlay resets");

    // Checked here, *before* re-binding, and that ordering is the point. A
    // loader that relocated through the engine could only have done it at some
    // setup step, and re-running that step would put the value back — so an
    // assertion made after re-binding would be satisfied by the bug. The moment
    // the overlay has just been discarded is the only moment that distinguishes
    // "the relocated image is the base" from "something writes it in every
    // time".
    assert_eq!(
        executor
            .vm_context
            .engine
            .memory
            .read_u64(process.base() + u64::from(DATA_RVA))
            .unwrap(),
        MOVED_BASE + u64::from(TEXT_RVA),
        "with the overlay discarded, the engine reads straight through to the CoW base — which \
         must already hold the relocated global"
    );

    executor.install_windows_environment().unwrap();
    executor.bind_pe_imports(process.image()).unwrap();

    executor.execute_function(entry, Vec::new()).unwrap();
    assert_eq!(
        executor.get_return_value(),
        first,
        "the relocated image is the CoW *base*, so a reset cannot lose it; an answer short by \
         the load delta ({:#x}) means the relocations went into the overlay",
        process.image().relocation_delta()
    );
}

/// The other side of that asymmetry, documented in `pe_imports` and pinned here:
/// the bound IAT **does not** survive a reset, because it is written through the
/// engine and there is no way for it not to be — the trampoline addresses do not
/// exist until the environment is installed.
///
/// The state after a reset is consistent rather than half-bound: no trampolines,
/// and no IAT pointing at any.
#[test]
fn the_bound_import_address_table_does_not_survive_reset_for_reuse() {
    let process = moved_process();
    let mut executor = ready(&process);
    let (_, blob) = fixture();
    let slot = process.base() + u64::from(blob.slot_of("GetCurrentThreadId"));

    let bound = executor.vm_context.engine.memory.read_u64(slot).unwrap();
    assert!(
        bound >= rdex::winapi::DEFAULT_TRAMPOLINE_BASE,
        "the slot must hold a trampoline address after binding, but holds {bound:#x}"
    );

    executor.reset_for_reuse().unwrap();

    let after = executor.vm_context.engine.memory.read_u64(slot).unwrap();
    assert!(
        after < u64::from(SIZE_OF_IMAGE),
        "after a reset the slot must hold what the *file* put there — a hint/name RVA inside a \
         {SIZE_OF_IMAGE:#x}-byte image — rather than a stale trampoline address, so a call \
         through it lands on an unmapped low address and stops. It holds {after:#x}"
    );
}

/// The common case: 86 shims cover 36.6% of sampled entry points, so most
/// imports have no handler. The load succeeds anyway, and the failure arrives at
/// the **call site naming the API** — not at resolve time, where it would send
/// the guest down its own error path.
#[test]
fn calling_an_import_with_no_shim_fails_at_the_call_site_naming_the_api() {
    let process = moved_process();
    let mut executor = ready(&process);

    let error = executor
        .execute_function(process.base() + u64::from(UNSHIMMED_RVA), Vec::new())
        .expect_err("there is no handler behind this import")
        .to_string();

    assert!(
        error.contains("SomeApiNobodyHasWritten"),
        "the failure must name the API the guest actually wanted, but said: {error}"
    );
    assert!(
        error.contains("unimplemented"),
        "and must say what kind of failure it is, but said: {error}"
    );
}

/// The same run, from the other direction: the slot the guest would have checked
/// for null is not null. A null one is what makes a guest take its fallback path
/// and produce a confidently wrong answer whose cause appears nowhere.
#[test]
fn an_import_with_no_shim_still_resolves_to_a_real_non_null_pointer() {
    let process = moved_process();
    let executor = ready(&process);
    let (_, blob) = fixture();

    let slot = process.base() + u64::from(blob.slot_of("SomeApiNobodyHasWritten"));
    let value = executor.vm_context.engine.memory.read_u64(slot).unwrap();
    assert_ne!(value, 0);
    assert_eq!(
        executor
            .vm_context
            .engine
            .memory
            .permissions(value)
            .unwrap()
            .bits(),
        (Permission::READ | Permission::EXEC).bits(),
        "and it must point at something executable, because the guest may call it"
    );
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// X6: a 32-bit process, and every band it uses coming from the layout
// ---------------------------------------------------------------------------

/// A PE32 fixture: one function, an import directory with 4-byte thunks.
fn pe32_fixture() -> (Vec<u8>, ImportBlob) {
    let blob = build_import_blob(RDATA_RVA, 4, &libraries());
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x86()
        .section(Section::text(code.finish()))
        .imports(&blob)
        // A `HIGHLOW` site, so this fixture can be moved and the 32-bit
        // relocation path is exercised rather than assumed.
        .section(Section::data(
            (PREFERRED_BASE_32 as u32 + TEXT_RVA).to_le_bytes().to_vec(),
        ))
        .reloc_block(
            DATA_RVA,
            &[(IMAGE_REL_BASED_HIGHLOW, 0), (IMAGE_REL_BASED_ABSOLUTE, 0)],
        )
        .build();
    (file, blob)
}

/// **X6's hand-off from Stage 6.2, as an assertion.** The first 32-bit
/// `PeProcess` had to take its TEB from `AddressSpaceLayout::teb()` rather than
/// from the x64 constant beside it; this is what says it did, and it says it
/// for every band rather than for the TEB alone.
///
/// The numbers are read from the layout, not written down here. A test that
/// spelled `0x7020_0000` would pass for a `PeProcess` that also spelled
/// `0x7020_0000`, which is the failure it is supposed to catch.
#[test]
fn a_thirty_two_bit_process_takes_every_band_from_the_layout() {
    let (file, _) = pe32_fixture();
    let process = PeProcess::from_bytes("thirty-two.dll", &file)
        .expect("a PE32 image is loaded rather than refused, as of X6");

    assert_eq!(
        process.get_architecture(),
        ProcessArchitecture::X86,
        "a machine 0x14c image is a 32-bit process"
    );

    let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
    assert_eq!(
        process.teb(),
        layout.teb().base,
        "the synthetic TEB must come from the 32-bit layout and not from \
         DEFAULT_SYNTHETIC_TEB_BASE"
    );
    assert_eq!(
        process.peb().base(),
        layout.peb().base,
        "and so must the synthetic PEB — FS:[0x30] has four bytes to hold this pointer in"
    );
    // The point of both, stated as the thing that would actually break.
    for (what, address) in [("TEB", process.teb()), ("PEB", process.peb().base())] {
        assert!(
            u32::try_from(address).is_ok(),
            "the synthetic {what} is at {address:#x}, which does not fit the four bytes a 32-bit \
             TEB field has for it — it would be truncated, not wrong"
        );
    }

    // And the x64 layout still answers with the constant it always did, so this
    // is a second band rather than a moved one.
    let x64 = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
    assert_eq!(x64.teb().base, rdex::pe_process::DEFAULT_SYNTHETIC_TEB_BASE);
    assert_ne!(x64.teb().base, layout.teb().base);
}

/// Every pointer this process writes into a 32-bit TEB lands at the **32-bit**
/// offset for its field and holds the address it was given.
///
/// The offsets are the point. `+0x30` is `ProcessEnvironmentBlock` in a 32-bit
/// TEB and `ThreadLocalStoragePointer` in a 64-bit one; `+0x60` is the reverse.
/// A `build_memory` that used the x64 offset here would leave `FS:[0x30]`
/// reading zero and write the PEB pointer into a field the guest reads for
/// something else — both plausible, neither an error. Injecting exactly that
/// turns this case red.
///
/// **What this case deliberately does not claim.** It is not a test that the
/// stores are four bytes wide. X6's mutation run injected an eight-byte store
/// here and nothing went red, because every value fits in four bytes and the
/// region is freshly zeroed, so the extra bytes are zeroes over zeroes. The
/// real defence is the narrowing refusal, which the next case exercises.
#[test]
fn a_thirty_two_bit_tebs_pointers_are_stored_four_bytes_wide() {
    let (file, _) = pe32_fixture();
    let process = PeProcess::from_bytes("thirty-two.dll", &file).unwrap();
    let memory = process.create_memory().unwrap();
    let teb = process.teb();
    let fields = process.teb_layout();
    assert_eq!(
        fields.pointer_bytes(),
        4,
        "a 32-bit TEB holds 4-byte pointers"
    );

    assert_eq!(
        memory.read_u32(fields.self_pointer(teb)).unwrap() as u64,
        teb,
        "NtTib.Self must point at the TEB"
    );
    assert_eq!(
        memory.read_u32(fields.peb(teb)).unwrap() as u64,
        process.peb().base(),
        "TEB.ProcessEnvironmentBlock must point at the synthetic PEB"
    );
    // `NtTib.ExceptionList` at offset 0: a 32-bit `__try` prologue writes this
    // and its epilogue restores it with no exception involved, so it needs a
    // plausible terminator before anything reads it.
    assert_eq!(
        memory.read_u32(teb).unwrap(),
        0xFFFF_FFFF,
        "NtTib.ExceptionList must hold the SEH chain terminator at 32 bits"
    );

    // The x64 offsets must read back as the zero the mapping gave them. A
    // `build_memory` that wrote at 64-bit offsets would leave the fields above
    // untouched and these non-zero, which is the mirror of the assertions above
    // and catches the mistake from the other side.
    for offset in [0x60u64, 0x58] {
        assert_eq!(
            memory.read_u32(teb + offset).unwrap(),
            0,
            "a 32-bit TEB must have nothing written at the x64 offset {offset:#x}"
        );
    }
}

/// **The refusal that actually defends the 32-bit TEB**, reached through the
/// only public route that can produce the address: the escape hatch.
///
/// `AddressSpaceLayout` places both synthetic bands under the guest's ceiling,
/// so in ordinary use this cannot fire. `with_teb_base` and `with_peb_base`
/// take an address from a caller, and a caller who hands a 32-bit process the
/// x64 band gets a **truncated** pointer rather than a wrong one — the whole
/// failure `address_space.rs` exists to make impossible. It is refused where the
/// address is chosen, naming the ceiling, rather than inside `create_memory`.
#[test]
fn a_synthetic_band_a_thirty_two_bit_guest_cannot_name_is_refused_where_it_is_chosen() {
    let (file, _) = pe32_fixture();
    let above_four_gigabytes = rdex::pe_process::DEFAULT_SYNTHETIC_TEB_BASE;

    for (what, moved) in [
        ("TEB", {
            let process = PeProcess::from_bytes("thirty-two.dll", &file).unwrap();
            process.with_teb_base(above_four_gigabytes)
        }),
        ("PEB", {
            let process = PeProcess::from_bytes("thirty-two.dll", &file).unwrap();
            process.with_peb_base(above_four_gigabytes)
        }),
    ] {
        let error = moved
            .err()
            .unwrap_or_else(|| panic!("a 32-bit guest cannot name the x64 {what} band"))
            .to_string();
        assert!(
            error.contains(&format!("{above_four_gigabytes:#x}")),
            "the refusal must name the address, but said: {error}"
        );
        assert!(
            error.contains("32-bit"),
            "and must name the width that cannot hold it, but said: {error}"
        );
    }

    // And the same placement is accepted by a 64-bit process, so the refusal is
    // about the guest's width and not about the number.
    let (wide, _) = fixture();
    PeProcess::from_bytes("sixty-four.dll", &wide)
        .unwrap()
        .with_teb_base(above_four_gigabytes)
        .expect("an x64 process can name the x64 TEB band");
}

/// A machine this crate builds no process for is refused by number rather than
/// defaulted to either width.
///
/// `PeImage::check_machine` refuses it first, so this is the belt behind the
/// braces — and it is worth having, because the arm it guards used to be
/// `_ => X64`.
#[test]
fn a_machine_that_is_neither_width_is_refused_by_number() {
    let (mut file, _) = pe32_fixture();
    // `Machine` is the first field of the COFF header, four bytes past the PE
    // signature that `e_lfanew` points at.
    let lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    write16(&mut file, lfanew + 4, 0xaa64); // IMAGE_FILE_MACHINE_ARM64
    let error = PeProcess::from_bytes("arm.dll", &file)
        .err()
        .expect("rdex builds no process for ARM64")
        .to_string();
    assert!(
        error.contains("0xaa64"),
        "the refusal must name the machine, but said: {error}"
    );
}

#[test]
fn a_teb_placed_inside_the_image_is_refused_naming_both() {
    let (file, _) = fixture();
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let inside = process.base() + u64::from(DATA_RVA);

    let error = process
        .with_teb_base(inside)
        .err()
        .expect("a TEB inside the image would shadow a section")
        .to_string();
    assert!(error.contains("fixture.dll"), "{error}");
    assert!(error.contains("with_teb_base"), "{error}");
}

/// A 32-bit image mapped so that it covers the layout's synthetic TEB, which is
/// what the WoW64 loader does to eleven of the 43 SysWOW64 modules in
/// `remu64-coverage/samples/deep32.list` on this host.
///
/// The base is derived from the layout rather than written down, so a band that
/// moves moves this fixture with it.
fn a_pe32_across_the_teb_band() -> (Vec<u8>, u64) {
    let (file, _) = pe32_fixture();
    let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
    let base = layout.teb().base - 0x1000;
    assert!(
        base + u64::from(SIZE_OF_IMAGE) > layout.teb().base,
        "the fixture must actually cover the band, or this case measures nothing"
    );
    (file, base)
}

/// **Production item 79.** The refusal an image across a synthetic band gets
/// must name a route the caller can take from where it is standing — and then
/// that route must load the image.
///
/// The old message said "Move it with `PeProcess::with_teb_base`". It could
/// not be followed: `with_teb_base` takes a `PeProcess` by value, and this
/// refusal happens inside the constructor, so the caller holding it has an
/// `Err` and no process. An error that instructs the caller to call an
/// unreachable method is worse than one that says nothing, because it costs
/// the reader the time to find out.
#[test]
fn an_image_across_a_synthetic_band_is_refused_by_a_route_the_caller_can_actually_take() {
    let (file, base) = a_pe32_across_the_teb_band();

    let error = PeProcess::from_bytes_at("across.dll", &file, base)
        .err()
        .expect("an image over the synthetic TEB would leave one of the two holding image bytes")
        .to_string();
    assert!(
        error.contains("across.dll") && error.contains(&format!("{base:#x}")),
        "the refusal must still name the image and where it went, but said: {error}"
    );
    assert!(
        error.contains("there is no PeProcess to call"),
        "the refusal must say why the mover it used to name cannot be reached, but said: {error}"
    );
    assert!(
        error.contains("AddressSpaceLayout::with_synthetic_bands_clear_of")
            && error.contains("PeProcess::from_bytes_at_in_layout"),
        "and must name the two calls that do rescue it, but said: {error}"
    );

    // And now take exactly the route the message names, end to end.
    let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86)
        .unwrap()
        .with_synthetic_bands_clear_of(base, u64::from(SIZE_OF_IMAGE))
        .expect("there is room beside a 0x5000-byte image for both bands");
    let process = PeProcess::from_bytes_at_in_layout("across.dll", &file, base, layout)
        .expect("the route the refusal names must load the image the refusal was about");

    assert_eq!(
        process.base(),
        base,
        "the image still goes where it was asked"
    );
    let image = process.base()..process.base() + process.image().size_of_image();
    let teb = process.teb()..process.teb() + layout.teb().size;
    let peb = process.peb().base()..process.peb().end();
    for (what, band) in [("TEB", &teb), ("PEB", &peb)] {
        assert!(
            band.start >= image.end || band.end <= image.start,
            "the rescued {what} at {:#x}..{:#x} is inside the image at {:#x}..{:#x}",
            band.start,
            band.end,
            image.start,
            image.end
        );
        assert!(
            band.end - 1 <= ProcessArchitecture::X86.max_user_address(),
            "the rescued {what} reaches {:#x}, which a 32-bit guest can only store truncated",
            band.end
        );
    }
    assert!(
        teb.end <= peb.start || peb.end <= teb.start,
        "the rescued TEB {teb:#x?} and PEB {peb:#x?} landed on each other"
    );

    // The bands are not merely legal numbers: the address space really has
    // them, and really has the image beside them.
    let memory = process.create_memory().expect("the rescued layout maps");
    assert!(
        memory.is_mapped(process.teb()),
        "the rescued TEB is not mapped"
    );
    assert!(
        memory.is_mapped(process.peb().base()),
        "the rescued PEB is not mapped"
    );
    assert!(
        memory.is_mapped(process.base() + u64::from(TEXT_RVA)),
        "the image's own .text is not mapped beside the rescued bands"
    );
}

/// The new constructor takes the placement from the caller. It does **not**
/// take the caller's word for it.
///
/// `AddressSpaceLayout::validate` has already refused a band that is
/// unaligned, overlapping another band or past the guest's ceiling — but a
/// layout cannot know where the image went, so every image-overlap refusal
/// `from_bytes_at` makes is still made here. Handing this constructor the
/// *unmodified* layout, which is exactly the placement `from_bytes_at` refuses,
/// must be refused identically.
#[test]
fn a_layout_whose_band_is_still_inside_the_image_is_refused_by_the_new_constructor_too() {
    let (file, base) = a_pe32_across_the_teb_band();
    let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();

    for (what, layout) in [
        ("the layout's own band", layout),
        (
            "a band moved further into the image",
            layout
                .with_teb_base(base + 0x2000)
                .expect("that address is legal for the layout, which cannot see the image"),
        ),
    ] {
        let error = PeProcess::from_bytes_at_in_layout("across.dll", &file, base, layout)
            .err()
            .unwrap_or_else(|| {
                panic!("{what} lands inside the image and must be refused, not mapped over it")
            })
            .to_string();
        assert!(
            error.contains("overlaps `across.dll`"),
            "{what}: the refusal must name the image it lands in, but said: {error}"
        );
    }
}

/// A layout for the other guest is refused by width rather than used.
///
/// This is the truncation argument one layer up from the bands themselves: the
/// x64 synthetic TEB is a perfectly legal address, and storing it into the four
/// bytes `FS:[0x18]` gives a 32-bit thread does not produce a wrong pointer but
/// a truncated one, which surfaces thousands of instructions from its cause.
#[test]
fn a_layout_for_the_other_guest_is_refused_by_width() {
    let (narrow, _) = pe32_fixture();
    let (wide, _) = fixture();
    let x64 = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
    let x86 = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();

    for (name, file, base, layout) in [
        ("thirty-two.dll", &narrow, PREFERRED_BASE_32, x64),
        ("sixty-four.dll", &wide, PREFERRED_BASE_64, x86),
    ] {
        let error = PeProcess::from_bytes_at_in_layout(name, file, base, layout)
            .err()
            .unwrap_or_else(|| panic!("`{name}` was laid out for the wrong guest"))
            .to_string();
        assert!(
            error.contains("truncated"),
            "the refusal must name the failure it prevents, but said: {error}"
        );
        assert!(
            error.contains("32-bit") && error.contains("64-bit"),
            "and must name both widths so the reader can see which is which, but said: {error}"
        );
    }

    // And each layout is accepted by its own guest, so the refusal is about the
    // pairing and not about the constructor.
    PeProcess::from_bytes_at_in_layout("thirty-two.dll", &narrow, PREFERRED_BASE_32, x86)
        .expect("a 32-bit image in a 32-bit layout");
    PeProcess::from_bytes_at_in_layout("sixty-four.dll", &wide, PREFERRED_BASE_64, x64)
        .expect("a 64-bit image in a 64-bit layout");
}

/// Two invented structures that overlapped each other would be a PEB whose
/// first bytes are the tail of a TEB — every field still reading plausibly,
/// which is the only reason it is worth a check of its own.
///
/// `AddressSpaceLayout::validate` refuses that pairing before a layout exists,
/// so the only way to reach this refusal is through the mover, which is where
/// it is asserted.
#[test]
fn a_teb_moved_onto_the_peb_is_refused_naming_both_structures() {
    let (file, _) = fixture();
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let peb = process.peb().base();

    let error = process
        .with_teb_base(peb)
        .err()
        .expect("a TEB on top of the PEB is a PEB made of TEB bytes")
        .to_string();
    assert!(
        error.contains("synthetic PEB") && error.contains("synthetic TEB"),
        "the refusal must name both structures, but said: {error}"
    );
    assert!(
        error.contains(&format!("{peb:#x}")),
        "and must name the address they collide at, but said: {error}"
    );
}

#[test]
fn an_unaligned_teb_base_is_refused_here_rather_than_asserted_inside_map() {
    let (file, _) = fixture();
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let error = process
        .with_teb_base(0x0000_7FFD_0000_0001)
        .err()
        .expect("MemoryTrait::map asserts alignment rather than reporting it")
        .to_string();
    assert!(error.contains("page-aligned"), "{error}");
}

/// Runnable consumer smoke linked from docs/VECTRE-HANDOFF.md. Only the
/// fixture builder is test infrastructure; all interaction with the PE is
/// through the public PeProcess and FunctionExecutor APIs.
#[test]
fn embedding_reset_after_refused_readback_drops_all_frame_outputs() -> anyhow::Result<()> {
    use rdex::{ArgumentType, FString, ReturnKind};

    // Win64 leaf: return {old_marker, new_marker} through the hidden RCX
    // pointer, store new_marker in .data, and leave the FString (RDX) alone.
    // The caller supplies the marker address in R8 and its new value in R9.
    let code = [
        0x48, 0x89, 0xc8, // mov rax, rcx
        0x4d, 0x8b, 0x10, // mov r10, [r8]
        0x4c, 0x89, 0x10, // mov [rax], r10
        0x4c, 0x89, 0x48, 0x08, // mov [rax+8], r9
        0x4d, 0x89, 0x08, // mov [r8], r9
        0xc3, // ret
    ];
    let seed = 17_u64;
    let file = Fixture::x64()
        .section(Section::text(code.to_vec()))
        .section(Section::data(seed.to_le_bytes().to_vec()))
        .build();
    let pe = PeProcess::from_bytes("embedding-smoke.dll", &file)?;
    let mut exec = FunctionExecutor::new(&pe)?;
    let call = |exec: &mut FunctionExecutor<'_>, text: &[u16], marker: u64| -> anyhow::Result<()> {
        let len = i32::try_from(text.len())?;
        let args = vec![
            ArgumentType::FString(FString {
                data: Some(text.to_vec()),
                num: len,
                max: len,
            }),
            ArgumentType::Pointer(pe.base() + u64::from(DATA_RVA)),
            ArgumentType::Integer(marker),
        ];
        exec.execute_function_with_return(
            pe.base() + u64::from(TEXT_RVA),
            args,
            ReturnKind::ViaHiddenPointer { size: 16 },
        )
    };
    let aggregate = |a: u64, b: u64| [a.to_le_bytes(), b.to_le_bytes()].concat();

    call(&mut exec, &[65, 66], 91)?;
    assert_eq!(exec.return_slot(), Some(exec.get_return_value()));
    assert_eq!(exec.read_return_struct()?, aggregate(seed, 91));
    // A read-back policy refusal is not an execution failure or an implicit reset.
    let err = exec.read_fstring_outputs_bounded(1).unwrap_err();
    assert!(err.to_string().contains("limit"), "{err:#}");
    assert_eq!(exec.read_return_struct()?, aggregate(seed, 91));

    exec.reset_for_reuse()?;
    // Check BEFORE making another call: a new frame could reuse the same address.
    assert!(exec.read_fstring_outputs_bounded(0)?.is_empty());
    let stale = exec.read_return_struct();
    assert!(
        exec.return_slot().is_none() && stale.is_err(),
        "reset still exposes the old aggregate: slot={:?}, readback={stale:?}",
        exec.return_slot()
    );

    call(&mut exec, &[90], 43)?;
    // The callee saw the image's original marker, not the first call's 91.
    assert_eq!(exec.read_return_struct()?, aggregate(seed, 43));
    let strings = exec.read_fstring_outputs_bounded(1)?;
    let [s] = strings.as_slice() else {
        panic!("expected only the second call's output")
    };
    assert_eq!(s.data.as_deref(), Some(&[90][..]));
    Ok(())
}

fn readback_pe64_string() -> rdex::ArgumentType {
    rdex::ArgumentType::FString(rdex::FString {
        data: Some(vec![65]),
        num: 1,
        max: 1,
    })
}

#[test]
fn readback_failed_win64_call_does_not_publish_partial_outputs() -> anyhow::Result<()> {
    use rdex::{Abi, ReturnKind};
    use remu64::{EmulatorError, Register};
    // First leaf returns an aggregate. The second writes a diagnostic byte
    // to its hidden block and then attempts integer division by zero.
    let good = [0xc6, 0x01, 0x41, 0x48, 0x89, 0xc8, 0xc3]; // mov byte [rcx],41; mov rax,rcx; ret
    let bad = [0xc6, 0x01, 0x42, 0x31, 0xd2, 0xf7, 0xf2]; // mov byte [rcx],42; xor edx,edx; div edx
    let pe = PeProcess::from_bytes(
        "readback.dll",
        &Fixture::x64()
            .section(Section::text([good, bad].concat()))
            .build(),
    )?;
    let start = pe.base() + u64::from(TEXT_RVA);
    let kind = ReturnKind::ViaHiddenPointer { size: 16 };
    let mut e = FunctionExecutor::new(&pe)?;
    e.execute_function_with_return(start, vec![readback_pe64_string()], kind)?;
    let original = e.read_return_struct()?;
    assert_eq!(original[0], 0x41);
    assert_eq!(e.read_fstring_outputs_bounded(1)?[0].data, Some(vec![65]));
    // Wrong-width entry is refused before marshalling; the completed frame is intact.
    assert!(
        e.execute_win32_function(start, Abi::Cdecl32, vec![], kind)
            .is_err()
    );
    assert_eq!(e.read_return_struct()?, original);
    e.reset_call_stack();
    let err = e
        .execute_function_with_return(
            start + good.len() as u64,
            vec![readback_pe64_string()],
            kind,
        )
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<EmulatorError>(),
            Some(EmulatorError::DivisionByZero)
        ),
        "{err:#}"
    );
    let mut byte = [0];
    e.vm_context
        .engine
        .memory
        .read(e.vm_context.engine.reg_read(Register::RCX), &mut byte)?;
    assert_eq!(
        byte,
        [0x42],
        "the failed frame must remain available to diagnostics"
    );
    let slot = e.return_slot();
    let aggregate = e.read_return_struct();
    let strings = e.read_fstring_outputs_bounded(1)?;
    assert!(
        slot.is_none()
            && aggregate.is_err()
            && strings.is_empty()
            && e.read_fstring_outputs()?.is_empty(),
        "failed call published slot={slot:?}, aggregate={aggregate:?}, strings={}",
        strings.len()
    );
    e.reset_call_stack();
    e.execute_function_with_return(start, vec![readback_pe64_string()], kind)?;
    assert_eq!(e.read_return_struct()?, original);
    assert_eq!(e.read_fstring_outputs_bounded(1)?[0].data, Some(vec![65]));
    Ok(())
}

fn check_failed_win32_readback(
    abi: rdex::Abi,
    args: Vec<rdex::Win32Argument>,
) -> anyhow::Result<()> {
    use rdex::{Abi, ReturnKind};
    let pe = PeProcess::from_bytes(
        "readback32.dll",
        &Fixture::x86()
            .section(Section::text(
                vec![0x8b, 0x44, 0x24, 0x04, 0xc6, 0x00, 0x31, 0xc3], // eax=[esp+4]; byte [eax]=31; ret
            ))
            .build(),
    )?;
    let start = pe.base() + u64::from(TEXT_RVA);
    let mut e = FunctionExecutor::new(&pe)?;
    let kind = ReturnKind::ViaHiddenPointer { size: 12 };
    e.execute_win32_function(start, Abi::Cdecl32, vec![], kind)?;
    assert_eq!(e.read_return_struct()?[0], 0x31);
    e.reset_call_stack();
    // Plain RET is wrong for stdcall with a hidden stack argument. For
    // thiscall setup refuses a floating 'this' after allocating the block.
    let error = e
        .execute_win32_function(start, abi, args, kind)
        .unwrap_err();
    assert!(
        error.to_string().contains(if abi == Abi::Stdcall32 {
            "ESP"
        } else {
            "__thiscall"
        }),
        "{error:#}"
    );
    assert!(
        e.return_slot().is_none() && e.read_return_struct().is_err(),
        "{abi:?} error published slot={:?} readback={:?}",
        e.return_slot(),
        e.read_return_struct()
    );
    Ok(())
}

#[test]
fn readback_win32_stack_discipline_failure_has_no_aggregate() -> anyhow::Result<()> {
    check_failed_win32_readback(rdex::Abi::Stdcall32, vec![])
}

#[test]
fn readback_win32_marshalling_failure_has_no_previous_aggregate() -> anyhow::Result<()> {
    check_failed_win32_readback(rdex::Abi::Thiscall32, vec![rdex::Win32Argument::Float(1.0)])
}

#[test]
fn incomplete_install_refuses_before_clearing_published_frame_outputs() -> anyhow::Result<()> {
    use rdex::{Budget, IncompleteEnvironmentInstall, ReturnKind};
    let pe = PeProcess::from_bytes(
        "staged-output.dll",
        &Fixture::x64()
            .section(Section::text(vec![
                0xc6, 0x01, 0x41, 0x48, 0x89, 0xc8,
                0xc3, // mov byte [rcx],41; mov rax,rcx; ret
            ]))
            .build(),
    )?;
    let start = pe.base() + u64::from(TEXT_RVA);
    let mut exec = FunctionExecutor::new(&pe)?;
    // Configured by the caller, but installation has never been attempted.
    exec.environment = Some(rdex::winapi::WindowsEnvironment::from_process(&pe)?);
    let kind = ReturnKind::ViaHiddenPointer { size: 16 };
    exec.execute_function_with_return(start, vec![readback_pe64_string()], kind)?;
    let slot = exec.return_slot().unwrap();
    let result = exec.read_return_struct()?;
    assert_eq!(result[0], 0x41);
    let strings = exec.read_fstring_outputs_bounded(1)?;
    assert_eq!(strings.len(), 1);
    assert_eq!(strings[0].data.as_deref(), Some(&[65][..]));
    exec.set_budget(Budget {
        host_bytes: Some(exec.budget_spent()?.host_bytes),
        ..Default::default()
    })?;
    assert!(exec.install_windows_environment().is_err());
    exec.clear_budget()?;
    let refused = exec.execute_function(start, vec![]).unwrap_err();
    assert!(refused.is::<IncompleteEnvironmentInstall>());
    assert_eq!(exec.return_slot(), Some(slot));
    assert_eq!(exec.read_return_struct()?, result);
    let strings = exec.read_fstring_outputs_bounded(1)?;
    assert_eq!(strings.len(), 1);
    assert_eq!(strings[0].data.as_deref(), Some(&[65][..]));
    exec.reset_for_reuse()?;
    assert!(exec.environment.is_none());
    assert!(exec.return_slot().is_none());
    exec.execute_function_with_return(start, vec![readback_pe64_string()], kind)?;
    assert_eq!(exec.read_return_struct()?[0], 0x41);
    Ok(())
}
