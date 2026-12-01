//! Reading a PE's import directory, and binding it to the emulated Windows
//! layer's trampolines.
//!
//! # The two things this file is really for
//!
//! **The unshimmed import is the common case.** 86 shims cover 36.6% of sampled
//! entry points with a median gap of one call, so most imports of a real binary
//! have no handler behind them. The rule is that they get a trampoline anyway —
//! a real, non-null, callable address — so the load succeeds and the failure
//! arrives at the call site naming the API. Most of the cases below are about
//! that path rather than the shimmed one.
//!
//! **The width is X6's silent wrongness.** A binder written for PE32+ writes an
//! 8-byte address into a 4-byte slot and overwrites the next import, so the
//! guest calls the wrong API with the right arguments. Both halves are gated
//! here: the *read*, by parsing the same import directory at both widths and
//! requiring the same names out of 4-byte and 8-byte thunks; and the *store*,
//! by binding a real PE32 process and reading its neighbour's slot back. Since
//! X6 the store half runs against an actual 32-bit `PeProcess` whose
//! trampolines come from the sub-4-GiB band, so it checks the placement as well
//! as the narrowing.

mod pe_fixture;

use pe_fixture::*;
use rdex::pe_imports::{ImportName, ThunkWidth, read_pe_imports};
use rdex::{AddressSpaceLayout, FunctionExecutor, PeImage, PeProcess, ProcessArchitecture};
use remu64::memory::MemoryTrait as _;

/// An import this environment implements, one it does not, and one by ordinal —
/// the three cases the binder has to tell apart.
fn three_kinds() -> Vec<Library> {
    vec![
        Library::new(
            "KERNEL32.dll",
            &[
                Wanted::Name("GetCurrentThreadId"),
                Wanted::Name("SomeApiNobodyHasWritten"),
            ],
        ),
        Library::new("WS2_32.dll", &[Wanted::Ordinal(115)]),
    ]
}

/// A minimal image that imports the three kinds and does nothing else.
fn image_importing_three_kinds(width: u32) -> (Vec<u8>, ImportBlob) {
    let blob = build_import_blob(RDATA_RVA, width, &three_kinds());
    let fixture = if width == 8 {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = fixture
        .section(Section::text(code.finish()))
        .imports(&blob)
        .build();
    (file, blob)
}

// ---------------------------------------------------------------------------
// Reading, at both widths
// ---------------------------------------------------------------------------

#[test]
fn every_import_is_read_with_its_library_its_name_and_its_slot() {
    let (file, blob) = image_importing_three_kinds(8);
    let image = PeImage::load(&file).expect("this image is well formed");
    let imports = read_pe_imports(&image).expect("this image's import directory is well formed");

    assert_eq!(imports.len(), 3, "two named imports and one by ordinal");

    assert_eq!(imports[0].library, "KERNEL32.dll");
    assert_eq!(
        imports[0].name,
        ImportName::Named("GetCurrentThreadId".to_string())
    );
    assert_eq!(imports[0].iat_rva, blob.slot_of("GetCurrentThreadId"));

    assert_eq!(
        imports[1].name,
        ImportName::Named("SomeApiNobodyHasWritten".to_string())
    );
    assert_eq!(imports[1].iat_rva, blob.slot_of("SomeApiNobodyHasWritten"));

    assert_eq!(imports[2].library, "WS2_32.dll");
    assert_eq!(imports[2].name, ImportName::Ordinal(115));
    assert_eq!(
        imports[2].iat_rva,
        blob.ordinal_slot_of("WS2_32.dll", 115),
        "an ordinal import owns an IAT slot exactly like a named one; it is only the name that \
         is missing"
    );
}

/// The X6 width bullet, on the reading side.
///
/// The same three imports at both widths must produce the same *answers* —
/// names, ordinals, order — while the slots move from an 8-byte stride to a
/// 4-byte one. A reader that used the 64-bit stride on a 32-bit table would run
/// off the end of the first library's thunk list into the second's; a reader
/// that used the 64-bit ordinal flag would see `WS2_32#115` as a name at RVA
/// `0x8000_0073`, which resolves nowhere and would be reported as a malformed
/// image rather than as an ordinal.
#[test]
fn a_pe32_image_reads_the_same_imports_through_four_byte_thunks() {
    let (file32, blob32) = image_importing_three_kinds(4);
    let image32 = PeImage::load(&file32).expect("this PE32 image is well formed");
    assert!(!image32.is_64_bit());
    assert_eq!(ThunkWidth::of(&image32), ThunkWidth::Bits32);

    let (file64, _) = image_importing_three_kinds(8);
    let image64 = PeImage::load(&file64).expect("this PE32+ image is well formed");

    let at32 = read_pe_imports(&image32).expect("the PE32 import directory is well formed");
    let at64 = read_pe_imports(&image64).expect("the PE32+ import directory is well formed");

    let names = |imports: &[rdex::PeImport]| {
        imports
            .iter()
            .map(|import| (import.library.clone(), import.name.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(&at32),
        names(&at64),
        "the two widths must agree about what is imported, including that WS2_32#115 is an \
         ordinal and not a name — the ordinal flag is bit 31 at 32-bit and bit 63 at 64-bit"
    );

    // The stride is the other half. Two imports from one library are one thunk
    // apart, and that thunk is four bytes wide here and eight there.
    assert_eq!(
        at32[1].iat_rva - at32[0].iat_rva,
        4,
        "a PE32 IAT slot is four bytes; writing eight into one would overwrite the next import"
    );
    assert_eq!(at64[1].iat_rva - at64[0].iat_rva, 8);
    assert_eq!(at32[0].iat_rva, blob32.slot_of("GetCurrentThreadId"));
}

/// An image with no import directory imports nothing, which is legal and is not
/// an error. The caller that wanted imports notices it got none.
#[test]
fn an_image_with_no_import_directory_reads_as_no_imports() {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64().section(Section::text(code.finish())).build();
    let image = PeImage::load(&file).unwrap();
    assert!(read_pe_imports(&image).unwrap().is_empty());
}

/// The names come out of `OriginalFirstThunk` when there is one. An image that
/// has only `FirstThunk` — several linkers, and every hand-built image — must
/// read the same, because otherwise the fallback is untested code on a common
/// shape.
#[test]
fn an_image_with_only_a_first_thunk_reads_its_names_out_of_it() {
    let blob = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetCurrentThreadId")],
        )],
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .imports(&blob.without_lookup_tables())
        .build();

    let image = PeImage::load(&file).unwrap();
    let imports = read_pe_imports(&image).expect("a null OriginalFirstThunk is not malformed");
    assert_eq!(imports.len(), 1);
    assert_eq!(
        imports[0].name,
        ImportName::Named("GetCurrentThreadId".to_string())
    );
}

// ---------------------------------------------------------------------------
// Binding
// ---------------------------------------------------------------------------

/// Read one IAT slot back out of the guest's address space, which is where a
/// call through it would read it from.
fn slot_value(executor: &FunctionExecutor<'_>, address: u64) -> u64 {
    executor
        .vm_context
        .engine
        .memory
        .read_u64(address)
        .expect("the IAT slot is mapped")
}

#[test]
fn every_import_gets_a_trampoline_including_the_ones_with_no_shim() {
    let (file, _) = image_importing_three_kinds(8);
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.install_windows_environment().unwrap();

    let binding = executor
        .bind_pe_imports(process.image())
        .expect("binding must succeed even though two of the three have no handler");

    assert_eq!(binding.len(), 3);
    for entry in binding.entries() {
        assert_ne!(
            entry.trampoline, 0,
            "`{}` got a null slot; a guest that checks for null would take its error path and \
             produce a confidently wrong answer whose cause appears nowhere",
            entry.name
        );
    }

    assert_eq!(
        binding.unimplemented_names(),
        vec!["SomeApiNobodyHasWritten", "WS2_32.dll#115"],
        "the two with no handler must be reported as such — this is the list a run may still \
         die on, one name at a time"
    );

    let implemented: Vec<&str> = binding
        .entries()
        .iter()
        .filter(|entry| entry.implemented)
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(implemented, vec!["GetCurrentThreadId"]);
}

/// The bound value is in the **import address table**, and the import lookup
/// table is left as the file wrote it.
///
/// Writing to the wrong one is invisible in every check that only asks "is the
/// slot non-null" — both tables start out non-null and identical. The
/// distinguishing fact is that after binding they must *disagree*.
#[test]
fn binding_writes_the_import_address_table_and_leaves_the_lookup_table_alone() {
    let (file, blob) = image_importing_three_kinds(8);
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let base = process.base();
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.install_windows_environment().unwrap();
    let binding = executor.bind_pe_imports(process.image()).unwrap();

    for entry in binding.entries() {
        assert_eq!(
            entry.iat_address,
            base + u64::from(entry.import.iat_rva),
            "the slot address is the image base plus the IAT RVA"
        );
        assert_eq!(
            slot_value(&executor, entry.iat_address),
            entry.trampoline,
            "`{}`'s IAT slot must hold its trampoline",
            entry.name
        );
    }

    // The lookup table is the descriptors' `OriginalFirstThunk`, which the
    // fixture placed immediately after the descriptor array. Its first entry
    // still holds the hint/name RVA the file wrote, unchanged.
    let lookup = slot_value(&executor, base + u64::from(blob.lookup_table_rva()));
    assert!(
        lookup < u64::from(SIZE_OF_IMAGE),
        "the import lookup table must still hold a hint/name RVA — a number inside this \
         {SIZE_OF_IMAGE:#x}-byte image — rather than a trampoline address, but it holds \
         {lookup:#x}"
    );
    assert_ne!(
        lookup,
        binding.trampoline_of("GetCurrentThreadId").unwrap(),
        "binding must not write the lookup table — the names are read from it"
    );
}

/// The IAT lives in `.rdata`, which the section table maps read-only. The
/// binder writes it anyway, the way the Windows loader does, and a
/// permission-respecting write would fail on every ordinary image.
#[test]
fn the_import_address_table_is_written_even_though_its_section_is_read_only() {
    let (file, _) = image_importing_three_kinds(8);
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let base = process.base();
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.install_windows_environment().unwrap();

    let permission = executor
        .vm_context
        .engine
        .memory
        .permissions(base + u64::from(RDATA_RVA))
        .unwrap();
    assert!(
        !permission.contains(remu64::Permission::WRITE),
        "this fixture's .rdata must be read-only, or the case proves nothing"
    );

    executor
        .bind_pe_imports(process.image())
        .expect("binding writes through write_code, which does not consult page rights");
}

/// Binding twice is binding once. A guest that resolves an import repeatedly
/// sees a stable pointer on Windows, and a caller that re-binds must not
/// consume a second slot per import.
#[test]
fn binding_is_idempotent() {
    let (file, _) = image_importing_three_kinds(8);
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.install_windows_environment().unwrap();

    let first = executor.bind_pe_imports(process.image()).unwrap();
    let second = executor.bind_pe_imports(process.image()).unwrap();

    let addresses = |binding: &rdex::ImportBinding| {
        binding
            .entries()
            .iter()
            .map(|entry| (entry.name.clone(), entry.trampoline))
            .collect::<Vec<_>>()
    };
    assert_eq!(addresses(&first), addresses(&second));
}

/// There are no trampoline addresses before the environment is installed,
/// because the region's base is chosen by probing the guest address space at
/// install time. The refusal has to say so rather than binding zeroes.
#[test]
fn binding_before_the_environment_exists_is_refused_naming_the_call_that_is_missing() {
    let (file, _) = image_importing_three_kinds(8);
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let mut executor = FunctionExecutor::new(&process).unwrap();

    let error = executor
        .bind_pe_imports(process.image())
        .expect_err("there is nothing to bind to yet")
        .to_string();
    assert!(
        error.contains("install_windows_environment"),
        "the refusal must name what has to happen first, but said: {error}"
    );
}

/// **X6's trampoline bullet, end to end.** A PE32 image bound in a 32-bit
/// process gets trampoline addresses that fit its four-byte slots — because the
/// band they come from is below 4 GiB, not because the store truncated them.
///
/// The two halves are checked separately on purpose: that every slot holds four
/// bytes and the fifth is untouched (the *store*), and that every trampoline is
/// inside the layout's own 32-bit band (the *placement*). A binder could get the
/// first right and the second wrong by narrowing an address it should have
/// refused, and that is the bug the bullet is about.
#[test]
fn a_pe32_image_binds_to_trampolines_that_fit_its_four_byte_slots() {
    let (file, blob) = image_importing_three_kinds(4);
    let process = PeProcess::from_bytes("thirty-two.dll", &file)
        .expect("a PE32 image is loaded rather than refused, as of X6");
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.install_windows_environment().unwrap();
    let binding = executor
        .bind_pe_imports(process.image())
        .expect("a 32-bit image binds against a 32-bit layout");

    let band = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86)
        .unwrap()
        .trampolines();
    assert_eq!(binding.len(), 3, "three imports, three slots");
    for entry in binding.entries() {
        assert!(
            entry.trampoline >= band.base && entry.trampoline < band.end(),
            "`{}` was bound to {:#x}, outside the 32-bit trampoline band {:#x}..{:#x}",
            entry.name,
            entry.trampoline,
            band.base,
            band.end()
        );
        assert!(
            u32::try_from(entry.trampoline).is_ok(),
            "`{}` was bound to {:#x}, which a 4-byte IAT slot cannot hold",
            entry.name,
            entry.trampoline
        );
    }

    // The store, read back at the guest's width. The fifth byte of each slot
    // belongs to the *next* import, so an 8-byte store would show up as the
    // next slot holding the high half of its neighbour's address instead of its
    // own trampoline.
    let memory = &executor.vm_context.engine.memory;
    for name in ["GetCurrentThreadId", "SomeApiNobodyHasWritten"] {
        let slot = binding
            .iat_address_of(name)
            .unwrap_or_else(|| panic!("`{name}` was not bound"));
        assert_eq!(
            u64::from(memory.read_u32(slot).unwrap()),
            binding.trampoline_of(name).unwrap(),
            "`{name}`'s slot must hold its own trampoline in four bytes"
        );
    }
    let first = blob.slot_of("GetCurrentThreadId");
    let second = blob.slot_of("SomeApiNobodyHasWritten");
    assert_eq!(
        second - first,
        4,
        "this fixture's slots must be adjacent for the spill check below to mean anything"
    );
    assert_eq!(
        u64::from(memory.read_u32(process.base() + u64::from(second)).unwrap()),
        binding.trampoline_of("SomeApiNobodyHasWritten").unwrap(),
        "the second slot must hold its own trampoline; an eight-byte store into the first would \
         have left the high half of that address here"
    );
}

/// Binding across widths is refused naming both, rather than half-working.
///
/// This used to be "a PE32 image is refused because the executor is 64-bit".
/// The refusal it became is stronger: what matters is that the image and the
/// *guest* agree, because the trampolines come from the guest's layout. A PE32+
/// image bound into a 32-bit guest is the direction nothing else catches —
/// every address fits, so `ThunkWidth::encode` is happy, and the guest reads
/// 8-byte slots it will call through 4 bytes at a time.
#[test]
fn binding_an_image_of_the_other_width_is_refused_naming_both() {
    let (file32, _) = image_importing_three_kinds(4);
    let (file64, _) = image_importing_three_kinds(8);

    // A 64-bit guest, handed a 32-bit image.
    let process64 = PeProcess::from_bytes("sixty-four.dll", &file64).unwrap();
    let mut executor = FunctionExecutor::new(&process64).unwrap();
    executor.install_windows_environment().unwrap();
    let error = executor
        .bind_pe_imports(&PeImage::load(&file32).unwrap())
        .expect_err("a 32-bit image cannot be bound against a 64-bit layout")
        .to_string();
    assert!(
        error.contains("X86") && error.contains("X64"),
        "the refusal must name both sides, but said: {error}"
    );

    // And the direction that nothing downstream would have caught.
    let process32 = PeProcess::from_bytes("thirty-two.dll", &file32).unwrap();
    let mut executor = FunctionExecutor::new(&process32).unwrap();
    executor.install_windows_environment().unwrap();
    let error = executor
        .bind_pe_imports(&PeImage::load(&file64).unwrap())
        .expect_err("a 64-bit image cannot be bound against a 32-bit layout")
        .to_string();
    assert!(
        error.contains("X86") && error.contains("X64"),
        "the refusal must name both sides, but said: {error}"
    );
}

// ---------------------------------------------------------------------------
// The other two directories Windows walks by RVA: a zero-size import
// directory, and the delay-load table
// ---------------------------------------------------------------------------

/// Windows never reads the import directory's *size*: it walks descriptors
/// from the RVA to the null terminator. An image that declares a zero size
/// with a live RVA imports everything it lists, and until
/// `PeImage::data_directory_rva` it read here as importing nothing — a
/// narrowing the module header used to document rather than fix.
#[test]
fn an_import_directory_with_zero_size_is_still_walked_by_rva() {
    let blob = build_import_blob(RDATA_RVA, 8, &three_kinds());
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .imports_with_zero_size(&blob)
        .build();
    let image = PeImage::load(&file).expect("a zero-size directory is a legal header");
    let imports = read_pe_imports(&image).unwrap();
    assert_eq!(
        imports
            .iter()
            .map(|import| (import.library.as_str(), import.name.clone()))
            .collect::<Vec<_>>(),
        vec![
            (
                "KERNEL32.dll",
                ImportName::Named("GetCurrentThreadId".into())
            ),
            (
                "KERNEL32.dll",
                ImportName::Named("SomeApiNobodyHasWritten".into())
            ),
            ("WS2_32.dll", ImportName::Ordinal(115)),
        ]
    );
}

// ---------------------------------------------------------------------------
// The slots against IMAGE_DIRECTORY_ENTRY_IAT
// ---------------------------------------------------------------------------

/// An image that declares directory 12 over exactly the range its import
/// address tables occupy — what a linker emits — reads every import, and the
/// slots are the ones inside that range.
///
/// Every other fixture in this file declares no IAT directory at all, and
/// those tests are the pin on the other half of the rule: an image without
/// the directory is walked without the check.
#[test]
fn every_slot_inside_a_declared_iat_directory_is_read() {
    let blob = build_import_blob(RDATA_RVA, 8, &three_kinds());
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .imports(&blob)
        .directory(DIRECTORY_IAT, blob.iat_rva, blob.iat_size)
        .build();
    let image = PeImage::load(&file).expect("this image is well formed");
    assert_eq!(
        image.data_directory(DIRECTORY_IAT),
        Some((blob.iat_rva, blob.iat_size)),
        "the fixture declares the IAT directory over its address tables"
    );
    let imports = read_pe_imports(&image).expect("every slot lies inside the declared IAT");
    assert_eq!(imports.len(), 3);
    for import in &imports {
        assert!(
            import.iat_rva >= blob.iat_rva && import.iat_rva + 8 <= blob.iat_rva + blob.iat_size,
            "{import:?} is outside {:#x}..{:#x}",
            blob.iat_rva,
            blob.iat_rva + blob.iat_size
        );
    }
}

/// The same image with directory 12 declared over the first library's table
/// only: the second library's slot falls outside it, and the reader refuses
/// the image naming the import, the slot and the directory's range rather
/// than handing back a slot the linker never declared.
///
/// Red on the reader without the check (injected 2026-09-18): it read all
/// three imports, WS2_32's at RVA `0x207c`, and the `expect_err` below was
/// the failure.
#[test]
fn a_slot_outside_the_declared_iat_directory_is_refused_naming_it() {
    let blob = build_import_blob(RDATA_RVA, 8, &three_kinds());
    // KERNEL32's table: two slots and a terminator, 24 bytes. WS2_32's table
    // follows it and is what the narrowed directory leaves out.
    let narrowed = 3 * 8;
    assert!(
        narrowed < blob.iat_size,
        "the fixture has a second table to leave out"
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .imports(&blob)
        .directory(DIRECTORY_IAT, blob.iat_rva, narrowed)
        .build();
    let image = PeImage::load(&file).expect("this image is well formed");
    let error = read_pe_imports(&image)
        .expect_err("WS2_32's slot lies outside the declared IAT directory")
        .to_string();
    let slot = blob.ordinal_slot_of("WS2_32.dll", 115);
    for needle in [
        format!("{slot:#x}"),
        format!("{:#x}..{:#x}", blob.iat_rva, blob.iat_rva + narrowed),
        "WS2_32.dll#115".to_string(),
        "IMAGE_DIRECTORY_ENTRY_IAT".to_string(),
    ] {
        assert!(
            error.contains(&needle),
            "the refusal must name `{needle}`, but said: {error}"
        );
    }
}

/// An IAT directory with an RVA and a **zero size** is absent, not present
/// and empty: the slots are not checked and every import is still read.
/// That is Windows' reading — the loader uses this directory only to decide
/// which pages to unprotect while snapping, and a zero size names no pages
/// — and it rests on `PeImage::data_directory`'s rule that both fields must
/// be non-zero, which `data_directory_rva` (what the import walk itself uses
/// for directory 1) does not have. Red with the reader taking the RVA alone
/// and a zero size as an empty range (injected 2026-09-18): every slot fell
/// outside `0x2064..0x2064` and the first import was refused.
#[test]
fn an_iat_directory_with_zero_size_is_absent_and_the_slots_are_not_checked() {
    let blob = build_import_blob(RDATA_RVA, 8, &three_kinds());
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .imports(&blob)
        .directory(DIRECTORY_IAT, blob.iat_rva, 0)
        .build();
    let image = PeImage::load(&file).expect("an RVA with a zero size is a legal header");
    assert_eq!(
        image.data_directory_rva(DIRECTORY_IAT),
        Some(blob.iat_rva),
        "the RVA is there to be misread"
    );
    assert_eq!(
        image.data_directory(DIRECTORY_IAT),
        None,
        "and the size rule hides it, which is the rule the check rests on"
    );
    let imports = read_pe_imports(&image).expect("a zero-size IAT directory is absent: no check");
    assert_eq!(imports.len(), 3);
}

/// The delay-load walk is **not** held to directory 12. A linker declares the
/// IAT directory over the ordinary import address table only and puts the
/// delay-load IAT in its own section (`.didat`), so an image whose delay
/// slots lie outside the directory — every real one — must still read its
/// delay imports, and the ordinary reader must still read the ordinary ones.
#[test]
fn delay_load_slots_outside_the_iat_directory_are_not_refused() {
    let regular = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetCurrentThreadId")],
        )],
    );
    let delay = build_delay_import_blob(DATA_RVA, 8, &three_kinds());
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .imports(&regular)
        .delay_imports(&delay)
        .directory(DIRECTORY_IAT, regular.iat_rva, regular.iat_size)
        .build();
    let image = PeImage::load(&file).unwrap();
    let ordinary = read_pe_imports(&image).expect("the ordinary slots are inside the directory");
    assert_eq!(ordinary.len(), 1);
    let delayed =
        rdex::read_pe_delay_imports(&image).expect("delay-load slots are not held to directory 12");
    assert_eq!(delayed.len(), 3);
    for import in &delayed {
        assert!(
            import.iat_rva >= regular.iat_rva + regular.iat_size,
            "{import:?} should lie outside the ordinary IAT directory for this test to mean anything"
        );
    }
}

/// A delay-load image that also has an ordinary import directory, so the two
/// readers can be shown to keep to their own tables.
fn image_with_delay_imports(width: u32) -> (Vec<u8>, ImportBlob, ImportBlob) {
    let regular = build_import_blob(
        RDATA_RVA,
        width,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetCurrentThreadId")],
        )],
    );
    let delay = build_delay_import_blob(DATA_RVA, width, &three_kinds());
    let fixture = if width == 8 {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = fixture
        .section(Section::text(code.finish()))
        .imports(&regular)
        .delay_imports(&delay)
        .build();
    (file, regular, delay)
}

#[test]
fn every_delay_import_is_read_with_its_library_its_name_and_its_slot() {
    let (file, _, delay) = image_with_delay_imports(8);
    let image = PeImage::load(&file).unwrap();
    let imports = rdex::read_pe_delay_imports(&image).unwrap();

    assert_eq!(
        imports.len(),
        3,
        "two named delay imports and one by ordinal"
    );
    assert_eq!(imports[0].library, "KERNEL32.dll");
    assert_eq!(
        imports[0].name,
        ImportName::Named("GetCurrentThreadId".to_string())
    );
    assert_eq!(imports[0].iat_rva, delay.slot_of("GetCurrentThreadId"));
    assert_eq!(imports[1].iat_rva, delay.slot_of("SomeApiNobodyHasWritten"));
    assert_eq!(imports[2].library, "WS2_32.dll");
    assert_eq!(imports[2].name, ImportName::Ordinal(115));
    assert_eq!(imports[2].iat_rva, delay.ordinal_slot_of("WS2_32.dll", 115));

    // Each reader keeps to its own directory: the ordinary one does not see
    // the delay table and the delay one does not see the ordinary table.
    let regular = read_pe_imports(&image).unwrap();
    assert_eq!(regular.len(), 1);
    assert!(
        regular[0].iat_rva < DATA_RVA && imports.iter().all(|import| import.iat_rva >= DATA_RVA),
        "the two tables are in different sections and each reader must report only its own"
    );
}

/// The delay-load thunk width follows the image, exactly as the ordinary one
/// does: the same three names out of 4-byte thunks with a 4-byte ordinal flag.
#[test]
fn a_pe32_image_reads_the_same_delay_imports_through_four_byte_thunks() {
    let (file, _, delay) = image_with_delay_imports(4);
    let image = PeImage::load(&file).unwrap();
    assert_eq!(ThunkWidth::of(&image), ThunkWidth::Bits32);
    let imports = rdex::read_pe_delay_imports(&image).unwrap();
    assert_eq!(
        imports
            .iter()
            .map(|import| (import.name.clone(), import.iat_rva))
            .collect::<Vec<_>>(),
        vec![
            (
                ImportName::Named("GetCurrentThreadId".into()),
                delay.slot_of("GetCurrentThreadId")
            ),
            (
                ImportName::Named("SomeApiNobodyHasWritten".into()),
                delay.slot_of("SomeApiNobodyHasWritten")
            ),
            (
                ImportName::Ordinal(115),
                delay.ordinal_slot_of("WS2_32.dll", 115)
            ),
        ]
    );
    assert_eq!(
        imports[1].iat_rva - imports[0].iat_rva,
        4,
        "PE32 delay-load IAT slots are four bytes apart"
    );
}

#[test]
fn an_image_with_no_delay_load_directory_reads_as_no_delay_imports() {
    let (file, _) = image_importing_three_kinds(8);
    let image = PeImage::load(&file).unwrap();
    assert!(rdex::read_pe_delay_imports(&image).unwrap().is_empty());
}

/// Eager delay-load binding writes the delay IAT and nothing else: the
/// ordinary IAT is left for `bind_pe_imports`, and the delay name table keeps
/// the hint/name RVAs the file wrote so the image's own delay helper could
/// still resolve by name if it ran.
#[test]
fn binding_delay_imports_writes_the_delay_iat_and_leaves_the_ordinary_one_alone() {
    let (file, regular, delay) = image_with_delay_imports(8);
    let process = PeProcess::from_bytes("fixture.dll", &file).unwrap();
    let base = process.base();
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.install_windows_environment().unwrap();

    let binding = executor.bind_pe_delay_imports(process.image()).unwrap();
    assert_eq!(binding.len(), 3);
    assert_eq!(
        binding.unimplemented_names(),
        vec!["SomeApiNobodyHasWritten", "WS2_32.dll#115"]
    );
    for entry in binding.entries() {
        assert_ne!(
            entry.trampoline, 0,
            "`{}` got a null delay slot",
            entry.name
        );
        assert_eq!(entry.iat_address, base + u64::from(entry.import.iat_rva));
        assert_eq!(
            slot_value(&executor, entry.iat_address),
            entry.trampoline,
            "`{}`'s delay IAT slot must hold its trampoline",
            entry.name
        );
    }

    // The ordinary IAT still holds the hint/name RVA the file wrote: a number
    // inside the image, not a trampoline.
    let ordinary = slot_value(
        &executor,
        base + u64::from(regular.slot_of("GetCurrentThreadId")),
    );
    assert!(
        ordinary < u64::from(SIZE_OF_IMAGE),
        "the ordinary IAT must be untouched by a delay bind, but its slot holds {ordinary:#x}"
    );

    // And the delay name table — the descriptors' ImportNameTableRVA, which the
    // fixture places right after the descriptor array — is unchanged too.
    let name_table = slot_value(&executor, base + u64::from(delay.rva + 32 * 3));
    assert!(
        name_table < u64::from(SIZE_OF_IMAGE),
        "the delay name table must still hold a hint/name RVA, but holds {name_table:#x}"
    );
}

// ===========================================================================
// Ceilings (wave 6 task 11, GW-1): every descriptor chain and every thunk
// walk is bounded by a named constant, and the refusal names it
// ===========================================================================

/// An image whose import (or delay-import) section is `data` at
/// `RDATA_RVA`, declared in directory `index`.
fn image_with_import_section(data: Vec<u8>, index: usize, directory_size: u32) -> PeImage {
    let size = (RDATA_RVA + data.len() as u32).next_multiple_of(0x1000);
    let file = Fixture::x64()
        .size_of_image(size)
        .section(Section::text(vec![0xC3; 0x10]))
        .section(Section::rdata(data))
        .directory(index, RDATA_RVA, directory_size)
        .build();
    PeImage::load(&file).expect("the fixture loads")
}

#[test]
fn an_import_directory_past_max_import_descriptors_is_refused_by_name() {
    let descriptors = rdex::limits::MAX_IMPORT_DESCRIPTORS as u32 + 1;
    let (data, _) = bulk_import_section(RDATA_RVA, descriptors, 1, 8, |_, _| 0);
    let image = image_with_import_section(data, DIRECTORY_IMPORT, 20 * (descriptors + 1));
    let outcome = read_pe_imports(&image).map(|imports| imports.len());
    let error = format!(
        "{:#}",
        outcome.expect_err("one descriptor past the ceiling is refused")
    );
    assert!(error.contains("MAX_IMPORT_DESCRIPTORS"), "{error}");
}

#[test]
fn an_import_directory_at_max_import_descriptors_is_read_whole() {
    let descriptors = rdex::limits::MAX_IMPORT_DESCRIPTORS as u32;
    let (data, _) = bulk_import_section(RDATA_RVA, descriptors, 1, 8, |_, _| 0);
    let image = image_with_import_section(data, DIRECTORY_IMPORT, 20 * (descriptors + 1));
    assert_eq!(read_pe_imports(&image).unwrap().len(), descriptors as usize);
}

#[test]
fn an_import_directory_past_max_iat_slots_is_refused_by_name() {
    let slots = rdex::limits::MAX_IAT_SLOTS + 1;
    let (data, _) = bulk_import_section(RDATA_RVA, 1, slots, 8, |_, _| 0);
    let image = image_with_import_section(data, DIRECTORY_IMPORT, 40);
    let outcome = read_pe_imports(&image).map(|imports| imports.len());
    let error = format!(
        "{:#}",
        outcome.expect_err("one slot past the ceiling is refused")
    );
    assert!(error.contains("MAX_IAT_SLOTS"), "{error}");
}

#[test]
fn an_import_directory_at_max_iat_slots_is_read_whole() {
    // Two descriptors sharing the budget: the ceiling is on the directory's
    // slots, not on one descriptor's, because it bounds the walk.
    let slots = rdex::limits::MAX_IAT_SLOTS / 2;
    let (data, _) = bulk_import_section(RDATA_RVA, 2, slots, 8, |_, _| 0);
    let image = image_with_import_section(data, DIRECTORY_IMPORT, 60);
    assert_eq!(
        read_pe_imports(&image).unwrap().len(),
        rdex::limits::MAX_IAT_SLOTS as usize
    );
    let (data, _) = bulk_import_section(RDATA_RVA, 2, slots + 1, 8, |_, _| 0);
    let image = image_with_import_section(data, DIRECTORY_IMPORT, 60);
    let error = format!(
        "{:#}",
        read_pe_imports(&image).map(|i| i.len()).unwrap_err()
    );
    assert!(error.contains("MAX_IAT_SLOTS"), "{error}");
}

#[test]
fn a_delay_import_directory_past_max_import_descriptors_is_refused_by_name() {
    let descriptors = rdex::limits::MAX_IMPORT_DESCRIPTORS as u32 + 1;
    let (data, _) = bulk_delay_import_section(RDATA_RVA, descriptors, 1, 8);
    let image = image_with_import_section(data, DIRECTORY_DELAY_IMPORT, 32 * (descriptors + 1));
    let outcome = rdex::read_pe_delay_imports(&image).map(|imports| imports.len());
    let error = format!(
        "{:#}",
        outcome.expect_err("one descriptor past the ceiling is refused")
    );
    assert!(error.contains("MAX_IMPORT_DESCRIPTORS"), "{error}");
}

#[test]
fn a_delay_import_directory_past_max_iat_slots_is_refused_by_name() {
    let slots = rdex::limits::MAX_IAT_SLOTS + 1;
    let (data, _) = bulk_delay_import_section(RDATA_RVA, 1, slots, 8);
    let image = image_with_import_section(data, DIRECTORY_DELAY_IMPORT, 64);
    let outcome = rdex::read_pe_delay_imports(&image).map(|imports| imports.len());
    let error = format!(
        "{:#}",
        outcome.expect_err("one slot past the ceiling is refused")
    );
    assert!(error.contains("MAX_IAT_SLOTS"), "{error}");
}

/// Task R38 fix round 1, review I1: a delay-load table handed in to a
/// `ParsedImage` with the diagnostics its reader gave carries the
/// descriptor the walk left out (`PE0122`) into the function map and the
/// data map, as a context that reads the table itself does. The old door,
/// [`rdex::ParsedImage::with_delay_imports`], carries none (its doc says so).
#[test]
fn a_delay_table_handed_in_with_its_diagnostics_keeps_the_descriptor_left_out() {
    let mut libraries = three_kinds();
    libraries.push(Library::new("r38b.dll", &[Wanted::Name("R38Probe")]));
    let mut delay = build_delay_import_blob(DATA_RVA, 8, &libraries);
    // The middle descriptor names no library: left out, the chain read on.
    delay.bytes[32 + 4..32 + 8].fill(0);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .delay_imports(&delay)
        .build();
    let image = PeImage::load(&file).unwrap();
    let (imports, found) = rdex::read_pe_delay_imports_with_diagnostics(&image).unwrap();
    let skipped = |found: &rdex::diagnostics::Diagnostics| {
        found
            .iter()
            .filter(|e| e.code == "PE0122")
            .map(|e| e.subject.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(skipped(&found), ["delay-load descriptor 1"]);
    assert!(imports.iter().all(|i| i.library != "WS2_32.dll"));

    let handed = rdex::ParsedImage::new(&image)
        .with_delay_imports_and_diagnostics(&imports[..], found.clone());
    let read_itself = rdex::ParsedImage::new(&image);
    for (door, parsed) in [("handed in", &handed), ("read itself", &read_itself)] {
        let map = rdex::FunctionMap::of_parsed(parsed, None);
        assert_eq!(
            skipped(map.diagnostics()),
            ["delay-load descriptor 1"],
            "the function map, {door}"
        );
        let data = rdex::data_map::data_map(
            parsed,
            &rdex::data_map::DataMapInputs::default(),
            &rdex::data_map::DataMapOptions::default(),
        )
        .expect("not cancelled");
        assert_eq!(
            skipped(data.diagnostics()),
            ["delay-load descriptor 1"],
            "the data map, {door}"
        );
    }
    // The old door: the table, and nothing about it.
    let bare = rdex::ParsedImage::new(&image).with_delay_imports(&imports[..]);
    assert!(skipped(rdex::FunctionMap::of_parsed(&bare, None).diagnostics()).is_empty());
}

/// Review of fix round 1, N8: a legacy VA-based delay-load descriptor
/// (`Attributes` without `RVA_BASED`, the VC6 layout) with a name and no
/// IAT is left out (`PE0122`, measured as the `IatNoAttributes` shape), and
/// its name field is a **VA**: the entry says so, and does not read it as
/// an RVA.
#[test]
fn a_va_based_delay_descriptor_left_out_names_its_name_field_a_va() {
    let mut libraries = three_kinds();
    libraries.push(Library::new("r38b.dll", &[Wanted::Name("R38Probe")]));
    let mut delay = build_delay_import_blob(DATA_RVA, 8, &libraries);
    // The middle descriptor: Attributes 0, a 32-bit name VA as a VC6
    // linker writes one, and no IAT.
    delay.bytes[32..36].fill(0);
    delay.bytes[32 + 4..32 + 8].copy_from_slice(&0x4000_3040u32.to_le_bytes());
    delay.bytes[32 + 12..32 + 16].fill(0);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .delay_imports(&delay)
        .build();
    let image = PeImage::load(&file).unwrap();
    let (_, found) = rdex::read_pe_delay_imports_with_diagnostics(&image).unwrap();
    let entry = found
        .iter()
        .find(|e| e.code == "PE0122")
        .expect("the descriptor is left out and named");
    assert!(
        entry.message.contains("a name at VA 0x40003040"),
        "{}",
        entry.message
    );
    assert!(!entry.message.contains("at RVA"), "{}", entry.message);
}

#[test]
fn incomplete_install_keeps_both_import_tables_unchanged_until_retry() -> anyhow::Result<()> {
    use rdex::{Budget, IncompleteEnvironmentInstall};
    let (file, regular, delay) = image_with_delay_imports(8);
    let pe = PeProcess::from_bytes("staged-imports.dll", &file)?;
    let mut exec = FunctionExecutor::new(&pe)?;
    let slots = [
        regular.slot_of("GetCurrentThreadId"),
        delay.slot_of("GetCurrentThreadId"),
        delay.slot_of("SomeApiNobodyHasWritten"),
        delay.ordinal_slot_of("WS2_32.dll", 115),
    ]
    .map(|rva| pe.base() + u64::from(rva));
    let values = |e: &FunctionExecutor<'_>| slots.map(|slot| slot_value(e, slot));
    let original = values(&exec);
    // Let trampoline mapping succeed, but not the following heap mapping.
    let cap = exec.budget_spent()?.host_bytes + exec.vm_context.layout.trampolines().size;
    exec.set_budget(Budget {
        host_bytes: Some(cap),
        ..Default::default()
    })?;
    assert!(exec.install_windows_environment().is_err());
    exec.clear_budget()?;
    assert!(
        exec.bind_pe_imports(pe.image())
            .unwrap_err()
            .is::<IncompleteEnvironmentInstall>()
    );
    assert!(
        exec.bind_pe_delay_imports(pe.image())
            .unwrap_err()
            .is::<IncompleteEnvironmentInstall>()
    );
    assert_eq!(values(&exec), original);
    exec.install_windows_environment()?;
    assert_eq!(exec.bind_pe_imports(pe.image())?.len(), 1);
    assert_eq!(exec.bind_pe_delay_imports(pe.image())?.len(), 3);
    for (after, before) in values(&exec).into_iter().zip(original) {
        assert_ne!(after, before);
    }
    Ok(())
}
