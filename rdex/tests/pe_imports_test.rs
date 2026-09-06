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
//! guest calls the wrong API with the right arguments. `PeProcess` refuses PE32
//! images and will until X6 lands, but `PeImage` reads them today — so the
//! reading half of the width decision is gated here, at 32 bits, now, rather
//! than being discovered when the process layer catches up.

mod pe_fixture;

use pe_fixture::*;
use rdex::pe_imports::{ImportName, ThunkWidth, read_pe_imports};
use rdex::{FunctionExecutor, PeImage, PeProcess};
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

/// A PE32 image handed to a 64-bit executor is refused by name rather than
/// bound with truncated pointers. See the X6 table on `PeProcess`.
#[test]
fn binding_a_pe32_image_is_refused_naming_the_architecture() {
    let (file64, _) = image_importing_three_kinds(8);
    let process = PeProcess::from_bytes("fixture.dll", &file64).unwrap();
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.install_windows_environment().unwrap();

    let (file32, _) = image_importing_three_kinds(4);
    let image32 = PeImage::load(&file32).unwrap();

    let error = executor
        .bind_pe_imports(&image32)
        .expect_err("a 32-bit image cannot be bound to trampolines above 4 GiB")
        .to_string();
    assert!(
        error.contains("X6"),
        "the refusal must point at where 32-bit loading is scheduled, but said: {error}"
    );
}
