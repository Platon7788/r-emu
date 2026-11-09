//! Imports out of a dump: the rebuild readers of `rdex::pe_imports_rebuild`
//! held to fixtures they cannot pass by name-matching, to this host's
//! loader, to a full dump of this process, and to `clmods.dll` from the
//! corpus (wave 6 task 7, VectRE item 14; audit D11).
//!
//! # Four legs
//!
//! 1. **Fixtures** (every host): an exporter image with two names at one
//!    address (rule 3 — a rebuild that matched by name could answer either;
//!    the reader answers the lowest named ordinal and lists the other as an
//!    alias), a run scan with runs of three, four and a joined zero, a
//!    delay-load table with one snapped and one unsnapped slot, and the
//!    builder's bytes read back through `read_pe_imports`.
//! 2. **The host's loader** (Windows x86-64): a fixture DLL that imports
//!    from `kernel32` has its import directory replaced with
//!    `ImportDirectoryBuilder`'s bytes; `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)`
//!    maps it and a full `LoadLibraryW` snaps it — every slot then holds
//!    what `GetProcAddress` answers.
//! 3. **A full dump of this process**: every `System32` module in it has
//!    its import descriptors zeroed in a copy-on-write overlay and its
//!    imports rebuilt from the IAT alone, then found again with the IAT
//!    directory zeroed too — and the rebuilt list equals what the file on
//!    disk declares, entry for entry, *after* following the file's
//!    forwarders and API-set contracts to the end (the loader did that when
//!    it bound the slots). Never by name: the equality is on addresses
//!    first, names second.
//! 4. **The corpus** (`RDEX_PE_CORPUS`): `clmods.dll`, PE32, 12 MiB,
//!    protector sections, whose stub IAT at RVA `0x13c4000` names nine
//!    modules. Its imports are bound by this test through the `SysWOW64`
//!    modules' own exports (forwarders followed, the API set asked), the
//!    directory and the IAT slot are zeroed, and the scan finds the stub IAT
//!    where the file put it.
//!
//! Gate: legs 2–4 read `RDEX_REQUIRE_APISET_ORACLE` (the wave's one
//! variable for this task; `cargo xtask gate` sets it). Leg 4 skips by name
//! without `RDEX_PE_CORPUS`, as `loader_parity_oracle.rs`'s corpus leg
//! does.

mod dump_fixture;
mod host_files;
mod pe_fixture;

use rdex::pe_imports::{ImportName, PeImport};
use rdex::process_trait::ModuleInfo;
use rdex::{
    ImportDirectoryBuilder, PeImage, ThunkWidth, find_iat_candidates, read_pe_delay_imports,
    read_pe_exports_from_memory, read_pe_imports, rebuild_delay_imports_from_memory,
    rebuild_delay_imports_from_memory_typed, rebuild_imports_from_memory,
    rebuild_imports_from_memory_typed, rebuild_imports_from_memory_with_diagnostics,
};
use remu64::memory::{MemoryTrait, OwnedMemory};

use pe_fixture::{
    DATA_RVA, DIRECTORY_IAT, DIRECTORY_IMPORT, Exported, Fixture, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_MEM_READ, Library, RDATA_RVA, RELOC_RVA, Section, Wanted, build_delay_import_blob,
    build_export_blob, build_import_blob,
};

/// The strict-mode variable the host legs read (through
/// `dump_fixture::skip_unless_windows_x64`) — the same one
/// `apiset_host_oracle.rs` reads: one variable for task 7's two files, as
/// `RDEX_REQUIRE_MINIDUMP_ORACLE` gates two.
const STRICT: &str = "RDEX_REQUIRE_APISET_ORACLE";

type Memory = OwnedMemory<{ remu64::DEFAULT_PAGE_SIZE }>;

const EXPORTER_BASE: u64 = 0x0002_0000_0000;
const IMPORTER_BASE: u64 = 0x0003_0000_0000;

/// The exporter: `Alpha` and `Beta` at one address (ordinals 1 and 2),
/// `Gamma` at another, a nameless ordinal 4, and a forwarder.
fn exporter() -> (Vec<u8>, u32, u32) {
    let blob = build_export_blob(
        DATA_RVA,
        "exporter.dll",
        1,
        &[
            (Some("Alpha"), Exported::Rva(0x1000)),
            (Some("Beta"), Exported::Rva(0x1000)),
            (Some("Gamma"), Exported::Rva(0x1010)),
            (None, Exported::Rva(0x1020)),
            (Some("Elsewhere"), Exported::Forward("NOWHERE.Thing")),
        ],
    );
    let file = Fixture::x64()
        .image_base(EXPORTER_BASE)
        .section(Section::text(vec![0xC3; 0x40]))
        .exports(&blob)
        .build();
    (file, 0x1000, 0x1010)
}

fn module(name: &str, image: &PeImage) -> ModuleInfo {
    ModuleInfo {
        name: name.to_string(),
        base_address: image.base(),
        size: image.size_of_image(),
        path: None,
    }
}

fn map(memory: &mut Memory, file: &[u8], base: u64) -> PeImage {
    let image = PeImage::load_at(file, base).expect("the fixture loads");
    image.map_into(memory).expect("the fixture maps");
    image
}

fn slots(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn importer_with_data(data: Vec<u8>) -> Vec<u8> {
    importer_with_data_at(data, IMPORTER_BASE)
}

fn importer_with_data_at(data: Vec<u8>, base: u64) -> Vec<u8> {
    Fixture::x64()
        .image_base(base)
        .section(Section::text(vec![0xC3; 0x40]))
        .section(Section::data(data))
        .directory(DIRECTORY_IAT, DATA_RVA, 0)
        .build()
}

// ===========================================================================
// 1. Fixtures
// ===========================================================================

/// The rule-3 fixture: `Alpha` and `Beta` share an address, and the slot
/// resolves to the export *at that address* — the lowest named ordinal,
/// the other listed as an alias — while a slot into the module with no
/// export there and a slot into no module are reported, never dropped.
#[test]
fn a_slot_is_matched_by_address_and_two_names_at_one_address_are_both_reported() {
    let (exporter_file, alpha_rva, gamma_rva) = exporter();
    let data = slots(&[
        EXPORTER_BASE + u64::from(alpha_rva),
        EXPORTER_BASE + u64::from(gamma_rva),
        0,
        EXPORTER_BASE + 0x1020,
        EXPORTER_BASE + 0x1030,
        0x1234,
        EXPORTER_BASE + u64::from(gamma_rva),
    ]);
    let mut memory = Memory::new();
    let exporter_image = map(&mut memory, &exporter_file, EXPORTER_BASE);
    let importer_image = map(&mut memory, &importer_with_data(data), IMPORTER_BASE);
    let modules = vec![
        module(r"C:\fake\EXPORTER.dll", &exporter_image),
        module("importer.dll", &importer_image),
    ];
    let exports_of = |base: u64| read_pe_exports_from_memory(&memory, base).ok();

    let iat = (DATA_RVA, 7 * 8);
    let (imports, unresolved) =
        rebuild_imports_from_memory(&memory, IMPORTER_BASE, iat, &modules, &exports_of).unwrap();
    let import = |name: ImportName, slot: u32| PeImport {
        library: "EXPORTER.dll".to_string(),
        name,
        iat_rva: DATA_RVA + slot * 8,
    };
    assert_eq!(
        imports,
        vec![
            import(ImportName::Named("Alpha".into()), 0),
            import(ImportName::Named("Gamma".into()), 1),
            import(ImportName::Ordinal(4), 3),
            import(ImportName::Named("Gamma".into()), 6),
        ]
    );
    assert_eq!(unresolved, vec![DATA_RVA + 4 * 8, DATA_RVA + 5 * 8]);

    let rebuilt =
        rebuild_imports_from_memory_typed(&memory, IMPORTER_BASE, iat, &modules, &exports_of)
            .unwrap();
    assert_eq!(rebuilt.aliases, vec![(DATA_RVA, vec!["Beta".to_string()])]);
    assert_eq!(rebuilt.unresolved.len(), 2);
    assert_eq!(rebuilt.unresolved[0].value, EXPORTER_BASE + 0x1030);
    assert_eq!(
        rebuilt.unresolved[0].module.as_deref(),
        Some("EXPORTER.dll")
    );
    assert_eq!(rebuilt.unresolved[1].value, 0x1234);
    assert_eq!(rebuilt.unresolved[1].module, None);

    let (_, diagnostics) = rebuild_imports_from_memory_with_diagnostics(
        &memory,
        IMPORTER_BASE,
        iat,
        &modules,
        &exports_of,
    )
    .unwrap();
    assert_eq!(diagnostics.by_code("PE0050").len(), 2);
    let text = diagnostics.to_string();
    assert!(
        text.contains("0x1234") && text.contains("EXPORTER.dll"),
        "{text}"
    );

    // The forwarder export is never an address, so nothing resolves to it.
    assert!(
        !imports
            .iter()
            .any(|i| i.name == ImportName::Named("Elsewhere".into()))
    );
}

#[test]
fn the_iat_range_is_refused_outside_the_image_and_above_the_ceiling() {
    let (exporter_file, ..) = exporter();
    let mut memory = Memory::new();
    let exporter_image = map(&mut memory, &exporter_file, EXPORTER_BASE);
    let importer_image = map(
        &mut memory,
        &importer_with_data(slots(&[0; 4])),
        IMPORTER_BASE,
    );
    let modules = vec![module("EXPORTER.dll", &exporter_image)];
    let exports_of = |base: u64| read_pe_exports_from_memory(&memory, base).ok();
    let past = rebuild_imports_from_memory(
        &memory,
        IMPORTER_BASE,
        (importer_image.size_of_image() as u32 - 8, 16),
        &modules,
        &exports_of,
    )
    .unwrap_err()
    .to_string();
    assert!(past.contains("outside its SizeOfImage"), "{past}");
    let odd = rebuild_imports_from_memory(
        &memory,
        IMPORTER_BASE,
        (DATA_RVA, 12),
        &modules,
        &exports_of,
    )
    .unwrap_err()
    .to_string();
    assert!(odd.contains("does not tile into 8-byte slots"), "{odd}");
    let empty =
        rebuild_imports_from_memory(&memory, IMPORTER_BASE, (DATA_RVA, 0), &modules, &exports_of)
            .unwrap_err()
            .to_string();
    assert!(empty.contains("or is empty"), "{empty}");
    // An image large enough to hold more than MAX_IAT_SLOTS is not built
    // here; the ceiling is stated by the error's name in the registry and
    // the check precedes the read, so a range of that many slots inside a
    // big enough image would be refused before any allocation.
}

/// **The reader is not stricter than the loader** (fix round 1, M2): an IAT
/// whose RVA is not a multiple of the slot width is what the hand-built
/// fixtures have — their thunk tables follow a 20-byte descriptor array, so
/// at 64 bits they sit 4-aligned — and the host maps and snaps such a DLL
/// (`the_host_loader_snaps_a_dll_whose_import_directory_the_builder_rebuilt`
/// loads one). `read_iat_slots` refused it until this test existed: the
/// slots are `iat_rva + i * width`, which is what the loader writes.
#[test]
fn an_import_address_table_at_an_unaligned_rva_is_rebuilt_like_any_other() {
    let (exporter_file, alpha_rva, gamma_rva) = exporter();
    let a = EXPORTER_BASE + u64::from(alpha_rva);
    let g = EXPORTER_BASE + u64::from(gamma_rva);
    // Four bytes of padding in front, so the slots start at DATA_RVA + 4 —
    // 4-aligned, not 8-aligned, exactly as `build_import_blob`'s tables are.
    let mut data = vec![0u8; 4];
    data.extend(slots(&[a, g, a]));
    let mut memory = Memory::new();
    let exporter_image = map(&mut memory, &exporter_file, EXPORTER_BASE);
    let importer_image = map(&mut memory, &importer_with_data(data), IMPORTER_BASE);
    let modules = vec![
        module("EXPORTER.dll", &exporter_image),
        module("importer.dll", &importer_image),
    ];
    let exports_of = |base: u64| read_pe_exports_from_memory(&memory, base).ok();
    let unaligned = DATA_RVA + 4;
    assert!(
        !unaligned.is_multiple_of(8),
        "the fixture's IAT is 4-aligned"
    );
    let (imports, unresolved) = rebuild_imports_from_memory(
        &memory,
        IMPORTER_BASE,
        (unaligned, 3 * 8),
        &modules,
        &exports_of,
    )
    .expect("the loader has no alignment rule for FirstThunk, so neither has the reader");
    assert!(unresolved.is_empty());
    assert_eq!(
        imports
            .iter()
            .map(|import| (import.name.clone(), import.iat_rva))
            .collect::<Vec<_>>(),
        vec![
            (ImportName::Named("Alpha".into()), unaligned),
            (ImportName::Named("Gamma".into()), unaligned + 8),
            (ImportName::Named("Alpha".into()), unaligned + 16),
        ]
    );
    // The size half of the rule still bites: a range that does not tile.
    let ragged = rebuild_imports_from_memory(
        &memory,
        IMPORTER_BASE,
        (unaligned, 3 * 8 - 1),
        &modules,
        &exports_of,
    )
    .unwrap_err()
    .to_string();
    assert!(
        ragged.contains("does not tile into 8-byte slots"),
        "{ragged}"
    );
    // And the builder lays a directory out for those same unaligned slots.
    let built = ImportDirectoryBuilder::from_imports(&imports, ThunkWidth::Bits64)
        .build(0x4000)
        .expect("the builder has no alignment rule either");
    assert_eq!(built.descriptors, 1);
}

/// Runs: four resolving slots joined across one zero are a candidate; three
/// are not; two zeros split; a pointer to the importer's own export is not a
/// target.
#[test]
fn find_iat_candidates_reports_runs_of_four_joined_across_one_zero() {
    let (exporter_file, alpha_rva, gamma_rva) = exporter();
    let a = EXPORTER_BASE + u64::from(alpha_rva);
    let g = EXPORTER_BASE + u64::from(gamma_rva);
    let data = slots(&[
        0,
        0, // 0, 1: nothing
        a,
        g,
        a,
        0,
        g, // 2..=6: a run of four resolving, one zero inside
        0,
        0, // 7, 8: two zeros end it
        a,
        a,
        a,    // 9..=11: three — below the floor
        0x77, // 12: garbage
        g,
        a,
        g,
        a,
        g,
        0,
        0,
        a,                      // 13..=17 five resolving; 18, 19 split; 20 alone
        IMPORTER_BASE + 0x1000, // 21: the importer's own address — not a target
        0,
    ]);
    let mut memory = Memory::new();
    let exporter_image = map(&mut memory, &exporter_file, EXPORTER_BASE);
    let importer_image = map(&mut memory, &importer_with_data(data), IMPORTER_BASE);
    let modules = vec![
        module("EXPORTER.dll", &exporter_image),
        module("importer.dll", &importer_image),
    ];
    let exports_of = |base: u64| read_pe_exports_from_memory(&memory, base).ok();
    let candidates = find_iat_candidates(&memory, IMPORTER_BASE, &modules, &exports_of).unwrap();
    assert_eq!(
        candidates,
        vec![
            (IMPORTER_BASE + u64::from(DATA_RVA) + 2 * 8, 5),
            (IMPORTER_BASE + u64::from(DATA_RVA) + 13 * 8, 5),
        ]
    );
    // A candidate is a range `rebuild_imports_from_memory` takes as it is.
    let (va, count) = candidates[0];
    let (imports, unresolved) = rebuild_imports_from_memory(
        &memory,
        IMPORTER_BASE,
        ((va - IMPORTER_BASE) as u32, count * 8),
        &modules,
        &exports_of,
    )
    .unwrap();
    assert_eq!(imports.len(), 4);
    assert!(unresolved.is_empty());
    assert_eq!(imports[0].name, ImportName::Named("Alpha".into()));
    assert_eq!(imports[3].name, ImportName::Named("Gamma".into()));
}

/// Delay-load: a snapped slot resolves by address (and the address wins
/// over the table's name), an unsnapped one falls back to the descriptor's
/// own table.
#[test]
fn delay_load_slots_resolve_by_address_when_snapped_and_by_the_table_when_not() {
    let (exporter_file, _, gamma_rva) = exporter();
    let blob = build_delay_import_blob(
        RELOC_RVA,
        8,
        &[Library::new(
            "EXPORTER.dll",
            &[
                Wanted::Name("Alpha"),
                Wanted::Ordinal(5),
                Wanted::Name("Gamma"),
            ],
        )],
    );
    let importer_file = Fixture::x64()
        .image_base(IMPORTER_BASE)
        .section(Section::text(vec![0xC3; 0x40]))
        .delay_imports(&blob)
        .build();
    let mut memory = Memory::new();
    let exporter_image = map(&mut memory, &exporter_file, EXPORTER_BASE);
    let importer_image = map(&mut memory, &importer_file, IMPORTER_BASE);
    let modules = vec![
        module("EXPORTER.dll", &exporter_image),
        module("importer.dll", &importer_image),
    ];
    // The file reader's view, before any snapping.
    let from_file = read_pe_delay_imports(&importer_image).unwrap();
    assert_eq!(from_file.len(), 3);
    let slot = |index: usize| blob.slots[index].2;
    // Slot 0 (`Alpha` in the table) snapped to Gamma's address: the address
    // wins. Slot 1 (ordinal 5) unsnapped, pointing into the image. Slot 2
    // (`Gamma`) left as the file put it: a hint/name RVA, neither.
    memory
        .write_code(
            IMPORTER_BASE + u64::from(slot(0)),
            &(EXPORTER_BASE + u64::from(gamma_rva)).to_le_bytes(),
        )
        .unwrap();
    memory
        .write_code(
            IMPORTER_BASE + u64::from(slot(1)),
            &(IMPORTER_BASE + 0x1000).to_le_bytes(),
        )
        .unwrap();
    // An image with no delay directory, mapped now so the closure below can
    // borrow the memory once.
    let plain = map(
        &mut memory,
        &importer_with_data_at(vec![0; 64], 0x0004_0000_0000),
        0x0004_0000_0000,
    );
    let exports_of = |base: u64| read_pe_exports_from_memory(&memory, base).ok();
    let (imports, unresolved) =
        rebuild_delay_imports_from_memory(&memory, IMPORTER_BASE, &modules, &exports_of).unwrap();
    assert!(unresolved.is_empty(), "{unresolved:?}");
    assert_eq!(
        imports,
        vec![
            PeImport {
                library: "EXPORTER.dll".into(),
                name: ImportName::Named("Gamma".into()),
                iat_rva: slot(0),
            },
            PeImport {
                library: "EXPORTER.dll".into(),
                name: ImportName::Ordinal(5),
                iat_rva: slot(1),
            },
            PeImport {
                library: "EXPORTER.dll".into(),
                name: ImportName::Named("Gamma".into()),
                iat_rva: slot(2),
            },
        ]
    );
    let rebuilt =
        rebuild_delay_imports_from_memory_typed(&memory, IMPORTER_BASE, &modules, &exports_of)
            .unwrap();
    assert_eq!(rebuilt.imports.len(), 3);
    // No delay directory: two empty lists, not an error.
    let (none, none_unresolved) =
        rebuild_delay_imports_from_memory(&memory, plain.base(), &modules, &exports_of).unwrap();
    assert!(none.is_empty() && none_unresolved.is_empty());
}

/// The imports of a fixture: two libraries, names and an ordinal.
fn kernel32_fixture_imports() -> Vec<Library> {
    vec![Library::new(
        "KERNEL32.dll",
        &[
            Wanted::Name("GetLastError"),
            Wanted::Name("SetLastError"),
            Wanted::Name("Sleep"),
            Wanted::Name("GetTickCount"),
            Wanted::Name("HeapAlloc"),
        ],
    )]
}

/// A host-loadable fixture importing from `kernel32` — and the same file
/// with its import directory replaced by the builder's bytes in a new
/// section, the original descriptors zeroed.
fn fixture_and_its_rebuilt_twin(libraries: &[Library]) -> (Vec<u8>, Vec<u8>, Vec<PeImport>) {
    let blob = build_import_blob(RDATA_RVA, 8, libraries);
    let original = Fixture::x64()
        .host_loadable()
        .section(Section::text(vec![0xC3; 0x40]))
        .imports(&blob)
        .directory(DIRECTORY_IAT, blob.iat_rva, blob.iat_size)
        .build();
    let image = PeImage::load(&original).unwrap();
    let imports = read_pe_imports(&image).unwrap();
    assert_eq!(
        imports.len(),
        libraries.iter().map(|l| l.wants.len()).sum::<usize>()
    );

    let built = ImportDirectoryBuilder::from_imports(&imports, ThunkWidth::of(&image))
        .build(DATA_RVA)
        .unwrap();
    let mut rdata = blob.bytes.clone();
    for byte in &mut rdata[..blob.directory_size as usize] {
        *byte = 0;
    }
    let twin = Fixture::x64()
        .host_loadable()
        .section(Section::text(vec![0xC3; 0x40]))
        .section(Section::rdata(rdata))
        .section(Section::new(
            ".idata2",
            DATA_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            built.bytes.clone(),
        ))
        .directory(DIRECTORY_IMPORT, built.rva, built.directory_size)
        .directory(DIRECTORY_IAT, blob.iat_rva, blob.iat_size)
        .build();
    (original, twin, imports)
}

/// The builder's bytes, read back through `read_pe_imports`, are the list
/// they were built from — slot for slot.
#[test]
fn the_rebuilt_import_directory_reads_back_as_the_list_it_was_built_from() {
    let libraries = vec![
        Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetLastError"), Wanted::Name("Sleep")],
        ),
        Library::new(
            "USER32.dll",
            &[Wanted::Name("MessageBoxW"), Wanted::Ordinal(7)],
        ),
    ];
    let (_, twin, imports) = fixture_and_its_rebuilt_twin(&libraries);
    let image = PeImage::load(&twin).unwrap();
    let read_back = read_pe_imports(&image).unwrap();
    assert_eq!(read_back, imports);
    // And the twin's descriptors are the builder's, not the zeroed
    // originals: the directory slot moved to the new section.
    assert_eq!(
        image.data_directory(DIRECTORY_IMPORT).map(|(rva, _)| rva),
        Some(DATA_RVA)
    );
}

// ===========================================================================
// 1b. E3 (task ARCH-AUDIT-3c): the delay-load directory is read by the
//     import walk, so it is refused where and as the walk refuses it
// ===========================================================================

/// Where the hostile modules below are mapped.
const HOSTILE_BASE: u64 = 0x0005_0000_0000;
/// Their `SizeOfImage`, unless a test needs more.
const HOSTILE_SIZE: u32 = 0x5000;

/// A 64-bit module at [`HOSTILE_BASE`] declaring `size_of_image` and its
/// delay-load directory at `directory`, whose memory holds its headers and
/// **two pages more than `SizeOfImage`** — so a read past `SizeOfImage` finds
/// bytes, and only a reader that holds itself to `SizeOfImage` refuses it —
/// with each `(rva, bytes)` of `writes` written in place.
fn hostile_delay(size_of_image: u32, directory: u32, writes: &[(u32, Vec<u8>)]) -> Memory {
    let file = Fixture::x64()
        .image_base(HOSTILE_BASE)
        .size_of_image(size_of_image)
        .directory(pe_fixture::DIRECTORY_DELAY_IMPORT, directory, 32)
        .build();
    let mut memory = Memory::new();
    let span = (size_of_image as usize).next_multiple_of(0x1000) + 0x2000;
    memory
        .map(
            HOSTILE_BASE,
            span,
            remu64::Permission::READ | remu64::Permission::WRITE,
        )
        .expect("map the module and two pages past it");
    memory
        .write(HOSTILE_BASE, &file[..0x400])
        .expect("write the headers");
    for (rva, bytes) in writes {
        memory
            .write(HOSTILE_BASE + u64::from(*rva), bytes)
            .expect("write inside the mapping");
    }
    memory
}

/// An `IMAGE_DELAYLOAD_DESCRIPTOR`: attributes, name, IAT and name table;
/// the module handle, bound IAT, unload IAT and time stamp zero.
fn delay_descriptor(attributes: u32, name: u32, iat: u32, int: u32) -> Vec<u8> {
    let mut raw = vec![0u8; 32];
    for (at, value) in [(0, attributes), (4, name), (12, iat), (16, int)] {
        raw[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    raw
}

/// The delay-load directory of the module at [`HOSTILE_BASE`] through the
/// import walk's memory door, and through the rebuild.
fn both_delay_readers(
    memory: &Memory,
) -> (
    Result<Vec<PeImport>, rdex::pe_imports::PeImportsError>,
    Result<
        rdex::pe_imports_rebuild::RebuiltImports,
        rdex::pe_imports_rebuild::PeImportsRebuildError,
    >,
) {
    let exports_of = |_: u64| None;
    (
        rdex::read_pe_delay_imports_from_memory_typed(memory, HOSTILE_BASE),
        rebuild_delay_imports_from_memory_typed(memory, HOSTILE_BASE, &[], &exports_of),
    )
}

/// The walk refuses the directory as `expected` says, and the rebuild
/// refuses it with the walk's refusal — the same sentence.
fn refused_as_the_walk_refuses(
    memory: &Memory,
    expected: impl Fn(&rdex::pe_imports::PeImportsError) -> bool,
) {
    let (walk, rebuilt) = both_delay_readers(memory);
    let walk = walk.expect_err("the import walk refuses this directory");
    assert!(expected(&walk), "the walk refused it otherwise: {walk:?}");
    let rebuilt = rebuilt.expect_err("the rebuild refuses what the walk refuses");
    assert_eq!(
        rebuilt.to_string(),
        walk.to_string(),
        "the rebuild refused it with another refusal than the walk's: {rebuilt:?}"
    );
    assert!(
        matches!(
            &rebuilt,
            rdex::pe_imports_rebuild::PeImportsRebuildError::DelayDirectory(inner) if inner == &walk
        ),
        "{rebuilt:?}"
    );
}

/// E3: a descriptor that runs past `SizeOfImage` — where this memory still
/// holds bytes — is the chain's missing terminator, as the walk says.
#[test]
fn a_delay_descriptor_past_size_of_image_is_refused_as_the_walk_refuses_it() {
    let directory = HOSTILE_SIZE - 0x10;
    let memory = hostile_delay(
        HOSTILE_SIZE,
        directory,
        &[
            (directory, delay_descriptor(1, 0x3000, 0x3100, 0x3200)),
            (0x3000, b"a.dll\0".to_vec()),
        ],
    );
    refused_as_the_walk_refuses(&memory, |error| {
        matches!(
            error,
            rdex::pe_imports::PeImportsError::ChainUnterminated { .. }
        )
    });
}

/// E3: a library name that reaches `SizeOfImage` without its NUL is
/// `StringUnterminated`, though the memory past it holds the NUL.
#[test]
fn a_delay_library_name_running_past_size_of_image_is_refused_as_unterminated() {
    let name = HOSTILE_SIZE - 4;
    let memory = hostile_delay(
        HOSTILE_SIZE,
        0x3000,
        &[
            (0x3000, delay_descriptor(1, name, 0x3100, 0x3200)),
            (name, b"abcdefg\0".to_vec()),
        ],
    );
    refused_as_the_walk_refuses(&memory, |error| {
        matches!(
            error,
            rdex::pe_imports::PeImportsError::StringUnterminated { .. }
        )
    });
}

/// E3: a named thunk whose hint/name entry lies past `SizeOfImage` is
/// refused as outside the image — the rebuild read such a slot "by address
/// only" before.
#[test]
fn a_delay_hint_name_entry_past_size_of_image_is_refused_as_outside_the_image() {
    let mut table = (u64::from(HOSTILE_SIZE) + 0x10).to_le_bytes().to_vec();
    table.extend_from_slice(&[0; 8]);
    let memory = hostile_delay(
        HOSTILE_SIZE,
        0x3000,
        &[
            (0x3000, delay_descriptor(1, 0x3080, 0x3100, 0x3200)),
            (0x3080, b"a.dll\0".to_vec()),
            (0x3100, 0x0007_0000_0000u64.to_le_bytes().to_vec()),
            (0x3200, table),
            (HOSTILE_SIZE + 0x10, b"\0\0Far\0".to_vec()),
        ],
    );
    refused_as_the_walk_refuses(&memory, |error| {
        matches!(error, rdex::pe_imports::PeImportsError::OutsideImage { .. })
    });
}

/// E3: a hint/name string that reaches `SizeOfImage` without its NUL is
/// `StringUnterminated` — the rebuild had no such refusal.
#[test]
fn a_delay_import_name_running_past_size_of_image_is_refused_as_unterminated() {
    let hint_name = HOSTILE_SIZE - 6;
    let mut table = u64::from(hint_name).to_le_bytes().to_vec();
    table.extend_from_slice(&[0; 8]);
    let memory = hostile_delay(
        HOSTILE_SIZE,
        0x3000,
        &[
            (0x3000, delay_descriptor(1, 0x3080, 0x3100, 0x3200)),
            (0x3080, b"a.dll\0".to_vec()),
            (0x3200, table),
            (hint_name, b"\0\0abcdef\0".to_vec()),
        ],
    );
    refused_as_the_walk_refuses(&memory, |error| {
        matches!(
            error,
            rdex::pe_imports::PeImportsError::StringUnterminated { .. }
        )
    });
}

/// E3: an empty import name is `EmptyImportName`, never `Named("")`.
#[test]
fn an_empty_delay_import_name_is_refused_as_the_walk_refuses_it() {
    let mut table = 0x3300u64.to_le_bytes().to_vec();
    table.extend_from_slice(&[0; 8]);
    let memory = hostile_delay(
        HOSTILE_SIZE,
        0x3000,
        &[
            (0x3000, delay_descriptor(1, 0x3080, 0x3100, 0x3200)),
            (0x3080, b"a.dll\0".to_vec()),
            (0x3200, table),
            (0x3300, b"\x07\0\0".to_vec()),
        ],
    );
    refused_as_the_walk_refuses(&memory, |error| {
        matches!(
            error,
            rdex::pe_imports::PeImportsError::EmptyImportName { .. }
        )
    });
}

/// E3, the work bound: two descriptors over one name table of
/// `MAX_IAT_SLOTS / 2 + 1` ordinals read `MAX_IAT_SLOTS + 2` slots — past
/// the one directory's ceiling, though each descriptor's table is under it.
/// The rebuild bounded each descriptor alone, so its work was descriptors ×
/// slots.
#[test]
fn the_delay_slots_are_bounded_per_directory_not_per_descriptor() {
    use rdex::limits::MAX_IAT_SLOTS;
    let per_descriptor = MAX_IAT_SLOTS / 2 + 1;
    let table_rva = 0x4000u32;
    let mut table: Vec<u8> = (0..per_descriptor)
        .flat_map(|ordinal| ((1u64 << 63) | u64::from(ordinal % 0xFFFF + 1)).to_le_bytes())
        .collect();
    table.extend_from_slice(&[0; 8]);
    let size_of_image = (table_rva + table.len() as u32).next_multiple_of(0x1000);
    let mut descriptors = delay_descriptor(1, 0x3080, table_rva, table_rva);
    descriptors.extend(delay_descriptor(1, 0x3080, table_rva, table_rva));
    let memory = hostile_delay(
        size_of_image,
        0x3000,
        &[
            (0x3000, descriptors),
            (0x3080, b"a.dll\0".to_vec()),
            (table_rva, table),
        ],
    );
    refused_as_the_walk_refuses(&memory, |error| {
        matches!(error, rdex::pe_imports::PeImportsError::TooManySlots { .. })
    });
}

/// One descriptor rule: a chain of exactly `MAX_IMPORT_DESCRIPTORS`
/// descriptors and its terminator is read whole, as the walk reads it (the
/// rebuild refused it, wanting to read the terminator as one more).
#[test]
fn a_chain_of_max_import_descriptors_and_its_terminator_is_read_as_the_walk_reads_it() {
    use rdex::limits::MAX_IMPORT_DESCRIPTORS;
    let directory = 0x4000u32;
    let one = delay_descriptor(1, 0x3080, 0x3100, 0x3200);
    let chain: Vec<u8> = (0..MAX_IMPORT_DESCRIPTORS)
        .flat_map(|_| one.clone())
        .collect();
    let size_of_image = (directory + chain.len() as u32 + 32).next_multiple_of(0x1000);
    let mut table = ((1u64 << 63) | 7).to_le_bytes().to_vec();
    table.extend_from_slice(&[0; 8]);
    let memory = hostile_delay(
        size_of_image,
        directory,
        &[
            (directory, chain),
            (0x3080, b"a.dll\0".to_vec()),
            (0x3200, table),
        ],
    );
    let (walk, rebuilt) = both_delay_readers(&memory);
    let walk = walk.expect("the walk reads the whole chain");
    assert_eq!(walk.len(), MAX_IMPORT_DESCRIPTORS);
    let rebuilt = rebuilt.expect("the rebuild reads the chain the walk reads");
    // Every descriptor names the one slot; the rebuild answers once per slot.
    assert_eq!(
        rebuilt.imports,
        vec![PeImport {
            library: "a.dll".into(),
            name: ImportName::Ordinal(7),
            iat_rva: 0x3100,
        }]
    );
}

/// E3, the empty DLL name: a descriptor whose `DllNameRVA` is zero names no
/// library. The walk read the DOS header there as the name (`MZ…`) and the
/// rebuild answered `""`; neither is a library a loader can load. 3c
/// refused it in both; since task R38.2 both leave it out, as the OS's
/// resolver does (none of its slots resolves; `import_terminator_host_oracle.rs`),
/// and the walk's diagnostics door names it (`PE0122`).
#[test]
fn a_delay_descriptor_naming_no_library_is_left_out_by_both_readers() {
    let mut table = ((1u64 << 63) | 7).to_le_bytes().to_vec();
    table.extend_from_slice(&[0; 8]);
    let memory = hostile_delay(
        HOSTILE_SIZE,
        0x3000,
        &[
            (0x3000, delay_descriptor(1, 0, 0x3100, 0x3200)),
            (0x3200, table),
        ],
    );
    let (walk, rebuilt) = both_delay_readers(&memory);
    assert_eq!(walk.expect("the descriptor is left out"), Vec::new());
    let rebuilt = rebuilt.expect("the rebuild leaves out what the walk leaves out");
    assert!(rebuilt.imports.is_empty() && rebuilt.unresolved.is_empty());
}

/// E3, the terminator: a descriptor whose name, IAT and name table are zero
/// but whose attributes are not is **not** the chain's terminator — the walk
/// ends the chain at an all-zero descriptor only, and the rebuild now reads
/// the chain by that one rule. (This one names no library, so since task
/// R38.2 it is left out and the chain read on: the descriptor after it is
/// listed by both readers.)
#[test]
fn a_delay_descriptor_with_only_its_attributes_set_is_not_the_terminator() {
    let mut descriptors = delay_descriptor(1, 0, 0, 0);
    descriptors.extend(delay_descriptor(1, 0x3080, 0x3100, 0x3200));
    let mut table = ((1u64 << 63) | 7).to_le_bytes().to_vec();
    table.extend_from_slice(&[0; 8]);
    let memory = hostile_delay(
        HOSTILE_SIZE,
        0x3000,
        &[
            (0x3000, descriptors),
            (0x3080, b"a.dll\0".to_vec()),
            (0x3200, table),
        ],
    );
    let (walk, rebuilt) = both_delay_readers(&memory);
    let after = PeImport {
        library: "a.dll".into(),
        name: ImportName::Ordinal(7),
        iat_rva: 0x3100,
    };
    let walk = walk.expect("the first descriptor is left out, and the chain read on");
    assert_eq!(walk, vec![after.clone()]);
    let rebuilt = rebuilt.expect("the rebuild does not end the chain there either");
    assert_eq!(rebuilt.imports, vec![after]);
}

// ===========================================================================
// 2–4. The host: the loader snaps the rebuilt directory; a full dump; the corpus
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use rdex::pe_exports::{PeExport, PeExportTarget};
    use rdex::pe_imports::{ImportName, PeImport};
    use rdex::process_trait::{ModuleInfo, ProcessArchitecture};
    use rdex::{
        ApiSetMap, ForwarderResolution, MinidumpLoader, PeImage, ProcessTrait, find_iat_candidates,
        iat_range, iat_range_from_memory, mapped_headers, read_pe_delay_imports, read_pe_exports,
        read_pe_exports_from_memory, read_pe_imports, rebuild_delay_imports_from_memory,
        rebuild_delay_imports_from_memory_typed, rebuild_imports_from_memory,
        rebuild_imports_from_memory_typed, resolve_forwarder_from_typed,
    };
    use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory};

    use super::{STRICT, fixture_and_its_rebuilt_twin, kernel32_fixture_imports};
    use crate::dump_fixture::{
        self, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO, wide, win32,
    };

    type Handle = *mut c_void;

    #[allow(non_snake_case)]
    mod ffi {
        use super::Handle;
        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
        }
    }

    const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;

    /// The loader and the dump writer never run at once in this process.
    ///
    /// Measured 2026-09-19: with the host-loader leg's `LoadLibraryExW` and
    /// the dump leg's `MiniDumpWriteDump` on two test threads, the binary
    /// hung — the writer suspends every other thread, the suspended one
    /// held the loader lock, and the writer needed it. Every thread in the
    /// process stays suspended then, the pure fixture tests included. So
    /// each host leg holds this for its whole body; the corpus leg touches
    /// neither and does not.
    static HOST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        HOST_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rdex-imports-rebuild-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn proc_address(module: &str, name: &str) -> u64 {
        // SAFETY: `wide` NUL-terminates; the module is one this process has.
        let handle = unsafe { ffi::GetModuleHandleW(wide(module).as_ptr()) };
        assert!(!handle.is_null(), "GetModuleHandleW({module})");
        let c = std::ffi::CString::new(name).unwrap();
        // SAFETY: NUL-terminated by construction.
        let address = unsafe { win32::GetProcAddress(handle, c.as_ptr() as *const u8) };
        assert!(!address.is_null(), "GetProcAddress({module}, {name})");
        address as u64
    }

    /// Leg 2: the host loader maps the twin with `DONT_RESOLVE_DLL_REFERENCES`
    /// and, on a full load, writes into every slot what `GetProcAddress`
    /// answers for the name the rebuilt directory gives it.
    #[test]
    fn the_host_loader_snaps_a_dll_whose_import_directory_the_builder_rebuilt() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let (original, twin, imports) = fixture_and_its_rebuilt_twin(&kernel32_fixture_imports());
        // The original first: a fixture the host will not map at all is a
        // fixture problem, not a finding about the rebuilt directory.
        let original_path = scratch("original-imports.dll");
        std::fs::write(&original_path, &original).unwrap();
        let wide_original = wide(&original_path.to_string_lossy());
        // SAFETY: NUL-terminated; released once.
        let mapped = unsafe {
            ffi::LoadLibraryExW(
                wide_original.as_ptr(),
                std::ptr::null_mut(),
                DONT_RESOLVE_DLL_REFERENCES,
            )
        };
        assert!(
            !mapped.is_null(),
            "LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES) refused the original fixture: {}",
            unsafe { win32::GetLastError() }
        );
        // SAFETY: released once.
        unsafe { ffi::FreeLibrary(mapped) };

        let path = scratch("rebuilt-imports.dll");
        std::fs::write(&path, &twin).unwrap();
        let wide_path = wide(&path.to_string_lossy());

        // Mapped without snapping: the file is an image the loader accepts.
        // SAFETY: NUL-terminated; released once.
        let mapped = unsafe {
            ffi::LoadLibraryExW(
                wide_path.as_ptr(),
                std::ptr::null_mut(),
                DONT_RESOLVE_DLL_REFERENCES,
            )
        };
        assert!(
            !mapped.is_null(),
            "LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES) refused the rebuilt twin: {}",
            unsafe { win32::GetLastError() }
        );
        // SAFETY: released once.
        unsafe { ffi::FreeLibrary(mapped) };

        // A full load: the loader walks the rebuilt descriptors and snaps.
        // SAFETY: NUL-terminated; released at the end.
        let loaded = unsafe { win32::LoadLibraryW(wide_path.as_ptr()) };
        assert!(
            !loaded.is_null(),
            "LoadLibraryW refused the rebuilt twin: {}",
            unsafe { win32::GetLastError() }
        );
        let base = loaded as u64;
        let mut lines = Vec::new();
        for import in &imports {
            let name = match &import.name {
                ImportName::Named(name) => name.clone(),
                ImportName::Ordinal(ordinal) => {
                    panic!("the kernel32 fixture imports by name: #{ordinal}")
                }
            };
            // SAFETY: the slot lies inside the image the loader just mapped
            // and keeps mapped until FreeLibrary below.
            let slot = unsafe {
                std::ptr::read_unaligned((base + u64::from(import.iat_rva)) as *const u64)
            };
            let expected = proc_address("kernel32.dll", &name);
            assert_eq!(
                slot, expected,
                "slot {:#x} ({name}): the loader wrote {slot:#x}, GetProcAddress answers {expected:#x}",
                import.iat_rva
            );
            lines.push(format!("{name} = {slot:#x}"));
        }
        // SAFETY: released once.
        unsafe { ffi::FreeLibrary(loaded) };
        assert!(imports.len() >= 5);
        eprintln!(
            "imports rebuild (host loader): the twin with the rebuilt directory loaded; {} slots snapped to GetProcAddress's answers: {}",
            imports.len(),
            lines.join(", ")
        );
    }

    // -----------------------------------------------------------------------
    // Leg 3: a full dump
    // -----------------------------------------------------------------------

    /// The end an import reaches when the loader binds it: the module (base
    /// name, lowercase) and the export there, through the API set for a
    /// contract and through forwarders to the end.
    struct Resolver<'m> {
        map: ApiSetMap,
        by_name: BTreeMap<String, &'m ModuleInfo>,
        exports: Mutex<BTreeMap<u64, Option<Vec<PeExport>>>>,
        memory: &'m (dyn MemoryTrait + Sync),
    }

    impl<'m> Resolver<'m> {
        fn new(
            map: ApiSetMap,
            modules: &'m [ModuleInfo],
            memory: &'m (dyn MemoryTrait + Sync),
        ) -> Self {
            let by_name = modules
                .iter()
                .map(|module| (bare(&module.name), module))
                .collect();
            Resolver {
                map,
                by_name,
                exports: Mutex::new(BTreeMap::new()),
                memory,
            }
        }

        fn exports_of(&self, base: u64) -> Option<Vec<PeExport>> {
            let mut cache = self.exports.lock().unwrap();
            cache
                .entry(base)
                .or_insert_with(|| read_pe_exports_from_memory(self.memory, base).ok())
                .clone()
        }

        fn exports_by_name(&self, name: &str) -> Option<Vec<PeExport>> {
            let module = self.by_name.get(&name.to_ascii_lowercase())?;
            self.exports_of(module.base_address)
        }

        /// `(module, export)` the loader binds `import` of `importer` to.
        fn end_of(&self, importer: &str, import: &PeImport) -> Option<(String, PeExport)> {
            let library = if ApiSetMap::is_contract_name(&import.library) {
                self.map
                    .resolve(&import.library, Some(importer))?
                    .to_ascii_lowercase()
            } else {
                import.library.to_ascii_lowercase()
            };
            let exports = self.exports_by_name(&library)?;
            let export = match &import.name {
                ImportName::Named(name) => exports
                    .iter()
                    .find(|e| e.name.as_deref() == Some(name.as_str()))?,
                ImportName::Ordinal(ordinal) => exports.iter().find(|e| e.ordinal == *ordinal)?,
            };
            if !export.is_forward() {
                return Some((library, export.clone()));
            }
            let modules = |name: &str| self.exports_by_name(name);
            match resolve_forwarder_from_typed(
                &export.target,
                Some(&library),
                &modules,
                Some(&self.map),
            )
            .ok()?
            {
                ForwarderResolution::Resolved(end) => Some((end.module, end.export)),
                _ => None,
            }
        }
    }

    fn bare(path: &str) -> String {
        path.rsplit(['\\', '/'])
            .next()
            .unwrap_or(path)
            .to_ascii_lowercase()
    }

    /// One rebuilt slot compared with the file's import: the same slot, the
    /// value is the end's address, and the name is the end's or one of its
    /// aliases.
    fn compare_slot(
        what: &str,
        resolver: &Resolver<'_>,
        importer: &str,
        original: &PeImport,
        rebuilt: &PeImport,
        aliases: &[String],
        value: u64,
    ) {
        assert_eq!(original.iat_rva, rebuilt.iat_rva, "{what}: slot");
        let (end_module, end) = resolver.end_of(importer, original).unwrap_or_else(|| {
            panic!(
                "{what}: {}!{:?} resolves to no loaded export",
                original.library, original.name
            )
        });
        let end_base = resolver.by_name[&end_module].base_address;
        let PeExportTarget::Address { rva } = end.target else {
            unreachable!()
        };
        assert_eq!(
            value,
            end_base + u64::from(rva),
            "{what}: the slot holds {value:#x}, the file's import ends at {end_module}!{:?} = {:#x}",
            end.name,
            end_base + u64::from(rva)
        );
        assert_eq!(
            rebuilt.library.to_ascii_lowercase(),
            end_module,
            "{what}: module"
        );
        let rebuilt_name = match &rebuilt.name {
            ImportName::Named(name) => name.clone(),
            ImportName::Ordinal(ordinal) => format!("#{ordinal}"),
        };
        let end_name = end
            .name
            .clone()
            .unwrap_or_else(|| format!("#{}", end.ordinal));
        assert!(
            rebuilt_name == end_name || aliases.contains(&end_name),
            "{what}: rebuilt `{rebuilt_name}` (aliases {aliases:?}) vs the file's `{end_name}`"
        );
    }

    #[test]
    fn every_system32_module_of_a_full_dump_rebuilds_the_imports_its_file_declares() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let path = dump_fixture::dump_directory("rdex-imports-rebuild-").join("full.dmp");
        dump_fixture::write_dump(
            &path,
            MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO,
            Vec::new(),
        );
        let loader = MinidumpLoader::load(&path).unwrap();
        let modules: Vec<ModuleInfo> = ProcessTrait::list_modules(&loader);
        let mut cow = CowMemory::new(loader.create_memory().unwrap());
        let teb = loader.get_teb_address().unwrap();
        let peb = cow.read_u64(teb + 0x60).unwrap();
        let map = ApiSetMap::from_peb(&cow, peb, ProcessArchitecture::X64).unwrap();

        // Zero every System32 module's import descriptors and directory
        // slot in the overlay first — one memory, every module destroyed.
        let system32 = r"c:\windows\system32\";
        /// A module whose imports are destroyed: the dump's record, the file's
        /// image, the file's imports, the file's IAT range.
        type Target = (ModuleInfo, PeImage, Vec<PeImport>, (u32, u32));
        let mut targets: Vec<Target> = Vec::new();
        for module in &modules {
            if !module.name.to_ascii_lowercase().starts_with(system32) {
                continue;
            }
            let file = crate::host_files::read_or_panic(&module.name);
            let image =
                PeImage::load(&file).unwrap_or_else(|error| panic!("{}: {error:#}", module.name));
            let imports = read_pe_imports(&image).unwrap();
            let Some(iat) = iat_range(&image) else {
                assert!(
                    imports.is_empty(),
                    "{} imports without an IAT directory",
                    module.name
                );
                continue;
            };
            assert_eq!(
                iat_range_from_memory(&cow, module.base_address).unwrap(),
                Some(iat),
                "{}: the IAT directory in the dump is the file's",
                module.name
            );
            let (directory_rva, directory_size) =
                image.data_directory(1).expect("an import directory");
            cow.write_code(
                module.base_address + u64::from(directory_rva),
                &vec![0u8; directory_size as usize],
            )
            .unwrap();
            let headers = mapped_headers(&cow, module.base_address).unwrap();
            // Both directory slots: the import directory and the IAT
            // directory. The rebuild is handed the file's IAT range; the
            // scan is handed nothing.
            for index in [1usize, 12] {
                let slot = headers.directory_slot_rva(index).unwrap();
                cow.write_code(module.base_address + u64::from(slot), &[0u8; 8])
                    .unwrap();
            }
            assert_eq!(
                rdex::mapped_data_directory(&cow, module.base_address, 1).unwrap(),
                None
            );
            assert_eq!(
                iat_range_from_memory(&cow, module.base_address).unwrap(),
                None
            );
            targets.push((module.clone(), image, imports, iat));
        }
        assert!(
            targets.len() >= 3,
            "only {} System32 modules with imports in the dump",
            targets.len()
        );

        let resolver = Resolver::new(map, &modules, &cow);
        let exports_of = |base: u64| resolver.exports_of(base);
        let mut slots_compared = 0usize;
        let mut aliased = 0usize;
        let mut candidates_total = 0usize;
        let mut delay_compared = 0usize;
        let mut delay_snapped = 0usize;
        let mut lines = Vec::new();
        for (module, image, imports, iat) in &targets {
            let name = bare(&module.name);
            let rebuilt = rebuild_imports_from_memory_typed(
                &cow,
                module.base_address,
                *iat,
                &modules,
                &exports_of,
            )
            .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                rebuilt.unresolved.is_empty(),
                "{name}: {} slots resolved nowhere: {:?}",
                rebuilt.unresolved.len(),
                rebuilt.unresolved
            );
            let mut original: Vec<PeImport> = imports.clone();
            original.sort_by_key(|i| i.iat_rva);
            assert_eq!(
                rebuilt.imports.len(),
                original.len(),
                "{name}: import count"
            );
            let aliases: BTreeMap<u32, Vec<String>> = rebuilt.aliases.iter().cloned().collect();
            for (o, r) in original.iter().zip(&rebuilt.imports) {
                let value = cow
                    .read_u64(module.base_address + u64::from(r.iat_rva))
                    .unwrap();
                compare_slot(
                    &format!("{name} slot {:#x}", o.iat_rva),
                    &resolver,
                    &name,
                    o,
                    r,
                    aliases.get(&r.iat_rva).map(Vec::as_slice).unwrap_or(&[]),
                    value,
                );
                slots_compared += 1;
            }
            aliased += rebuilt.aliases.len();

            // The IAT directory gone too: the scan finds the IAT where the
            // file put it, and the rebuild from the candidate is the same.
            let candidates = find_iat_candidates(&cow, module.base_address, &modules, &exports_of)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            let (iat_rva, iat_size) = *iat;
            let expected_va = module.base_address + u64::from(iat_rva);
            let found = candidates
                .iter()
                .find(|(va, _)| *va == expected_va)
                .unwrap_or_else(|| panic!("{name}: no candidate starts at the IAT {expected_va:#x}; candidates: {candidates:?}"));
            let declared_slots = iat_size / 8;
            assert!(
                found.1 + 1 >= declared_slots && found.1 <= declared_slots,
                "{name}: the candidate spans {} slots, the directory declares {declared_slots}",
                found.1
            );
            let (from_candidate, unresolved) = rebuild_imports_from_memory(
                &cow,
                module.base_address,
                (iat_rva, found.1 * 8),
                &modules,
                &exports_of,
            )
            .unwrap();
            assert!(unresolved.is_empty());
            assert_eq!(
                from_candidate, rebuilt.imports,
                "{name}: the rebuild from the candidate is the rebuild from the directory"
            );
            candidates_total += candidates.len();

            // Delay-load, where the module has one.
            let delay_file = read_pe_delay_imports(image).unwrap();
            if !delay_file.is_empty() {
                let delay = rebuild_delay_imports_from_memory_typed(
                    &cow,
                    module.base_address,
                    &modules,
                    &exports_of,
                )
                .unwrap();
                let (delay_plain, delay_unresolved) = rebuild_delay_imports_from_memory(
                    &cow,
                    module.base_address,
                    &modules,
                    &exports_of,
                )
                .unwrap();
                assert_eq!(
                    delay_plain, delay.imports,
                    "{name}: the two delay-load doors agree"
                );
                assert!(
                    delay_unresolved.is_empty(),
                    "{name}: delay-load slots unresolved: {delay_unresolved:?}"
                );
                let delay_aliases: BTreeMap<u32, Vec<String>> =
                    delay.aliases.iter().cloned().collect();
                let mut delay_original = delay_file.clone();
                delay_original.sort_by_key(|i| i.iat_rva);
                assert_eq!(
                    delay.imports.len(),
                    delay_original.len(),
                    "{name}: delay-load count"
                );
                for (o, r) in delay_original.iter().zip(&delay.imports) {
                    assert_eq!(o.iat_rva, r.iat_rva);
                    let value = cow
                        .read_u64(module.base_address + u64::from(r.iat_rva))
                        .unwrap();
                    let inside =
                        value >= module.base_address && value < module.base_address + module.size;
                    if inside {
                        // Unsnapped: the table's own entry, as the file reads it.
                        assert_eq!(
                            o, r,
                            "{name}: an unsnapped delay-load slot is the table's entry"
                        );
                    } else {
                        delay_snapped += 1;
                        compare_slot(
                            &format!("{name} delay slot {:#x}", o.iat_rva),
                            &resolver,
                            &name,
                            o,
                            r,
                            delay_aliases
                                .get(&r.iat_rva)
                                .map(Vec::as_slice)
                                .unwrap_or(&[]),
                            value,
                        );
                    }
                    delay_compared += 1;
                }
            }
            lines.push(format!(
                "{name}: {} imports from {} slots, {} aliased, {} candidates, {} delay-load",
                rebuilt.imports.len(),
                iat_size / 8,
                rebuilt.aliases.len(),
                candidates.len(),
                delay_file.len()
            ));
        }
        assert!(
            slots_compared >= 500,
            "only {slots_compared} slots compared"
        );
        eprintln!(
            "imports rebuild (full dump): {} System32 modules, {slots_compared} IAT slots rebuilt by address and equal to the files' imports followed to the end ({aliased} with aliases), {candidates_total} candidate runs found with the IAT directory gone, {delay_compared} delay-load slots ({delay_snapped} snapped, by address)\n  {}",
            targets.len(),
            lines.join("\n  ")
        );
    }

    // -----------------------------------------------------------------------
    // Leg 4: clmods.dll from the corpus, bound by this test over SysWOW64
    // -----------------------------------------------------------------------

    /// The corpus file, or `None` with the reason printed.
    fn clmods() -> Option<PathBuf> {
        let Ok(value) = std::env::var("RDEX_PE_CORPUS") else {
            eprintln!(
                "skipping the corpus leg: RDEX_PE_CORPUS is not set (the loader-parity oracle's convention)"
            );
            return None;
        };
        for directory in value.split(';').filter(|d| !d.trim().is_empty()) {
            let path = Path::new(directory.trim()).join("clmods.dll");
            if path.is_file() {
                return Some(path);
            }
        }
        eprintln!("skipping the corpus leg: no clmods.dll under RDEX_PE_CORPUS ({value})");
        None
    }

    type Memory32 = OwnedMemory<{ remu64::DEFAULT_PAGE_SIZE }>;

    /// A 32-bit process assembled from `SysWOW64` files: modules mapped on
    /// demand at 32 MiB strides from `0x6000_0000`, each relocated by
    /// `PeImage::load_at`.
    struct Wow64Process {
        memory: Memory32,
        modules: Vec<ModuleInfo>,
        next_base: u64,
        exports: BTreeMap<String, Vec<PeExport>>,
    }

    impl Wow64Process {
        fn load(&mut self, name: &str) -> Option<u64> {
            let key = name.to_ascii_lowercase();
            if let Some(module) = self.modules.iter().find(|m| bare(&m.name) == key) {
                return Some(module.base_address);
            }
            let path = Path::new(r"C:\Windows\SysWOW64").join(&key);
            let file = match crate::host_files::read(&path) {
                Ok(file) => file,
                Err(failure) if failure.is_absent() => return None,
                Err(failure) => panic!("this host cannot read {failure}"),
            };
            let base = self.next_base;
            let image = PeImage::load_at(&file, base)
                .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            assert!(!image.is_64_bit(), "{} is not PE32", path.display());
            image.map_into(&mut self.memory).unwrap();
            self.next_base += 0x0200_0000;
            self.modules.push(ModuleInfo {
                name: path.to_string_lossy().into_owned(),
                base_address: base,
                size: image.size_of_image(),
                path: None,
            });
            self.exports.insert(key, read_pe_exports(&image).unwrap());
            Some(base)
        }

        fn exports_by_name(&mut self, name: &str) -> Option<Vec<PeExport>> {
            self.load(name)?;
            self.exports.get(&name.to_ascii_lowercase()).cloned()
        }
    }

    #[test]
    fn clmods_stub_iat_is_found_and_rebuilt_with_its_directories_gone() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let Some(path) = clmods() else { return };
        let file = crate::host_files::read_or_panic(&path);
        let image =
            PeImage::load(&file).unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        assert!(
            !image.is_64_bit(),
            "clmods.dll is PE32 (measured 2026-09-19)"
        );
        let base = image.base();
        let imports = read_pe_imports(&image).unwrap();
        let iat = iat_range(&image).expect("clmods.dll declares an IAT directory");
        assert_eq!(iat, (0x13c4000, 0x34c), "the stub IAT, measured 2026-09-19");
        let libraries: std::collections::BTreeSet<String> = imports
            .iter()
            .map(|i| i.library.to_ascii_lowercase())
            .collect();
        assert_eq!(libraries.len(), 9, "nine modules: {libraries:?}");

        let mut process = Wow64Process {
            memory: Memory32::new(),
            modules: Vec::new(),
            next_base: 0x6000_0000,
            exports: BTreeMap::new(),
        };
        image.map_into(&mut process.memory).unwrap();
        process.modules.push(ModuleInfo {
            name: "clmods.dll".into(),
            base_address: base,
            size: image.size_of_image(),
            path: None,
        });
        let map = ApiSetMap::from_schema_file(&crate::host_files::read_or_panic(
            r"C:\Windows\System32\apisetschema.dll",
        ))
        .unwrap();

        // Bind, the loader's way: contract to host, name to export,
        // forwarders to the end, the address into the slot.
        let cell = std::cell::RefCell::new(process);
        let mut bound: BTreeMap<u32, (String, PeExport, u64)> = BTreeMap::new();
        for import in &imports {
            let library = if ApiSetMap::is_contract_name(&import.library) {
                map.resolve(&import.library, Some("clmods.dll"))
                    .expect("a host")
                    .to_ascii_lowercase()
            } else {
                import.library.to_ascii_lowercase()
            };
            let exports = cell
                .borrow_mut()
                .exports_by_name(&library)
                .unwrap_or_else(|| panic!("no SysWOW64 {library}"));
            let export = match &import.name {
                ImportName::Named(name) => exports
                    .iter()
                    .find(|e| e.name.as_deref() == Some(name.as_str())),
                ImportName::Ordinal(ordinal) => exports.iter().find(|e| e.ordinal == *ordinal),
            }
            .unwrap_or_else(|| panic!("{library} does not export {:?}", import.name))
            .clone();
            let (end_module, end) = if export.is_forward() {
                let modules = |name: &str| cell.borrow_mut().exports_by_name(name);
                match resolve_forwarder_from_typed(
                    &export.target,
                    Some(&library),
                    &modules,
                    Some(&map),
                )
                .unwrap()
                {
                    ForwarderResolution::Resolved(end) => (end.module, end.export),
                    other => panic!("{library}!{:?}: {other:?}", import.name),
                }
            } else {
                (library, export)
            };
            let end_base = cell.borrow_mut().load(&end_module).unwrap();
            let PeExportTarget::Address { rva } = end.target else {
                unreachable!()
            };
            let value = end_base + u64::from(rva);
            cell.borrow_mut()
                .memory
                .write_code(
                    base + u64::from(import.iat_rva),
                    &(value as u32).to_le_bytes(),
                )
                .unwrap();
            bound.insert(import.iat_rva, (end_module, end, value));
        }
        let Wow64Process {
            memory: mut cow,
            modules,
            exports: module_exports,
            ..
        } = cell.into_inner();
        let modules = &modules;

        // Destroy the descriptors and both directory slots — in the memory
        // this test owns; the file on disk is never touched.
        let (directory_rva, directory_size) = image.data_directory(1).unwrap();
        cow.write_code(
            base + u64::from(directory_rva),
            &vec![0u8; directory_size as usize],
        )
        .unwrap();
        let headers = mapped_headers(&cow, base).unwrap();
        for index in [1usize, 12] {
            let slot = headers.directory_slot_rva(index).unwrap();
            cow.write_code(base + u64::from(slot), &[0u8; 8]).unwrap();
        }
        assert_eq!(iat_range_from_memory(&cow, base).unwrap(), None);

        let exports_of = |module_base: u64| read_pe_exports_from_memory(&cow, module_base).ok();
        let candidates = find_iat_candidates(&cow, base, modules, &exports_of).unwrap();
        let expected_va = base + u64::from(iat.0);
        let found = candidates
            .iter()
            .find(|(va, _)| *va == expected_va)
            .unwrap_or_else(|| {
                panic!("no candidate at the stub IAT {expected_va:#x}: {candidates:?}")
            });
        // "The one candidate" is what the report and the handoff say, so it
        // is asserted rather than printed (fix round 1, L3): the whole
        // 12 MiB image holds exactly one run of four or more slots that
        // resolve into the loaded modules' exports, and it is the stub IAT.
        assert_eq!(
            candidates.len(),
            1,
            "clmods.dll holds one candidate run, the stub IAT: {candidates:?}"
        );
        let declared_slots = iat.1 / 4;
        assert!(
            found.1 + 1 >= declared_slots && found.1 <= declared_slots,
            "{found:?} vs {declared_slots} slots"
        );

        let (rebuilt, unresolved) =
            rebuild_imports_from_memory(&cow, base, (iat.0, found.1 * 4), modules, &exports_of)
                .unwrap();
        assert!(unresolved.is_empty(), "{unresolved:?}");
        assert_eq!(rebuilt.len(), imports.len());
        let mut original = imports.clone();
        original.sort_by_key(|i| i.iat_rva);
        let mut by_module: BTreeMap<String, usize> = BTreeMap::new();
        for (o, r) in original.iter().zip(&rebuilt) {
            let (end_module, end, value) = &bound[&o.iat_rva];
            assert_eq!(r.iat_rva, o.iat_rva);
            let read = cow.read_u32(base + u64::from(r.iat_rva)).unwrap();
            assert_eq!(u64::from(read), *value);
            assert_eq!(
                r.library.to_ascii_lowercase(),
                *end_module,
                "slot {:#x}",
                o.iat_rva
            );
            let end_name = end
                .name
                .clone()
                .unwrap_or_else(|| format!("#{}", end.ordinal));
            let rebuilt_name = match &r.name {
                ImportName::Named(name) => name.clone(),
                ImportName::Ordinal(ordinal) => format!("#{ordinal}"),
            };
            // An alias (two exports at one address) is allowed either way;
            // the rebuild names the lowest ordinal, the file whichever it
            // imported. Both must be exports at that address.
            if rebuilt_name != end_name {
                let exports = &module_exports[end_module];
                let at = |name: &str| {
                    exports
                        .iter()
                        .find(|e| e.name.as_deref() == Some(name))
                        .map(|e| e.target.clone())
                };
                assert_eq!(
                    at(&rebuilt_name),
                    at(&end_name),
                    "slot {:#x}: `{rebuilt_name}` vs `{end_name}`",
                    o.iat_rva
                );
            }
            *by_module.entry(end_module.clone()).or_default() += 1;
        }
        eprintln!(
            "imports rebuild (corpus): clmods.dll's stub IAT found at {expected_va:#x} ({} slots of {declared_slots}) among {} candidates with both directories gone; {} imports rebuilt through {} SysWOW64 modules: {by_module:?}",
            found.1,
            candidates.len(),
            rebuilt.len(),
            modules.len() - 1
        );
    }
}

// ===========================================================================
// Captured shim redirects (host-free, both thunk widths)
// ===========================================================================

mod shim_redirects {
    use super::*;
    use rdex::pe_imports_rebuild::{
        ImportRebuildContext, PeImportsRebuildError, rebuild_imports_from_memory_with_context_typed,
    };
    use rdex::peb::LDR_FLAG_SHIM_DLL;
    use rdex::{ProcessArchitecture, read_pe_imports_from_memory};
    use remu64::Permission;

    const IMPORTER: u64 = 0x30_0000;
    const SHIM: u64 = 0x20_0000;
    const PEB: u64 = 0x1_0000;
    const LDR: u64 = 0x1_1000;
    const ENTRY: u64 = 0x1_2000;
    const SHIM_TARGET: u64 = SHIM + 0x1010;

    struct Captured {
        memory: Memory,
        modules: Vec<ModuleInfo>,
        imports: Vec<PeImport>,
        iat: (u32, u32),
        directory: u32,
        architecture: ProcessArchitecture,
    }

    fn pointer(memory: &mut Memory, at: u64, value: u64, width: usize) {
        memory
            .write_code(at, &value.to_le_bytes()[..width])
            .unwrap();
    }

    fn captured(width: usize, shim_name: &str, flags: u32) -> Captured {
        let libraries = [
            Library::new(
                "original-a.dll",
                &[Wanted::Name("KeepThisName"), Wanted::Ordinal(42)],
            ),
            Library::new("original-b.dll", &[Wanted::Name("OtherName")]),
        ];
        let blob = build_import_blob(RDATA_RVA, width as u32, &libraries);
        let fixture = || {
            if width == 8 {
                Fixture::x64()
            } else {
                Fixture::x86()
            }
        };
        let file = fixture()
            .image_base(IMPORTER)
            .section(Section::text(vec![0xc3; 0x40]))
            .imports(&blob)
            .section(Section::data(vec![0; 16]))
            .directory(DIRECTORY_IAT, blob.iat_rva, blob.iat_size)
            .build();
        let shim_file = fixture()
            .image_base(SHIM)
            .section(Section::text(vec![0xc3; 0x40]))
            .build();
        let mut memory = Memory::new();
        let image = map(&mut memory, &file, IMPORTER);
        let shim = map(&mut memory, &shim_file, SHIM);
        let imports = read_pe_imports(&image).unwrap();
        assert_eq!(imports.len(), 3);
        for import in &imports {
            pointer(
                &mut memory,
                IMPORTER + u64::from(import.iat_rva),
                SHIM_TARGET,
                width,
            );
        }
        // The context must read captured descriptors/INT, not `imports`
        // above (the fixture file is an independent oracle only).
        assert_eq!(
            read_pe_imports_from_memory(&memory, IMPORTER).unwrap(),
            imports
        );
        memory
            .map(PEB, 0x4000, Permission::READ | Permission::WRITE)
            .unwrap();
        let p = width as u64;
        pointer(
            &mut memory,
            PEB + if width == 8 { 0x18 } else { 0xc },
            LDR,
            width,
        );
        let head = LDR + if width == 8 { 0x10 } else { 0xc };
        for (at, value) in [
            (head, ENTRY),
            (head + p, ENTRY),
            (ENTRY, head),
            (ENTRY + p, head),
        ] {
            pointer(&mut memory, at, value, width);
        }
        pointer(&mut memory, ENTRY + 6 * p, SHIM, width);
        memory
            .write_u32(ENTRY + 8 * p, shim.size_of_image() as u32)
            .unwrap();
        memory.write_u32(ENTRY + 13 * p, flags).unwrap();
        let name: Vec<u8> = shim_name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        memory.write(ENTRY + 0x100, &name).unwrap();
        for at in [ENTRY + 9 * p, ENTRY + 11 * p] {
            memory.write_u16(at, name.len() as u16).unwrap();
            pointer(&mut memory, at + p, ENTRY + 0x100, width);
        }
        Captured {
            memory,
            modules: vec![module(shim_name, &shim), module("importer.dll", &image)],
            imports,
            iat: (blob.iat_rva, blob.iat_size),
            directory: RDATA_RVA,
            architecture: if width == 8 {
                ProcessArchitecture::X64
            } else {
                ProcessArchitecture::X86
            },
        }
    }

    fn context(fixture: &Captured) -> ImportRebuildContext {
        ImportRebuildContext::capture(&fixture.memory, IMPORTER, PEB, fixture.architecture).unwrap()
    }

    fn rebuilt(fixture: &Captured, context: &ImportRebuildContext) -> rdex::RebuiltImports {
        rebuild_imports_from_memory_with_context_typed(
            &fixture.memory,
            IMPORTER,
            fixture.iat,
            &fixture.modules,
            &|_| Some(Vec::new()),
            context,
        )
        .unwrap()
    }

    #[test]
    fn a_captured_shim_redirect_preserves_each_original_library_name_and_ordinal() {
        for width in [4, 8] {
            for shim_name in ["synthetic-shim.dll", "another-engine.dll"] {
                let mut fixture = captured(width, shim_name, LDR_FLAG_SHIM_DLL);
                let before = rebuild_imports_from_memory_typed(
                    &fixture.memory,
                    IMPORTER,
                    fixture.iat,
                    &fixture.modules,
                    &|_| Some(Vec::new()),
                )
                .unwrap();
                assert_eq!(before.unresolved.len(), 3, "the IAT-only rule stays strict");
                assert!(before.shim_redirects.is_empty());
                let context = context(&fixture);
                // An analysis overlay can erase descriptors only AFTER the
                // captured memory supplied the slot-to-INT relation.
                fixture
                    .memory
                    .write_code(IMPORTER + u64::from(fixture.directory), &[0; 60])
                    .unwrap();
                let after = rebuilt(&fixture, &context);
                assert!(after.unresolved.is_empty());
                assert_eq!(after.imports, fixture.imports);
                assert_eq!(after.shim_redirects.len(), 3);
                for (import, redirect) in fixture.imports.iter().zip(&after.shim_redirects) {
                    assert_eq!(redirect.iat_rva, import.iat_rva);
                    assert_eq!(redirect.value, SHIM_TARGET);
                    assert_eq!(redirect.shim_module, shim_name);
                    assert_eq!(redirect.shim_base, SHIM);
                    assert_eq!(redirect.shim_size, fixture.modules[0].size);
                    assert_eq!(redirect.ldr_entry, ENTRY);
                    assert_eq!(redirect.ldr_flags, LDR_FLAG_SHIM_DLL);
                }
            }
        }
    }

    #[test]
    fn a_module_name_or_callout_flag_does_not_excuse_an_unresolved_slot() {
        for width in [4, 8] {
            for flags in [0, 0x800] {
                let fixture = captured(width, "apphelp.dll", flags);
                let result = rebuilt(&fixture, &context(&fixture));
                assert!(result.shim_redirects.is_empty());
                assert_eq!(result.unresolved.len(), 3);
                assert!(result.imports.is_empty());
            }
        }
    }

    #[test]
    fn missing_declarations_wrong_loader_owner_and_extent_disagreement_stay_unresolved() {
        for width in [4, 8] {
            let mut fixture = captured(width, "synthetic-shim.dll", LDR_FLAG_SHIM_DLL);
            fixture
                .memory
                .write_code(IMPORTER + u64::from(fixture.directory), &[0; 60])
                .unwrap();
            let result = rebuilt(&fixture, &context(&fixture));
            assert!(result.shim_redirects.is_empty());
            assert_eq!(
                result.unresolved.len(),
                3,
                "an incoming erased directory proves no binding"
            );

            let mut fixture = captured(width, "synthetic-shim.dll", LDR_FLAG_SHIM_DLL);
            fixture
                .memory
                .write_code(IMPORTER + u64::from(fixture.directory), &0u32.to_le_bytes())
                .unwrap();
            let result = rebuilt(&fixture, &context(&fixture));
            assert_eq!(result.shim_redirects.len(), 1);
            assert_eq!(
                result.unresolved.len(),
                2,
                "no INT means no binding for that descriptor"
            );

            let mut fixture = captured(width, "synthetic-shim.dll", LDR_FLAG_SHIM_DLL);
            pointer(
                &mut fixture.memory,
                ENTRY + 6 * width as u64,
                SHIM + 0x10_0000,
                width,
            );
            let result = rebuilt(&fixture, &context(&fixture));
            assert!(result.shim_redirects.is_empty());
            assert_eq!(
                result.unresolved.len(),
                3,
                "flags on another module do not count"
            );

            let mut fixture = captured(width, "synthetic-shim.dll", LDR_FLAG_SHIM_DLL);
            let context = context(&fixture);
            fixture.modules[0].size -= 1;
            let result = rebuilt(&fixture, &context);
            assert!(result.shim_redirects.is_empty());
            assert_eq!(
                result.unresolved.len(),
                3,
                "both captured extents must agree"
            );
        }
    }

    #[test]
    fn a_context_cannot_name_another_slot_importer_or_changed_slot_value() {
        for width in [4, 8] {
            let mut fixture = captured(width, "synthetic-shim.dll", LDR_FLAG_SHIM_DLL);
            let context = context(&fixture);
            pointer(
                &mut fixture.memory,
                IMPORTER + u64::from(DATA_RVA),
                SHIM_TARGET,
                width,
            );
            let result = rebuild_imports_from_memory_with_context_typed(
                &fixture.memory,
                IMPORTER,
                (DATA_RVA, width as u32),
                &fixture.modules,
                &|_| Some(Vec::new()),
                &context,
            )
            .unwrap();
            assert!(result.shim_redirects.is_empty());
            assert_eq!(
                result.unresolved.len(),
                1,
                "another slot has no captured declaration"
            );

            let slot = fixture.imports[0].iat_rva;
            pointer(
                &mut fixture.memory,
                IMPORTER + u64::from(slot),
                SHIM_TARGET + 8,
                width,
            );
            let result = rebuilt(&fixture, &context);
            assert_eq!(
                result.unresolved.len(),
                1,
                "the context does not bless a substituted value"
            );
            assert_eq!(result.shim_redirects.len(), 2);

            let other_base = IMPORTER + 0x10_0000;
            let other_file = if width == 8 {
                Fixture::x64()
            } else {
                Fixture::x86()
            }
            .image_base(other_base)
            .section(Section::text(vec![0xc3; 0x40]))
            .build();
            map(&mut fixture.memory, &other_file, other_base);
            let refusal = rebuild_imports_from_memory_with_context_typed(
                &fixture.memory,
                other_base,
                fixture.iat,
                &fixture.modules,
                &|_| Some(Vec::new()),
                &context,
            )
            .unwrap_err();
            assert!(matches!(
                refusal,
                PeImportsRebuildError::ShimEvidence { .. }
            ));
        }
    }

    #[test]
    fn a_value_at_the_shim_extent_end_is_not_a_redirect() {
        for width in [4, 8] {
            let mut fixture = captured(width, "synthetic-shim.dll", LDR_FLAG_SHIM_DLL);
            let end = SHIM + fixture.modules[0].size;
            for import in &fixture.imports {
                pointer(
                    &mut fixture.memory,
                    IMPORTER + u64::from(import.iat_rva),
                    end,
                    width,
                );
            }
            let result = rebuilt(&fixture, &context(&fixture));
            assert!(result.shim_redirects.is_empty());
            assert_eq!(result.unresolved.len(), 3);
        }
    }
}
