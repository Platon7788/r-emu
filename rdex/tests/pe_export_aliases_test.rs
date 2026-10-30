//! Several names on one export slot, and the export walk's notes through the
//! facade — task R25 (VectRE request R25, items 2 and 3).
//!
//! **Item 3.** An address-table slot that the name pointer table names more
//! than once kept one name, the last in table order, and every other name was
//! lost: a lookup by it found nothing. `PeExport` now carries all of them.
//! `name` is the first in table order and `aliases` holds the rest, and every
//! by-name lookup in rdex keys on `names()`. What the host does with such a
//! file is measured in `loader_parity_oracle.rs` (fixture `names_share_a_slot`:
//! `GetProcAddress` answers the slot for each name, at both widths). No shipped
//! image on this host has two names on one slot (`dumpbin /exports` over
//! System32 and SysWOW64, 2026-09-29), so the fixtures here use benign names.
//!
//! **Item 2.** `PE1014` could not be seen through `rdex::facts`: the doors that
//! report the walk's notes were not in it. They are now, and the test below
//! holds every note the walk can take to reaching a facade consumer with its
//! code. The list of notes is read from the walk's source, not written here.

mod pe_fixture;

use pe_fixture::{Exported, TEXT_RVA, aliased_exports, leniency_fixtures};
use rdex::facts::{
    FunctionMap, LoadNote, PeExportTarget, PeImage, read_pe_exports_from_memory_typed,
    read_pe_exports_from_memory_with_notes_typed, read_pe_exports_typed,
    read_pe_exports_with_diagnostics, read_pe_exports_with_notes_typed,
};
use remu64::memory::OwnedMemory;

/// `Alpha` and `Gamma` name slot 0 and `Beta` names slot 1, in a sorted table.
/// `Fwd` and `FwdAlias` name slot 2, a forwarder.
fn three_slots(is_64_bit: bool) -> Vec<u8> {
    aliased_exports(
        is_64_bit,
        &[
            Exported::Rva(TEXT_RVA),
            Exported::Rva(TEXT_RVA + 0x10),
            Exported::Forward("OTHER.Target"),
        ],
        &[
            (0, "Alpha"),
            (1, "Beta"),
            (2, "Fwd"),
            (2, "FwdAlias"),
            (0, "Gamma"),
        ],
    )
}

fn mapped(image: &PeImage) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).expect("the fixture maps");
    memory
}

#[test]
fn every_name_of_a_slot_is_kept_the_first_in_table_order_as_the_primary() {
    for is_64_bit in [true, false] {
        let image = PeImage::load(&three_slots(is_64_bit)).expect("the fixture loads");
        let from_file = read_pe_exports_typed(&image).expect("the exports read");
        let from_memory =
            read_pe_exports_from_memory_typed(&mapped(&image), image.base()).expect("from memory");
        for exports in [&from_file, &from_memory] {
            let names: Vec<(u16, Vec<&str>)> = exports
                .iter()
                .map(|e| (e.ordinal, e.names().collect()))
                .collect();
            assert_eq!(
                names,
                vec![
                    (1, vec!["Alpha", "Gamma"]),
                    (2, vec!["Beta"]),
                    (3, vec!["Fwd", "FwdAlias"]),
                ],
                "is_64_bit = {is_64_bit}"
            );
            assert_eq!(exports[0].name.as_deref(), Some("Alpha"));
            assert_eq!(exports[0].aliases, vec!["Gamma".to_string()]);
            assert!(exports[0].is_named("Gamma") && !exports[0].is_named("Beta"));
            assert!(exports[1].aliases.is_empty());
        }
    }
}

/// VectRE's hostile fixture, in its shape: the name tables run on into zero
/// fill, so slot 0 is named `Alpha` by the file and `MZ` by the zero pointers
/// after it. `Alpha` used to be lost.
#[test]
fn a_name_the_zero_fill_repeats_is_an_alias_and_the_files_name_stays_primary() {
    for is_64_bit in [true, false] {
        let fixture = leniency_fixtures(is_64_bit)
            .into_iter()
            .find(|f| f.name == "names_into_zero_fill")
            .expect("the fixture exists");
        let image = PeImage::load(&fixture.file).expect("the fixture loads");
        let (exports, notes) = read_pe_exports_with_notes_typed(&image).expect("the exports read");
        assert_eq!(exports[0].name.as_deref(), Some("Alpha"));
        assert_eq!(exports[0].aliases, vec!["MZ".to_string()]);
        assert!(notes.iter().any(|n| n.code() == "PE1014"), "{notes:?}");
    }
}

/// The function map names the function by the primary and lists the alias.
#[test]
fn the_function_map_lists_every_name_of_the_slot() {
    let image = PeImage::load(&three_slots(true)).expect("the fixture loads");
    let map = FunctionMap::of(&image, None);
    let Some(rdex::facts::Hit::Function(function)) = map.lookup(TEXT_RVA) else {
        panic!("slot 0's code is not a function");
    };
    let names = function.names_at(image.base());
    assert_eq!(names[0], "Alpha", "{names:?}");
    assert!(names.iter().any(|n| n == "Gamma"), "{names:?}");
}

/// A forwarder resolves by any of its names through the symbolizer, and a
/// chain whose target names an alias resolves to the aliased slot.
#[test]
fn a_lookup_by_an_alias_finds_the_slot() {
    use rdex::pe_exports::{ForwarderResolution, resolve_forwarder_typed};
    use rdex::pe_symbolizer::PeSymbolizer;
    use rdex::symbolizer::Symbolizer as _;

    let image = PeImage::load(&three_slots(true)).expect("the fixture loads");
    let memory = mapped(&image);
    let mut symbolizer = PeSymbolizer::new(OneModule {
        base: image.base(),
        size: image.size_of_image(),
    });
    let _ = symbolizer.resolve_address(&memory, image.base() + u64::from(TEXT_RVA));
    for name in ["Fwd", "FwdAlias"] {
        assert_eq!(
            symbolizer.forwarder(image.base(), name),
            Some("OTHER.Target"),
            "{name}"
        );
    }

    let exports = read_pe_exports_typed(&image).expect("the exports read");
    let modules = |module: &str| (module == "aliases.dll").then(|| exports.clone());
    let target = PeExportTarget::ForwardByName {
        library: "aliases".to_string(),
        name: "Gamma".to_string(),
    };
    match resolve_forwarder_typed(&target, &modules, None).expect("the chain resolves") {
        ForwarderResolution::Resolved(resolved) => {
            assert_eq!(resolved.export.ordinal, 1);
            assert_eq!(
                resolved.export.target,
                PeExportTarget::Address { rva: TEXT_RVA }
            );
        }
        other => panic!("`Gamma` did not resolve: {other:?}"),
    }
}

/// The export walk's notes, read from its source: every `LoadNote::Variant`
/// the walk constructs, with the code `LoadNote::code` gives that variant.
fn notes_the_walk_takes() -> Vec<(String, String)> {
    let root = env!("CARGO_MANIFEST_DIR");
    let exports = std::fs::read_to_string(format!("{root}/src/pe_exports.rs")).unwrap();
    // The walk is `walk_exports` and, since task X86-RECALL (`0b2530b3`), the
    // body it delegates to, `walk_exports_mode`, which the count-only door
    // shares: every function named `walk_exports*`, each to its end.
    let walk: String = exports
        .split("fn walk_exports")
        .skip(1)
        .map(|piece| piece.split("\n}\n").next().unwrap())
        .collect();
    assert!(
        walk.contains("walk_exports_mode") && walk.contains("COUNT"),
        "the walk and the body it delegates to"
    );
    let notes = std::fs::read_to_string(format!("{root}/src/pe_load_note.rs")).unwrap();
    let mut found: Vec<(String, String)> = Vec::new();
    for piece in walk.split("LoadNote::").skip(1) {
        let variant: String = piece
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if found.iter().any(|(v, _)| *v == variant) {
            continue;
        }
        let arm = notes
            .split(&format!("LoadNote::{variant} "))
            .find_map(|rest| {
                let line = rest.lines().next()?;
                let code = line.split("=> \"").nth(1)?.split('"').next()?;
                Some(code.to_string())
            })
            .unwrap_or_else(|| panic!("LoadNote::{variant} has no code arm in pe_load_note.rs"));
        found.push((variant, arm));
    }
    assert!(found.len() >= 9, "the walk's notes: {found:?}");
    found
}

/// Every note the walk can take reaches a facade consumer with its code,
/// through the notes door (file and memory) and through the diagnostics door.
#[test]
fn every_note_the_export_walk_takes_is_reachable_through_the_facade_with_its_code() {
    let wanted = notes_the_walk_takes();
    let mut through_notes = std::collections::BTreeSet::new();
    let mut through_memory = std::collections::BTreeSet::new();
    let mut through_diagnostics = std::collections::BTreeSet::new();
    for is_64_bit in [true, false] {
        for fixture in leniency_fixtures(is_64_bit) {
            let Ok(image) = PeImage::load(&fixture.file) else {
                continue;
            };
            let Ok((_, notes)) = read_pe_exports_with_notes_typed(&image) else {
                continue;
            };
            through_notes.extend(notes.iter().map(LoadNote::code));
            if let Ok((_, notes)) =
                read_pe_exports_from_memory_with_notes_typed(&mapped(&image), image.base())
            {
                through_memory.extend(notes.iter().map(LoadNote::code));
            }
            let (_, diagnostics) = read_pe_exports_with_diagnostics(&image).expect("as above");
            through_diagnostics.extend(diagnostics.entries.iter().map(|e| e.code));
        }
    }
    for (variant, code) in &wanted {
        assert!(
            through_notes.contains(code.as_str()),
            "LoadNote::{variant} ({code}) is taken by the export walk and no leniency fixture reaches it through rdex::facts::read_pe_exports_with_notes_typed: {through_notes:?}"
        );
        assert!(
            through_diagnostics.contains(code.as_str()),
            "LoadNote::{variant} ({code}) does not reach rdex::facts::read_pe_exports_with_diagnostics: {through_diagnostics:?}"
        );
        // The memory reader too, code by code (R25 review, item 6): since
        // R25.4 a run of held zeros gives the same PE1014 and PE1016 a
        // source that knows its zero fill gives.
        assert!(
            through_memory.contains(code.as_str()),
            "LoadNote::{variant} ({code}) does not reach rdex::facts::read_pe_exports_from_memory_with_notes_typed: {through_memory:?}"
        );
    }
}

/// A process holding exactly one module: the fixture, at its own base.
struct OneModule {
    base: u64,
    size: u64,
}

impl rdex::ProcessTrait for OneModule {
    fn get_module_by_name(&self, _name: &str) -> Option<rdex::ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<rdex::ModuleInfo> {
        vec![rdex::ModuleInfo {
            name: "aliases.dll".into(),
            base_address: self.base,
            size: self.size,
            path: None,
        }]
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> anyhow::Result<rdex::process_trait::VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        Ok(0)
    }
    fn get_architecture(&self) -> rdex::ProcessArchitecture {
        rdex::ProcessArchitecture::X64
    }
}

/// Task R25.4: a run of names inside the tables whose two slots lie in zero
/// fill is read once — one alias, `MZ` — and counted in one `PE1016` note,
/// through the file reader and through the memory reader alike.
#[test]
fn a_run_of_names_in_zero_fill_is_one_alias_and_one_note() {
    for is_64_bit in [true, false] {
        let fixture = leniency_fixtures(is_64_bit)
            .into_iter()
            .find(|f| f.name == "names_repeat_in_zero_fill")
            .expect("the fixture exists");
        let image = PeImage::load(&fixture.file).expect("the fixture loads");
        let (exports, notes) = read_pe_exports_with_notes_typed(&image).expect("the exports read");
        let names: Vec<&str> = exports[0].names().collect();
        assert_eq!(names, vec!["Alpha", "Beta", "MZ", "Omega", "Zeta"]);
        let repeated: Vec<&LoadNote> = notes.iter().filter(|n| n.code() == "PE1016").collect();
        assert_eq!(repeated.len(), 1, "{notes:?}");
        assert!(
            repeated[0]
                .to_string()
                .contains("895 export name(s) from name index 3"),
            "{}",
            repeated[0]
        );
        let (from_memory, _) =
            read_pe_exports_from_memory_with_notes_typed(&mapped(&image), image.base())
                .expect("from memory");
        assert_eq!(from_memory, exports, "is_64_bit = {is_64_bit}");
    }
}

/// Task R25.4: on every finding of the interior-zero-fill class, the file
/// reader over the lenient load and the memory reader over the same image's
/// bytes answer the same exports and the same notes. Two of them
/// (`c5e9b88c`, `e7174bbb`) declare an export directory whose size runs past
/// `SizeOfImage`: the lenient load dropped that slot, so the file reader
/// answered nothing while the memory reader walked the tables; the host
/// reads such a directory (`loader_parity_oracle.rs`,
/// `an_export_directory_size_past_the_image_is_read_as_the_host_reads_it`),
/// and the slot is kept now (`PE0135`).
#[test]
fn both_export_readers_agree_on_the_interior_zero_fill_findings() {
    use remu64::memory::{MemoryTrait as _, Permission};
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_regressions/pe_image");
    let mut compared = 0;
    let mut refused = 0;
    for entry in std::fs::read_dir(dir).expect("the findings").flatten() {
        let path = entry.path();
        if !path
            .to_string_lossy()
            .contains("export-names-over-interior-zero-fill")
        {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let (image, _) = PeImage::load_lenient(&bytes).expect("a lenient load");
        let from_file = read_pe_exports_with_notes_typed(&image);
        // The memory holds what the host would map: every page the image
        // claims, and not the space no section's page-rounded size claims
        // (`Chunk::Unmapped`, reserved and unreadable on the host — task
        // ARCH-AUDIT-2a0 fix round 1; this mapped the whole `SizeOfImage`
        // as zeros before).
        let mut memory = OwnedMemory::new();
        let flat = image.image().to_flat();
        for page in (0..flat.len()).step_by(0x1000) {
            if matches!(
                rdex::facts::ByteSource::chunk_at(&image, page as u64, 1),
                rdex::facts::Chunk::Unmapped(_)
            ) {
                continue;
            }
            let len = 0x1000.min(flat.len() - page);
            let at = image.base() + page as u64;
            memory
                .map(at, len, Permission::READ | Permission::WRITE)
                .unwrap();
            memory.write(at, &flat[page..page + len]).unwrap();
        }
        let from_memory = read_pe_exports_from_memory_with_notes_typed(&memory, image.base());
        // A table in unmapped space is refused by both doors; the image's
        // name and the backing's sentence are each door's own.
        if let (
            Err(rdex::facts::PeExportsError::Unreadable {
                what: file_what,
                rva: file_rva,
                ..
            }),
            Err(rdex::facts::PeExportsError::Unreadable {
                what: memory_what,
                rva: memory_rva,
                ..
            }),
        ) = (&from_file, &from_memory)
        {
            assert_eq!(
                (file_what, file_rva),
                (memory_what, memory_rva),
                "{}",
                path.display()
            );
            refused += 1;
            compared += 1;
            continue;
        }
        assert_eq!(from_file, from_memory, "{}", path.display());
        // R25 review item 9: what the walk gives follows the bytes the
        // tables hold plus one a run, in both readers, however many names
        // the directory declares.
        let bound = held_names_bound(&image) + runs(&from_file);
        for (door, answer) in [("file", &from_file), ("memory", &from_memory)] {
            let (exports, notes) = answer.as_ref().expect("the exports read");
            let names: usize = exports.iter().map(|e| e.names().count()).sum();
            let slot0 = exports.first().map_or(0, |e| e.aliases.len());
            assert!(
                slot0 <= bound && names <= bound && notes.len() <= bound + 8,
                "{}: the {door} reader gave slot 0 {slot0} aliases, {names} names and {} notes, over the bound of {bound} (runs + names the tables hold)",
                path.display(),
                notes.len()
            );
        }
        compared += 1;
    }
    assert_eq!(compared, 10, "the nine findings and the 983K-name input");
    // Every one of the ten reads its tables into space past the last section
    // (`256c469e`: the name pointer table, RVA 0x2000..0x2300), where the host
    // maps nothing: since task ARCH-AUDIT-2a0 fix round 1 both doors refuse
    // them `Unreadable` there, as the host would fault, where they walked
    // zeros before. The bound below is then held by the refusal.
    assert_eq!(
        refused, 10,
        "the findings whose tables lie in unmapped space"
    );
}

/// R25 review item 4: an export directory kept with a size past the image
/// (`PE0135`) is not a data range to the end of the image. The function map
/// takes the directory's range as data, and the relocated-pointer rule
/// rejects a pointer into data; with the declared size every pointer target
/// above the directory was rejected. A code pointer above it must still be
/// offered.
#[test]
fn a_code_pointer_above_an_oversized_export_directory_is_still_offered() {
    use pe_fixture::{
        DATA_RVA, DIRECTORY_EXPORT, Fixture, IMAGE_REL_BASED_DIR64, IMAGE_SCN_CNT_CODE,
        IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, PREFERRED_BASE_64, RDATA_RVA, Section, write32,
    };
    let offered = |directory_size: u32| -> bool {
        // `.rdata`: the export directory (one slot, `Alpha`) and, at +0x100,
        // a relocated pointer to `.code2`, a code section above it.
        let mut rdata = vec![0u8; 0x200];
        write32(&mut rdata, 16, 1); // Base
        write32(&mut rdata, 20, 1); // NumberOfFunctions
        write32(&mut rdata, 28, RDATA_RVA + 0x40); // AddressOfFunctions
        write32(&mut rdata, 0x40, TEXT_RVA);
        rdata[0x100..0x108]
            .copy_from_slice(&(PREFERRED_BASE_64 + u64::from(DATA_RVA)).to_le_bytes());
        let mut code = pe_fixture::Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        let mut target = pe_fixture::Asm::at(DATA_RVA);
        target.zero_eax().ret();
        let file = Fixture::x64()
            .host_loadable()
            .section(Section::text(code.finish()))
            .section(Section::rdata(rdata))
            .section(Section::new(
                ".code2",
                DATA_RVA,
                IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
                target.finish(),
            ))
            .directory(DIRECTORY_EXPORT, RDATA_RVA, directory_size)
            .reloc_block_raw(RDATA_RVA, 0xc, &[(IMAGE_REL_BASED_DIR64, 0x100), (0, 0)])
            .build();
        let (image, diagnostics) = PeImage::load_lenient(&file).expect("a lenient load");
        assert_eq!(
            diagnostics.by_code("PE0135").is_empty(),
            directory_size < 0x1000,
            "{diagnostics:?}"
        );
        let map = FunctionMap::of(&image, None);
        map.candidates().iter().any(|c| c.start == DATA_RVA)
            || map.functions().iter().any(|f| f.start == DATA_RVA)
    };
    assert!(offered(0x44), "the control: a directory of its own size");
    assert!(
        offered(0x2800_0040),
        "a code pointer above an export directory whose size runs past the image was rejected as data"
    );
}

/// How many `PE1014` and `PE1016` notes — runs counted, not read — a walk
/// gave.
fn runs(
    answer: &Result<(Vec<rdex::facts::PeExport>, Vec<LoadNote>), rdex::facts::PeExportsError>,
) -> usize {
    answer.as_ref().map_or(0, |(_, notes)| {
        notes
            .iter()
            .filter(|n| matches!(n.code(), "PE1014" | "PE1016"))
            .count()
    })
}

/// An upper bound on the name positions whose slots `image` holds: the held
/// bytes of the name pointer table over 4, of the ordinal table over 2, and
/// two a held piece for the entries a piece's edges cut.
fn held_names_bound(image: &PeImage) -> usize {
    use rdex::facts::{ByteSource as _, Chunk};
    let Some((directory, _)) = image.data_directory(0) else {
        return 0;
    };
    let mut fields = [0u8; 40];
    if image.read_into(u64::from(directory), &mut fields).is_err() {
        return 0;
    }
    let field = |at: usize| u32::from_le_bytes(fields[at..at + 4].try_into().unwrap());
    let (count, names, ordinals) = (field(24), field(32), field(36));
    let held = |at: u32, width: u64| -> usize {
        let mut bytes = 0usize;
        let mut pieces = 0usize;
        for chunk in image.chunks(u64::from(at), width * u64::from(count)) {
            if let Chunk::Held(held) = chunk {
                bytes += held.len();
                pieces += 1;
            }
        }
        bytes / width as usize + 2 * pieces
    };
    held(names, 4) + held(ordinals, 2) + 2
}
