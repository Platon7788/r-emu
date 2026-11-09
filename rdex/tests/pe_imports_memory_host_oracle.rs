//! `read_pe_imports_from_memory` and `read_pe_delay_imports_from_memory`
//! held to the file readers over the modules of a **real dump** of this
//! process (task R2, VectRE request R2: "on a dump of a process with
//! notepad/kernelbase — the same imports `read_pe_imports` gives for the same
//! file from disk, accounting for bound/forwarded").
//!
//! # The reference
//!
//! The file on disk that the host loader mapped: for every module of a
//! full-memory dump whose path is under `System32`, the file is read with
//! [`PeImage::load`] and [`read_pe_imports`] / [`read_pe_delay_imports`], and
//! the dump's copy — which the loader has bound, and whose delay-load slots
//! the delay helper has snapped wherever this process called one — with the
//! memory readers. The two must agree import for import: the same library
//! as spelled, the same name or ordinal, the same slot, the same order.
//! Every difference is classified by name, and the only class allowed is
//! the one the memory reader states itself — a descriptor with no lookup
//! table (`ImportNote::NoNameTable`), whose slots must be exactly the file's
//! slots of that descriptor. Any other difference fails the test naming the
//! module and the first entry that differs.
//!
//! `kernelbase.dll`, `kernel32.dll` and `ntdll.dll` must be among the
//! compared, as must a module with delay-load imports (`user32.dll` and
//! `shell32.dll` are loaded first so that there is one whatever this
//! binary happened to pull in). The printed line gives, per module, how
//! many imports name an API-set contract and how many name an export that
//! the declared DLL forwards — both reported as the image declares them,
//! which is what the equality with the file proves.
//!
//! A second dump, `MiniDumpNormal`, captures no module image but the header
//! page of three modules, offered through the writer's callback: there
//! every module must be refused by name — the three at their import
//! directory, the rest at their headers. A reader that returned an empty
//! list for a page it was not given would be the silent zero this crate
//! rules out.
//!
//! A third leg covers the one class of difference no `System32` module has
//! (measured: none of their 130,512 descriptors lacks a lookup table): a
//! fixture DLL importing five `kernel32` functions through a descriptor
//! with `OriginalFirstThunk == 0`, loaded by the host loader — which binds
//! it through `FirstThunk` — and dumped. The memory reader lists nothing
//! for it and notes the descriptor; the note's range, handed to
//! `rebuild_imports_from_memory`, resolves every slot, and every slot holds
//! what `GetProcAddress` answers for the name the file declares.
//!
//! Gate: `RDEX_REQUIRE_PE_IMPORTS_MEMORY_ORACLE=1` turns the skip on a host
//! that is not Windows on x86-64 into a failure; `cargo xtask gate` sets it.

mod dump_fixture;
mod host_files;
mod pe_fixture;

/// The strict-mode variable this oracle reads through
/// `dump_fixture::skip_unless_windows_x64`.
const STRICT: &str = "RDEX_REQUIRE_PE_IMPORTS_MEMORY_ORACLE";

#[test]
fn the_strict_variable_is_named_here() {
    assert!(STRICT.starts_with("RDEX_REQUIRE_"));
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::collections::BTreeMap;

    use rdex::pe_exports::PeExport;
    use rdex::pe_imports::{ImportName, ImportNote, PeImport, PeImportsError};
    use rdex::process_trait::{ModuleInfo, ProcessArchitecture};
    use rdex::{
        ApiSetMap, MinidumpLoader, PeImage, ProcessTrait, read_pe_delay_imports,
        read_pe_delay_imports_from_memory, read_pe_delay_imports_from_memory_typed,
        read_pe_exports_from_memory, read_pe_imports, read_pe_imports_from_memory,
        read_pe_imports_from_memory_with_notes, read_pe_imports_from_memory_with_notes_typed,
    };
    use remu64::memory::{CowMemory, MemoryTrait};

    use super::STRICT;
    use crate::dump_fixture::{
        self, MINIDUMP_NORMAL, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO, wide,
        win32,
    };

    /// One host leg at a time: each loads DLLs into this process and dumps
    /// it, and the third leg's fixture must not come and go under the
    /// others' dumps.
    static HOST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        HOST_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn bare(path: &str) -> String {
        path.rsplit(['\\', '/'])
            .next()
            .unwrap_or(path)
            .to_ascii_lowercase()
    }

    /// Load a system DLL into this process so the dump has it.
    fn load(name: &str) {
        // SAFETY: `wide` NUL-terminates; the handle is checked.
        let handle = unsafe { win32::LoadLibraryW(wide(name).as_ptr()) };
        assert!(!handle.is_null(), "LoadLibraryW({name})");
    }

    /// The file's imports against the dump's, every difference classified.
    /// Returns the number of slots the notes accounted for.
    fn compare(
        module: &str,
        file: &[PeImport],
        memory: &[PeImport],
        notes: &[ImportNote],
    ) -> usize {
        let in_note = |import: &PeImport| {
            notes.iter().any(|note| {
                note.iat_range().is_some_and(|(rva, size)| {
                    let end = u64::from(rva) + u64::from(size);
                    import.iat_rva >= rva && u64::from(import.iat_rva) < end
                })
            })
        };
        let noted: Vec<&PeImport> = file.iter().filter(|import| in_note(import)).collect();
        let named: Vec<&PeImport> = file.iter().filter(|import| !in_note(import)).collect();
        let declared: usize = notes
            .iter()
            .map(|note| match note {
                ImportNote::NoNameTable { slots, .. } => *slots as usize,
                other => panic!("{module}: a note this oracle does not classify: {other}"),
            })
            .sum();
        assert_eq!(
            noted.len(),
            declared,
            "{module}: the notes count {declared} slots with no lookup table, the file has {} imports in their ranges",
            noted.len()
        );
        if let Some(index) = named
            .iter()
            .zip(memory)
            .position(|(file, memory)| *file != memory)
        {
            panic!(
                "{module}: import {index} differs, unclassified: the file reads {:?}, the dump {:?}",
                named[index], memory[index]
            );
        }
        assert_eq!(
            named.len(),
            memory.len(),
            "{module}: the file lists {} imports with a lookup table, the dump {}",
            named.len(),
            memory.len()
        );
        declared
    }

    /// The export of `library` that `import` names, if the library is loaded.
    fn declared_export<'e>(
        exports: &'e BTreeMap<String, Vec<PeExport>>,
        library: &str,
        import: &PeImport,
    ) -> Option<&'e PeExport> {
        let list = exports.get(library)?;
        match &import.name {
            ImportName::Named(name) => list.iter().find(|e| e.name.as_deref() == Some(name)),
            ImportName::Ordinal(ordinal) => list.iter().find(|e| e.ordinal == *ordinal),
        }
    }

    #[test]
    fn every_system32_module_of_a_full_dump_reads_the_imports_its_file_declares() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        load("user32.dll");
        load("shell32.dll");
        let path = dump_fixture::dump_directory("rdex-imports-memory-").join("full.dmp");
        dump_fixture::write_dump(
            &path,
            MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO,
            Vec::new(),
        );
        let loader = MinidumpLoader::load(&path).unwrap();
        let modules: Vec<ModuleInfo> = ProcessTrait::list_modules(&loader);
        let memory = CowMemory::new(loader.create_memory().unwrap());
        let teb = loader.get_teb_address().unwrap();
        let peb = memory.read_u64(teb + 0x60).unwrap();
        let map = ApiSetMap::from_peb(&memory, peb, ProcessArchitecture::X64).unwrap();

        // Every loaded module's exports, by bare name, for the forwarder count.
        let by_name: BTreeMap<String, &ModuleInfo> =
            modules.iter().map(|m| (bare(&m.name), m)).collect();
        let exports: BTreeMap<String, Vec<PeExport>> = modules
            .iter()
            .filter_map(|m| {
                read_pe_exports_from_memory(&memory, m.base_address)
                    .ok()
                    .map(|list| (bare(&m.name), list))
            })
            .collect();

        let system32 = r"c:\windows\system32\";
        let mut lines = Vec::new();
        let mut compared: Vec<String> = Vec::new();
        let (mut imports_total, mut delay_total, mut contracts, mut forwarded, mut noted) =
            (0usize, 0usize, 0usize, 0usize, 0usize);
        let mut delay_modules = 0usize;
        for module in &modules {
            if !module.name.to_ascii_lowercase().starts_with(system32) {
                continue;
            }
            let name = bare(&module.name);
            let bytes = crate::host_files::read_or_panic(&module.name);
            let image = PeImage::load(&bytes).unwrap_or_else(|error| panic!("{name}: {error:#}"));
            let file = read_pe_imports(&image).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            let (from_memory, notes) =
                read_pe_imports_from_memory_with_notes(&memory, module.base_address)
                    .unwrap_or_else(|error| panic!("{name}: {error:#}"));
            assert_eq!(
                read_pe_imports_from_memory(&memory, module.base_address).unwrap(),
                from_memory,
                "{name}: the two doors"
            );
            noted += compare(&name, &file, &from_memory, &notes);

            let delay_file = read_pe_delay_imports(&image).unwrap();
            let delay_memory = read_pe_delay_imports_from_memory(&memory, module.base_address)
                .unwrap_or_else(|error| panic!("{name}: delay-load: {error:#}"));
            if let Some(index) = delay_file
                .iter()
                .zip(&delay_memory)
                .position(|(f, m)| f != m)
            {
                panic!(
                    "{name}: delay-load import {index} differs: the file reads {:?}, the dump {:?}",
                    delay_file[index], delay_memory[index]
                );
            }
            assert_eq!(
                delay_file.len(),
                delay_memory.len(),
                "{name}: delay-load count"
            );
            if !delay_memory.is_empty() {
                delay_modules += 1;
            }

            // As declared: contracts stay contracts, and a forwarded name
            // stays the name the image imported.
            let mut module_contracts = 0usize;
            let mut module_forwarded = 0usize;
            for import in from_memory.iter().chain(&delay_memory) {
                let library = if ApiSetMap::is_contract_name(&import.library) {
                    module_contracts += 1;
                    match map.resolve(&import.library, Some(&name)) {
                        Some(host) => host.to_ascii_lowercase(),
                        None => continue,
                    }
                } else {
                    import.library.to_ascii_lowercase()
                };
                if !by_name.contains_key(&library) {
                    continue;
                }
                if declared_export(&exports, &library, import).is_some_and(PeExport::is_forward) {
                    module_forwarded += 1;
                }
            }
            contracts += module_contracts;
            forwarded += module_forwarded;
            imports_total += from_memory.len();
            delay_total += delay_memory.len();
            lines.push(format!(
                "{name}: {} imports and {} delay-load, {module_contracts} of them naming an API-set contract and {module_forwarded} a forwarded export, {} noted",
                from_memory.len(),
                delay_memory.len(),
                notes.len()
            ));
            compared.push(name);
        }

        for required in ["ntdll.dll", "kernel32.dll", "kernelbase.dll"] {
            assert!(
                compared.iter().any(|name| name == required),
                "{required} was not among the compared modules: {compared:?}"
            );
        }
        assert!(
            delay_modules >= 1,
            "no compared module has delay-load imports: {compared:?}"
        );
        // Floors, not pins: this process's module set depends on the host.
        assert!(
            imports_total >= 500,
            "only {imports_total} imports compared"
        );
        assert!(
            delay_total >= 50,
            "only {delay_total} delay-load imports compared"
        );
        eprintln!(
            "imports from memory (full dump): {} System32 modules, {imports_total} imports and {delay_total} delay-load imports equal to the files' ({delay_modules} modules with delay-load), {contracts} naming an API-set contract and {forwarded} a forwarded export, all as declared; {noted} slots noted without a lookup table\n  {}",
            compared.len(),
            lines.join("\n  ")
        );
    }

    /// `MiniDumpNormal` captures no module image — except, here, the header
    /// page of three modules, offered through the writer's callback. Every
    /// module is refused by name: the three whose headers the dump holds
    /// because their import directory is on a page it does not
    /// (`Unreadable`), the rest at the header walk (`Headers`). Never an
    /// empty list for pages the dump does not hold.
    #[test]
    fn a_dump_without_the_module_images_refuses_every_module_by_name() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let header_only: Vec<(String, u64)> = ["kernel32.dll", "kernelbase.dll", "user32.dll"]
            .iter()
            .map(|name| {
                // SAFETY: `wide` NUL-terminates; each is already loaded, so
                // this only returns its base.
                let handle = unsafe { win32::LoadLibraryW(wide(name).as_ptr()) };
                assert!(!handle.is_null(), "LoadLibraryW({name})");
                (name.to_string(), handle as u64)
            })
            .collect();
        let path = dump_fixture::dump_directory("rdex-imports-memory-").join("normal.dmp");
        dump_fixture::write_dump(
            &path,
            MINIDUMP_NORMAL,
            header_only
                .iter()
                .map(|(_, base)| (*base, 0x1000))
                .collect(),
        );
        let loader = MinidumpLoader::load(&path).unwrap();
        let modules: Vec<ModuleInfo> = ProcessTrait::list_modules(&loader);
        let memory = CowMemory::new(loader.create_memory().unwrap());
        let mut kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
        for module in &modules {
            let name = bare(&module.name);
            let headers_captured = header_only
                .iter()
                .any(|(_, base)| *base == module.base_address);
            let error = read_pe_imports_from_memory_with_notes_typed(&memory, module.base_address)
                .err()
                .unwrap_or_else(|| {
                    panic!("{name}: read from a dump that holds none of its import pages")
                });
            let kind = match (&error, headers_captured) {
                (PeImportsError::Headers { .. }, false) => "headers",
                (PeImportsError::Unreadable { what, .. }, true) => {
                    assert!(what.contains("descriptor 0"), "{name}: {error}");
                    "unreadable"
                }
                (other, _) => panic!(
                    "{name} (header page captured: {headers_captured}): refused, but not for the missing pages: {other}"
                ),
            };
            *kinds.entry(kind).or_default() += 1;
            let delay = read_pe_delay_imports_from_memory_typed(&memory, module.base_address)
                .err()
                .unwrap_or_else(|| {
                    panic!("{name}: delay-load read from a dump that holds none of its pages")
                });
            match (&delay, headers_captured) {
                (PeImportsError::Headers { .. }, false) => {}
                (PeImportsError::Unreadable { what, .. }, true) => {
                    assert!(what.contains("delay-load descriptor 0"), "{name}: {delay}");
                }
                (other, _) => panic!(
                    "{name} (header page captured: {headers_captured}): the delay-load reader refused, but not for the missing pages: {other}"
                ),
            }
        }
        assert_eq!(
            kinds.get("unreadable"),
            Some(&header_only.len()),
            "every module whose header page was captured is refused at its import directory: {kinds:?}"
        );
        assert!(modules.len() >= 3, "{} modules", modules.len());
        eprintln!(
            "imports from memory (MiniDumpNormal + three header pages): {} modules, every one refused: {kinds:?}",
            modules.len()
        );
    }

    /// Leg 3: a descriptor with no lookup table, bound by the host loader.
    #[test]
    fn a_host_bound_descriptor_without_a_lookup_table_is_noted_and_its_range_rebuilds() {
        use crate::pe_fixture::{
            DIRECTORY_IAT, Fixture, Library, RDATA_RVA, Section, Wanted, build_import_blob,
        };
        use rdex::rebuild_imports_from_memory;

        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let names = [
            "GetLastError",
            "SetLastError",
            "Sleep",
            "GetTickCount",
            "HeapAlloc",
        ];
        let wants: Vec<Wanted> = names.iter().map(|name| Wanted::Name(name)).collect();
        let blob = build_import_blob(RDATA_RVA, 8, &[Library::new("KERNEL32.dll", &wants)])
            .without_lookup_tables();
        let file = Fixture::x64()
            .host_loadable()
            .section(Section::text(vec![0xC3; 0x40]))
            .imports(&blob)
            .directory(DIRECTORY_IAT, blob.iat_rva, blob.iat_size)
            .build();
        let from_file = read_pe_imports(&PeImage::load(&file).unwrap()).unwrap();
        assert_eq!(
            from_file.len(),
            names.len(),
            "the file names every slot out of FirstThunk"
        );

        let dir = dump_fixture::dump_directory("rdex-imports-memory-");
        let dll = dir.join("no-lookup-table.dll");
        std::fs::write(&dll, &file).unwrap();
        // SAFETY: NUL-terminated; released at the end.
        let loaded = unsafe { win32::LoadLibraryW(wide(&dll.to_string_lossy()).as_ptr()) };
        assert!(
            !loaded.is_null(),
            "LoadLibraryW refused the fixture: {}",
            unsafe { win32::GetLastError() }
        );
        let base = loaded as u64;
        let path = dir.join("no-lookup-table.dmp");
        dump_fixture::write_dump(
            &path,
            MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO,
            Vec::new(),
        );
        // The loader's own answers, while the fixture is still loaded.
        let expected: Vec<u64> = names
            .iter()
            .map(|name| {
                let c = std::ffi::CString::new(*name).unwrap();
                dump_fixture::system_export("kernel32.dll", &c) as u64
            })
            .collect();
        // SAFETY: released once; nothing reads the fixture after this.
        unsafe { ffi::FreeLibrary(loaded) };

        let loader = MinidumpLoader::load(&path).unwrap();
        let modules: Vec<ModuleInfo> = ProcessTrait::list_modules(&loader);
        let memory = CowMemory::new(loader.create_memory().unwrap());
        assert!(
            modules.iter().any(|m| m.base_address == base),
            "the dump lists the fixture at {base:#x}"
        );
        let (imports, notes) = read_pe_imports_from_memory_with_notes(&memory, base).unwrap();
        assert!(
            imports.is_empty(),
            "nothing is named from a bound IAT: {imports:?}"
        );
        let [note] = notes.as_slice() else {
            panic!("one note, not {notes:?}");
        };
        assert_eq!(
            note,
            &ImportNote::NoNameTable {
                library: "KERNEL32.dll".to_string(),
                descriptor: 0,
                first_thunk: blob.iat_rva,
                slots: names.len() as u32,
                slot_width: 8,
            }
        );
        assert_eq!(
            compare("the fixture", &from_file, &imports, &notes),
            names.len()
        );

        let exports_of = |module: u64| read_pe_exports_from_memory(&memory, module).ok();
        let (rebuilt, unresolved) = rebuild_imports_from_memory(
            &memory,
            base,
            note.iat_range().unwrap(),
            &modules,
            &exports_of,
        )
        .unwrap();
        assert!(unresolved.is_empty(), "{unresolved:?}");
        assert_eq!(rebuilt.len(), names.len());
        let mut lines = Vec::new();
        for ((import, declared), address) in rebuilt.iter().zip(&from_file).zip(&expected) {
            assert_eq!(import.iat_rva, declared.iat_rva);
            let value = memory.read_u64(base + u64::from(import.iat_rva)).unwrap();
            assert_eq!(
                value, *address,
                "slot {:#x}: the dump holds {value:#x}, GetProcAddress(kernel32, {:?}) answers {address:#x}",
                import.iat_rva, declared.name
            );
            lines.push(format!(
                "{:?} -> {}!{:?}",
                declared.name, import.library, import.name
            ));
        }
        eprintln!(
            "imports from memory (no lookup table, host-bound): {note}\n  rebuilt by address: {}",
            lines.join(", ")
        );
    }

    /// One import as both readers are compared on: library, name or
    /// `#ordinal`, slot RVA.
    type Row = (String, String, u32);

    /// `object` 0.40's own import and delay-load readers over the raw file —
    /// the reader `read_pe_imports` used until task R2, and still a
    /// dependency: `Err` when it cannot read the tables.
    fn object_rows<Pe: object::read::pe::ImageNtHeaders>(
        bytes: &[u8],
        width: u32,
    ) -> Result<(Vec<Row>, Vec<Row>), String> {
        use object::LittleEndian as LE;
        use object::read::pe::{ImageThunkData, Import, PeFile};
        let file = PeFile::<Pe>::parse(bytes).map_err(|e| format!("parse: {e}"))?;
        let text = |import: Import<'_>| match import {
            Import::Ordinal(ordinal) => format!("#{ordinal}"),
            Import::Name(_, name) => String::from_utf8_lossy(name).into_owned(),
        };
        let mut imports = Vec::new();
        if let Some(table) = file
            .import_table()
            .map_err(|e| format!("import table: {e}"))?
        {
            let mut descriptors = table
                .descriptors()
                .map_err(|e| format!("descriptors: {e}"))?;
            while let Some(descriptor) = descriptors.next().map_err(|e| format!("chain: {e}"))? {
                let library = String::from_utf8_lossy(
                    table
                        .name(descriptor.name.get(LE))
                        .map_err(|e| format!("library: {e}"))?,
                )
                .into_owned();
                let first_thunk = descriptor.first_thunk.get(LE);
                let original = descriptor.original_first_thunk.get(LE);
                let mut thunks = table
                    .thunks(if original != 0 { original } else { first_thunk })
                    .map_err(|e| format!("thunks of {library}: {e}"))?;
                let mut index = 0u32;
                while let Some(thunk) = thunks
                    .next::<Pe>()
                    .map_err(|e| format!("thunk of {library}: {e}"))?
                {
                    let import = table.import::<Pe>(thunk).map_err(|e| {
                        format!("import of {library} at {:#x}: {e}", thunk.address())
                    })?;
                    imports.push((library.clone(), text(import), first_thunk + index * width));
                    index += 1;
                }
            }
        }
        let mut delay = Vec::new();
        if let Some(table) = file
            .delay_load_import_table()
            .map_err(|e| format!("delay table: {e}"))?
        {
            let mut descriptors = table
                .descriptors()
                .map_err(|e| format!("delay descriptors: {e}"))?;
            while let Some(descriptor) = descriptors
                .next()
                .map_err(|e| format!("delay chain: {e}"))?
            {
                let library = String::from_utf8_lossy(
                    table
                        .name(descriptor.dll_name_rva.get(LE))
                        .map_err(|e| format!("delay library: {e}"))?,
                )
                .into_owned();
                let iat = descriptor.import_address_table_rva.get(LE);
                let mut thunks = table
                    .thunks(descriptor.import_name_table_rva.get(LE))
                    .map_err(|e| format!("delay thunks of {library}: {e}"))?;
                let mut index = 0u32;
                while let Some(thunk) = thunks
                    .next::<Pe>()
                    .map_err(|e| format!("delay thunk of {library}: {e}"))?
                {
                    let import = table
                        .import::<Pe>(thunk)
                        .map_err(|e| format!("delay import of {library}: {e}"))?;
                    delay.push((library.clone(), text(import), iat + index * width));
                    index += 1;
                }
            }
        }
        Ok((imports, delay))
    }

    fn our_rows(imports: &[PeImport]) -> Vec<Row> {
        imports
            .iter()
            .map(|import| {
                let name = match &import.name {
                    ImportName::Named(name) => name.clone(),
                    ImportName::Ordinal(ordinal) => format!("#{ordinal}"),
                };
                (import.library.clone(), name, import.iat_rva)
            })
            .collect()
    }

    /// Leg 4 (R2 fix round 1, I3): the core that replaced `object`'s import
    /// reader, held to it over every System32 and SysWOW64 image both can
    /// read. Every import and delay-load import must match, entry for entry;
    /// the five answers the core changed on purpose (whole-zero terminator,
    /// `ThunkNotAnRva`, `NameTooLong`, `EmptyImportName`,
    /// `BoundWithoutLookupTable`) are counted by name, and on these shipped
    /// images every count must be 0. An image `object` cannot read, or
    /// `PeImage::load` refuses, is counted and left out; one the core
    /// refuses and `object` reads fails the test naming the refusal.
    #[test]
    fn the_core_reads_what_objects_import_reader_reads_on_every_system_image() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let started = std::time::Instant::now();
        let mut lines = Vec::new();
        let mut longest_name = (0usize, String::new());
        let mut longest_library = (0usize, String::new());
        // Ceilings on what the comparison leaves out (R2 re-review, N1): a
        // file `fs::read` cannot open and an image `PeImage::load` refuses
        // are skipped, so each is capped at the count measured on this host;
        // `object` failing to read one is not allowed at all.
        // measured: 2026-09-24, System32 0 unreadable and 42 refused by
        // PeImage::load, SysWOW64 0 unreadable and 11 refused.
        // measured: 2026-11-07, after the Windows update of that day (build
        // 26200.9711): System32 0 unreadable and 44 refused, every one a
        // managed (IL) image, as many as pe_resource_facts_host_oracle
        // compares through the byte seam alone; SysWOW64 0 unreadable and 18
        // refused, 12 managed images and six 8,960-byte 16-bit stubs that
        // arrived with the update (compobj, ole2, ole2disp, ole2nls, storage,
        // typelib).
        const LEFT_OUT: [(&str, usize, usize); 2] = [
            (r"C:\Windows\System32", 0, 44),
            (r"C:\Windows\SysWOW64", 0, 18),
        ];
        for (dir, unreadable_cap, unloadable_cap) in LEFT_OUT {
            let (mut files, mut compared, mut unloadable, mut object_refused) =
                (0usize, 0usize, 0usize, 0usize);
            let mut unread = crate::host_files::HostFiles::new();
            let (mut rows, mut delay_rows) = (0usize, 0usize);
            let mut declared: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    let name = path.to_string_lossy().to_ascii_lowercase();
                    name.ends_with(".dll") || name.ends_with(".exe")
                })
                .collect();
            entries.sort();
            for path in entries {
                files += 1;
                let Some(bytes) = unread.read(&path) else {
                    continue;
                };
                let Ok(image) = PeImage::load(&bytes) else {
                    unloadable += 1;
                    continue;
                };
                let reference = if image.is_64_bit() {
                    object_rows::<object::pe::ImageNtHeaders64>(&bytes, 8)
                } else {
                    object_rows::<object::pe::ImageNtHeaders32>(&bytes, 4)
                };
                let Ok((object_imports, object_delay)) = reference else {
                    object_refused += 1;
                    continue;
                };
                let name = path.display().to_string();
                let ours = match rdex::read_pe_imports_typed(&image) {
                    Ok(ours) => ours,
                    Err(error) => {
                        let class = match error {
                            PeImportsError::ThunkNotAnRva { .. } => "ThunkNotAnRva",
                            PeImportsError::NameTooLong { .. } => "NameTooLong",
                            PeImportsError::EmptyImportName { .. } => "EmptyImportName",
                            PeImportsError::BoundWithoutLookupTable { .. } => {
                                "BoundWithoutLookupTable"
                            }
                            other => {
                                panic!("{name}: the core refuses what object reads: {other}")
                            }
                        };
                        *declared.entry(class).or_default() += 1;
                        continue;
                    }
                };
                let ours_delay = rdex::read_pe_delay_imports_typed(&image)
                    .unwrap_or_else(|error| panic!("{name}: delay-load: {error}"));
                for import in ours.iter().chain(&ours_delay) {
                    if let ImportName::Named(text) = &import.name
                        && text.len() > longest_name.0
                    {
                        longest_name = (text.len(), format!("{name}: {text}"));
                    }
                    if import.library.len() > longest_library.0 {
                        longest_library =
                            (import.library.len(), format!("{name}: {}", import.library));
                    }
                }
                for (what, ours, theirs) in [
                    ("imports", our_rows(&ours), object_imports),
                    ("delay-load imports", our_rows(&ours_delay), object_delay),
                ] {
                    if ours != theirs {
                        // The one declared class that shows as a longer list:
                        // object stops at a thunk whose low 31 bits are zero.
                        if theirs.len() < ours.len() && ours.starts_with(&theirs) {
                            *declared.entry("WholeZeroTerminator").or_default() += 1;
                            continue;
                        }
                        let first = ours.iter().zip(&theirs).position(|(a, b)| a != b);
                        panic!(
                            "{name}: {what} differ ({} ours, {} object's), first at {first:?}: ours {:?}, object's {:?}",
                            ours.len(),
                            theirs.len(),
                            first.and_then(|i| ours.get(i)),
                            first.and_then(|i| theirs.get(i))
                        );
                    }
                }
                rows += ours.len();
                delay_rows += ours_delay.len();
                compared += 1;
            }
            assert!(
                compared >= 1000,
                "{dir}: only {compared} images compared; {}",
                unread.report()
            );
            assert_eq!(
                object_refused, 0,
                "{dir}: object 0.40 could not read {object_refused} images the core read, so they were compared with nothing"
            );
            unread.assert_at_most(
                unreadable_cap,
                &format!("{dir} (cap measured on 2026-09-24)"),
            );
            assert!(
                unloadable <= unloadable_cap,
                "{dir}: PeImage::load refused {unloadable} images, above the {unloadable_cap} measured on 2026-09-24; each is an image left out of the comparison"
            );
            assert!(
                declared.values().all(|&count| count == 0),
                "{dir}: a declared class on a shipped image: {declared:?}"
            );
            lines.push(format!(
                "{dir}: {files} files ({}), {compared} compared ({rows} imports and {delay_rows} delay-load imports equal to object's), {unloadable} refused by PeImage::load, {object_refused} object could not read, declared classes {declared:?}",
                unread.summary()
            ));
        }
        eprintln!(
            "imports core vs object 0.40 ({:.1} s):\n  {}\n  longest import name: {} bytes ({})\n  longest library name: {} bytes ({})",
            started.elapsed().as_secs_f64(),
            lines.join("\n  "),
            longest_name.0,
            longest_name.1,
            longest_library.0,
            longest_library.1
        );
    }

    #[allow(non_snake_case)]
    mod ffi {
        unsafe extern "system" {
            pub fn FreeLibrary(module: *mut std::ffi::c_void) -> i32;
        }
    }
}
