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
                note.iat_range()
                    .is_some_and(|(rva, size)| import.iat_rva >= rva && import.iat_rva < rva + size)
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
            let bytes = std::fs::read(&module.name)
                .unwrap_or_else(|error| panic!("{}: {error}", module.name));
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
            assert!(
                read_pe_delay_imports_from_memory_typed(&memory, module.base_address).is_err(),
                "{name}: delay-load read from a dump that holds none of its pages"
            );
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

    #[allow(non_snake_case)]
    mod ffi {
        unsafe extern "system" {
            pub fn FreeLibrary(module: *mut std::ffi::c_void) -> i32;
        }
    }
}
