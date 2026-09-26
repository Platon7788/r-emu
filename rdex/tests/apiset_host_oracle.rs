//! The API-set map, forwarders followed to the end, and a full dump's
//! memory served without a copy — each held to this host (wave 6 task 7,
//! VectRE items 15 and 22).
//!
//! **The reference is the process itself.** `PEB.ApiSetMap` of this test
//! process points at the map the kernel mapped in, and
//! `C:\Windows\System32\apisetschema.dll` is the file it came from: the two
//! must read as one map, entry for entry. `LoadLibraryW(contract)` +
//! `GetModuleFileNameW` is what the loader really does with a contract, and
//! [`rdex::ApiSetMap::resolve`] must say the same DLL. `GetProcAddress` is
//! what the loader does with a forwarder — it follows it to the end — and
//! [`rdex::resolve_forwarder`]'s end must be the same address. And a
//! full-memory dump of this process is how item 22 is measured:
//! `Memory64List` regions are slices of the mapping, and the map read out
//! of the dump's PEB is the file's again.
//!
//! Rule 3: every comparison here is a relation with the host, not a second
//! statement of the reader's answer. The hash-table verification and the
//! hash-vs-linear cross-check are what make a wrong `HashFactor` or a
//! skipped name comparison red rather than quietly different.
//!
//! Gate: `RDEX_REQUIRE_APISET_ORACLE=1` turns the Windows-x86-64 skip into
//! a failure; `cargo xtask gate` sets it.

mod dump_fixture;

/// The calling thread's CPU clock (task GATEFLAKE-A).
mod thread_clock;

/// The strict-mode variable this oracle reads (through
/// `dump_fixture::skip_unless_windows_x64`).
const STRICT: &str = "RDEX_REQUIRE_APISET_ORACLE";

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_apiset_oracle_needs_a_windows_x86_64_host() {
    assert!(dump_fixture::skip_unless_windows_x64(STRICT));
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    use rdex::pe_exports::{PeExport, PeExportTarget};
    use rdex::process_trait::ProcessArchitecture;
    use rdex::{
        ApiSetMap, ForwarderResolution, ForwarderStop, MinidumpLoader, MinidumpMemory, PeImage,
        ProcessTrait, api_set_map_pointer, read_pe_exports, resolve_forwarder,
        resolve_forwarder_from_typed,
    };
    use remu64::error::AccessKind;
    use remu64::memory::MemoryTrait;

    use super::STRICT;
    use crate::dump_fixture::{
        self, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO, system_export, wide, win32,
    };

    type Handle = *mut c_void;

    #[allow(non_snake_case)]
    mod ffi {
        use super::Handle;
        use std::ffi::c_void;
        unsafe extern "system" {
            pub fn GetModuleFileNameW(module: Handle, name: *mut u16, len: u32) -> u32;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn ReadProcessMemory(
                process: Handle,
                address: *const c_void,
                buffer: *mut u8,
                len: usize,
                read: *mut usize,
            ) -> i32;
        }
    }

    const SCHEMA: &str = r"C:\Windows\System32\apisetschema.dll";

    /// The loader and the dump writer never run at once in this process —
    /// `imports_rebuild_test.rs` measured the deadlock (the writer suspends
    /// a thread inside `LoadLibraryW` and then needs the loader lock it
    /// holds); every test here that loads a library or writes the dump
    /// holds this for its body.
    static HOST_SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        HOST_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The three DLLs whose forwarders are all followed: the ones that
    /// forward most (`kernel32` to `ntdll` and to the contracts,
    /// `kernelbase` to `ntdll`, `advapi32` to `kernelbase` through the
    /// contracts and to `ntdll`).
    const FORWARDER_MODULES: [&str; 3] = [
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Windows\System32\kernelbase.dll",
        r"C:\Windows\System32\advapi32.dll",
    ];

    /// Twenty-four contracts across the families the loader resolves every
    /// day; the floor is twenty compared.
    const CONTRACTS: [&str; 24] = [
        "api-ms-win-core-heap-l1-1-0",
        "api-ms-win-core-heap-l2-1-0",
        "api-ms-win-core-memory-l1-1-0",
        "api-ms-win-core-processthreads-l1-1-0",
        "api-ms-win-core-file-l1-1-0",
        "api-ms-win-core-file-l2-1-0",
        "api-ms-win-core-string-l1-1-0",
        "api-ms-win-core-synch-l1-1-0",
        "api-ms-win-core-synch-l1-2-0",
        "api-ms-win-core-sysinfo-l1-1-0",
        "api-ms-win-core-libraryloader-l1-2-0",
        "api-ms-win-core-errorhandling-l1-1-0",
        "api-ms-win-core-handle-l1-1-0",
        "api-ms-win-core-localization-l1-2-0",
        "api-ms-win-core-registry-l1-1-0",
        "api-ms-win-core-rtlsupport-l1-1-0",
        "api-ms-win-core-debug-l1-1-0",
        "api-ms-win-core-profile-l1-1-0",
        "api-ms-win-core-util-l1-1-0",
        "api-ms-win-core-interlocked-l1-1-0",
        "api-ms-win-crt-runtime-l1-1-0",
        "api-ms-win-crt-string-l1-1-0",
        "api-ms-win-core-com-l1-1-0",
        "api-ms-win-security-base-l1-1-0",
    ];

    // =======================================================================
    // This process, read as guest memory
    // =======================================================================

    /// This process's own address space as a `MemoryTrait`, through
    /// `ReadProcessMemory` — so an unmapped address is an error, never a
    /// fault, and the reader under test sees the same interface it sees
    /// over a dump.
    struct SelfMemory;

    fn unmapped(addr: u64, size: usize, kind: AccessKind) -> remu64::error::EmulatorError {
        remu64::error::EmulatorError::UnmappedMemory {
            address: addr,
            size,
            kind,
        }
    }

    impl MemoryTrait for SelfMemory {
        fn find_region(&self, _: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
            None
        }
        fn find_region_mut(&mut self, _: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
            None
        }
        fn permissions(&self, _: u64) -> remu64::error::Result<remu64::memory::Permission> {
            Ok(remu64::memory::Permission::READ)
        }
        fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::error::Result<()> {
            let mut read = 0usize;
            // SAFETY: a host call over this process with a buffer of the
            // stated length; failure is reported, never a fault.
            let ok = unsafe {
                ffi::ReadProcessMemory(
                    win32::GetCurrentProcess(),
                    addr as usize as *const c_void,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut read,
                )
            };
            if ok == 0 || read != buf.len() {
                return Err(unmapped(addr, buf.len(), AccessKind::Read));
            }
            Ok(())
        }
        fn write(&mut self, addr: u64, data: &[u8]) -> remu64::error::Result<()> {
            Err(unmapped(addr, data.len(), AccessKind::Write))
        }
        fn write_code(&mut self, addr: u64, data: &[u8]) -> remu64::error::Result<()> {
            Err(unmapped(addr, data.len(), AccessKind::Write))
        }
        fn map(
            &mut self,
            addr: u64,
            size: usize,
            _: remu64::memory::Permission,
        ) -> remu64::error::Result<()> {
            Err(unmapped(addr, size, AccessKind::Write))
        }
        fn unmap(&mut self, addr: u64, size: usize) -> remu64::error::Result<()> {
            Err(unmapped(addr, size, AccessKind::Write))
        }
        fn protect(
            &mut self,
            addr: u64,
            size: usize,
            _: remu64::memory::Permission,
        ) -> remu64::error::Result<()> {
            Err(unmapped(addr, size, AccessKind::Write))
        }
    }

    /// The PEB base the kernel reports for this process.
    fn peb_base() -> u64 {
        #[repr(C)]
        #[derive(Default)]
        struct ProcessBasicInformation {
            exit_status: u32,
            _pad: u32,
            peb_base_address: u64,
            affinity_mask: u64,
            base_priority: u32,
            _pad2: u32,
            unique_process_id: u64,
            inherited_from: u64,
        }
        type Query = extern "system" fn(Handle, u32, *mut u8, u32, *mut u32) -> u32;
        // SAFETY: the documented signature; the buffer is sized for the
        // class asked for.
        let query: Query = unsafe {
            std::mem::transmute::<*const c_void, Query>(system_export(
                "ntdll.dll",
                c"NtQueryInformationProcess",
            ))
        };
        let mut information = ProcessBasicInformation::default();
        let mut written = 0u32;
        // SAFETY: as above.
        let status = unsafe {
            query(
                win32::GetCurrentProcess(),
                0,
                &mut information as *mut _ as *mut u8,
                size_of::<ProcessBasicInformation>() as u32,
                &mut written,
            )
        };
        assert_eq!(
            status, 0,
            "NtQueryInformationProcess(ProcessBasicInformation)"
        );
        information.peb_base_address
    }

    /// The base name of the module behind `handle`, lowercase.
    fn module_base_name(handle: Handle) -> String {
        let mut buffer = vec![0u16; 1024];
        // SAFETY: a host call with a buffer of the stated length.
        let len = unsafe { ffi::GetModuleFileNameW(handle, buffer.as_mut_ptr(), 1024) };
        assert!(
            len > 0 && (len as usize) < buffer.len(),
            "GetModuleFileNameW"
        );
        let path = String::from_utf16_lossy(&buffer[..len as usize]);
        path.rsplit('\\')
            .next()
            .unwrap_or(&path)
            .to_ascii_lowercase()
    }

    fn schema_file_map() -> ApiSetMap {
        let file = std::fs::read(SCHEMA).unwrap_or_else(|error| panic!("{SCHEMA}: {error}"));
        ApiSetMap::from_schema_file(&file).unwrap_or_else(|error| panic!("{SCHEMA}: {error:#}"))
    }

    fn process_map() -> ApiSetMap {
        let peb = peb_base();
        let pointer = api_set_map_pointer(&SelfMemory, peb, ProcessArchitecture::X64)
            .expect("PEB.ApiSetMap of this process");
        ApiSetMap::from_memory(&SelfMemory, pointer).expect("the map this process resolves through")
    }

    // =======================================================================
    // 1. The map: PEB == file, the hash table verifies, hash == linear
    // =======================================================================

    #[test]
    fn the_map_in_this_process_peb_equals_the_schema_file_entry_for_entry() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let from_peb = process_map();
        let from_file = schema_file_map();
        assert_eq!(from_peb.version, 6);
        assert_eq!(from_peb.entries.len(), from_file.entries.len());
        for (index, (a, b)) in from_peb.entries.iter().zip(&from_file.entries).enumerate() {
            assert_eq!(
                a, b,
                "entry {index} differs between the PEB's map and the file's"
            );
        }
        assert_eq!(from_peb.hash_table(), from_file.hash_table());
        assert_eq!(from_peb, from_file, "the two maps are one map");

        // The hash table is the rule stated in `apiset.rs`, entry for entry,
        // and sorted — a wrong `HashFactor` fails here on 981 counts.
        let mut previous = 0u32;
        let mut verified = 0usize;
        for &(hash, index) in from_file.hash_table() {
            let entry = &from_file.entries[index as usize];
            let prefix: String = entry
                .name
                .encode_utf16()
                .take(entry.hashed_units)
                .map(|u| char::from_u32(u32::from(u)).unwrap())
                .collect();
            assert_eq!(
                from_file.hash_of(&prefix),
                hash,
                "hash entry for `{}` (prefix `{prefix}`, factor {})",
                entry.name,
                from_file.hash_factor
            );
            assert!(hash >= previous, "the hash table is sorted by hash");
            previous = hash;
            verified += 1;
        }
        let multi = from_file
            .entries
            .iter()
            .filter(|e| e.values.len() > 1)
            .count();
        let empty = from_file
            .entries
            .iter()
            .filter(|e| e.default_host().is_none())
            .count();
        let importers: BTreeSet<&str> = from_file
            .entries
            .iter()
            .flat_map(|e| e.values.iter().skip(1).map(|(who, _)| who.as_str()))
            .collect();
        let max_values = from_file
            .entries
            .iter()
            .map(|e| e.values.len())
            .max()
            .unwrap_or(0);
        assert!(verified >= 500, "only {verified} hash entries verified");
        assert!(multi >= 1 && empty >= 1);
        assert!(max_values <= 64);
        eprintln!(
            "apiset oracle: PEB map == apisetschema.dll on {} entries; version {}, HashFactor {}, {verified} hash entries verified and sorted, {multi} entries with more than one value (importers: {importers:?}), {empty} entries with no host, widest entry {max_values} values",
            from_file.entries.len(),
            from_file.version,
            from_file.hash_factor
        );
    }

    /// What the entry check costs on the real map (fix round 3, R6): the
    /// schema is read whole, with every invariant established, and the
    /// wall-clock cost of the read is printed so the decision to run
    /// `check_entries` on **both** doors rests on a number rather than on
    /// "negligible".
    ///
    /// Not a ratchet — a wall-clock figure on a shared host is not one
    /// (the project's own rule about `cargo xtask bench`). The assertion
    /// is a ceiling three orders of magnitude above the measurement, so it
    /// catches an accidental quadratic and nothing else.
    #[test]
    fn the_entry_check_costs_a_pass_over_the_names() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let file = std::fs::read(SCHEMA).unwrap_or_else(|error| panic!("{SCHEMA}: {error}"));
        // Warm the page cache and the allocator before the measured runs.
        let map = ApiSetMap::from_schema_file(&file).expect("the schema reads");
        let entries = map.entries.len();
        let units: usize = map
            .entries
            .iter()
            .map(|entry| entry.hashed_units)
            .sum::<usize>();

        const RUNS: u32 = 20;
        // Judged on this thread's CPU time, not the wall clock (task
        // GATEFLAKE-A): the read runs on this thread alone, and a ceiling
        // on the wall clock also asks whether a busy host let it run.
        let start = crate::thread_clock::Stopwatch::start();
        for _ in 0..RUNS {
            let parsed = ApiSetMap::from_schema_file(&file).expect("the schema reads");
            std::hint::black_box(&parsed);
        }
        let per_read = start.cpu() / RUNS;
        let per_read_wall = start.wall() / RUNS;
        eprintln!(
            "apiset oracle (fix round 3): the whole schema — {entries} entries, {units} hashed UTF-16 units — reads with every invariant checked in {per_read:?} of this thread's CPU per read ({per_read_wall:?} wall), averaged over {RUNS} reads. `check_entries` is one pass over those units on top of the parse, on both construction doors."
        );
        assert!(
            per_read < std::time::Duration::from_millis(250),
            "reading the schema took {per_read:?} of this thread's CPU, which is far above the measured cost — an accidental quadratic in check_entries or check_hash_table would look like this"
        );
    }

    /// Rule 3's hook: the hash lookup and a linear scan over every name
    /// answer the same entry for every name the map holds — spelled as the
    /// map spells it, uppercased, with `.dll`, and with another version.
    #[test]
    fn the_hash_lookup_equals_the_linear_scan_for_every_entry() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let map = schema_file_map();
        let mut compared = 0usize;
        for entry in &map.entries {
            let other_version = format!("{}-9", &entry.name[..entry.name.rfind('-').unwrap()]);
            for spelling in [
                entry.name.clone(),
                entry.name.to_ascii_uppercase(),
                format!("{}.dll", entry.name),
                other_version,
            ] {
                let hashed = map.lookup(&spelling).map(|e| e.name.as_str());
                let linear = map.lookup_linear(&spelling).map(|e| e.name.as_str());
                assert_eq!(hashed, linear, "`{spelling}`: hash lookup vs linear scan");
                assert_eq!(
                    hashed,
                    Some(entry.name.as_str()),
                    "`{spelling}` finds its own entry"
                );
                compared += 1;
            }
        }
        assert!(compared >= 2000, "{compared}");
        assert_eq!(map.lookup("api-ms-win-core-nosuchthing-l1-1-0"), None);
        assert_eq!(
            map.lookup_linear("api-ms-win-core-nosuchthing-l1-1-0"),
            None
        );
        eprintln!(
            "apiset oracle: hash lookup == linear scan on {compared} spellings of {} names",
            map.entries.len()
        );
    }

    // =======================================================================
    // 2. resolve vs LoadLibraryW + GetModuleFileNameW
    // =======================================================================

    #[test]
    fn resolve_agrees_with_load_library_on_twenty_contracts() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let map = schema_file_map();
        let mut compared = 0usize;
        let mut lines = Vec::new();
        for contract in CONTRACTS {
            let name = format!("{contract}.dll");
            // SAFETY: `wide` NUL-terminates; the handle is released once.
            let handle = unsafe { win32::LoadLibraryW(wide(&name).as_ptr()) };
            let ours = map.resolve(contract, None);
            assert!(
                !handle.is_null(),
                "LoadLibraryW({name}) failed ({}) but the map resolves it to {ours:?}",
                unsafe { win32::GetLastError() }
            );
            let host = module_base_name(handle);
            // SAFETY: released once.
            unsafe { ffi::FreeLibrary(handle) };
            assert_eq!(
                ours.map(str::to_ascii_lowercase).as_deref(),
                Some(host.as_str()),
                "{contract}: the map says {ours:?}, the loader loaded {host}"
            );
            lines.push(format!("{contract} -> {host}"));
            compared += 1;
        }
        assert!(compared >= 20, "{compared}");

        // A contract the schema maps to nothing is one the loader cannot
        // load either: ERROR_MOD_NOT_FOUND, and `resolve` is `None`.
        let hostless = map
            .entries
            .iter()
            .find(|e| e.default_host().is_none())
            .expect("this host's schema has entries without a host (138 measured)");
        assert_eq!(map.resolve(&hostless.name, None), None);
        let name = format!("{}.dll", hostless.name);
        // SAFETY: as above.
        let handle = unsafe { win32::LoadLibraryW(wide(&name).as_ptr()) };
        let error = unsafe { win32::GetLastError() };
        if !handle.is_null() {
            // SAFETY: released once.
            unsafe { ffi::FreeLibrary(handle) };
        }
        assert!(
            handle.is_null(),
            "LoadLibraryW({name}) succeeded though the schema maps the contract to no host"
        );
        assert_eq!(error, 126, "ERROR_MOD_NOT_FOUND for a hostless contract");

        // A name that is not a contract resolves to nothing, and the map
        // does not pretend otherwise for one that is not listed.
        assert_eq!(map.resolve("kernel32.dll", None), None);
        assert_eq!(
            map.resolve("api-ms-win-core-nosuchthing-l1-1-0.dll", None),
            None
        );
        eprintln!(
            "apiset oracle: resolve == LoadLibraryW+GetModuleFileNameW on {compared} contracts; hostless `{}` refused by both (error {error})\n  {}",
            hostless.name,
            lines.join("\n  ")
        );
    }

    // =======================================================================
    // 3. Forwarders: resolve_forwarder's end == GetProcAddress's end
    // =======================================================================

    /// The export table of a loaded module, by base name, read from its
    /// file; cached, because the chains ask for `ntdll.dll` hundreds of
    /// times.
    fn exports_by_name() -> impl Fn(&str) -> Option<Vec<PeExport>> {
        let cache: Mutex<BTreeMap<String, Option<Vec<PeExport>>>> = Mutex::new(BTreeMap::new());
        move |name: &str| {
            let mut cache = cache.lock().unwrap();
            if let Some(hit) = cache.get(name) {
                return hit.clone();
            }
            // SAFETY: `wide` NUL-terminates; the module stays loaded (the
            // host's own reference is taken the same way below).
            let handle = unsafe { win32::LoadLibraryW(wide(name).as_ptr()) };
            let exports = if handle.is_null() {
                None
            } else {
                let mut buffer = vec![0u16; 1024];
                // SAFETY: a host call with a buffer of the stated length.
                let len = unsafe { ffi::GetModuleFileNameW(handle, buffer.as_mut_ptr(), 1024) };
                let path = String::from_utf16_lossy(&buffer[..len as usize]);
                let file = std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
                let image =
                    PeImage::load(&file).unwrap_or_else(|error| panic!("{path}: {error:#}"));
                Some(read_pe_exports(&image).unwrap_or_else(|error| panic!("{path}: {error:#}")))
            };
            cache.insert(name.to_string(), exports.clone());
            exports
        }
    }

    /// `GetProcAddress(module, symbol)` with `#n` as an ordinal.
    fn host_address(module: &str, symbol: &str) -> *const c_void {
        // SAFETY: `wide` NUL-terminates; the module is loaded by the call.
        let handle = unsafe { win32::LoadLibraryW(wide(module).as_ptr()) };
        assert!(!handle.is_null(), "LoadLibraryW({module})");
        if let Some(ordinal) = symbol.strip_prefix('#') {
            let ordinal: u16 = ordinal.parse().expect("an ordinal");
            // SAFETY: MAKEINTRESOURCEA: the low word is the ordinal.
            unsafe { win32::GetProcAddress(handle, ordinal as usize as *const u8) }
        } else {
            let c = std::ffi::CString::new(symbol).unwrap();
            // SAFETY: NUL-terminated by construction.
            unsafe { win32::GetProcAddress(handle, c.as_ptr() as *const u8) }
        }
    }

    #[test]
    fn heap_alloc_forwards_to_rtl_allocate_heap_and_the_host_agrees() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let map = schema_file_map();
        let modules = exports_by_name();
        let kernel32 = modules("kernel32.dll").expect("kernel32 exports");
        let heap_alloc = kernel32
            .iter()
            .find(|e| e.name.as_deref() == Some("HeapAlloc"))
            .expect("kernel32 exports HeapAlloc");
        assert!(
            heap_alloc.is_forward(),
            "HeapAlloc is a forwarder: {:?}",
            heap_alloc.target
        );
        let end = resolve_forwarder(&heap_alloc.target, &modules, Some(&map))
            .unwrap()
            .expect("HeapAlloc resolves");
        assert_eq!(
            end,
            ("ntdll.dll".to_string(), "RtlAllocateHeap".to_string())
        );
        let via_kernel32 = host_address("kernel32.dll", "HeapAlloc");
        let via_ntdll = host_address("ntdll.dll", "RtlAllocateHeap");
        assert!(!via_kernel32.is_null() && via_kernel32 == via_ntdll);
        eprintln!(
            "apiset oracle: kernel32!HeapAlloc -> {:?} -> ntdll!RtlAllocateHeap; GetProcAddress agrees at {via_ntdll:?}",
            heap_alloc.target
        );
    }

    /// The host's finding that added `resolve_forwarder_from`: without the
    /// importer `kernel32!CreateRemoteThreadEx`'s contract resolves back to
    /// `kernel32.dll` — the same forwarder — and only the second hop, with
    /// the chain now inside `kernel32`, ends in `kernelbase.dll`; told the
    /// forwarder is `kernel32.dll`'s, the chain is the loader's one hop.
    /// Both end where `GetProcAddress` ends.
    #[test]
    fn a_kernel32_forwarder_into_a_contract_needs_the_importer_to_end() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let map = schema_file_map();
        let modules = exports_by_name();
        let kernel32 = modules("kernel32.dll").expect("kernel32 exports");
        let export = kernel32
            .iter()
            .find(|e| e.name.as_deref() == Some("CreateRemoteThreadEx"))
            .expect("kernel32 exports CreateRemoteThreadEx");
        let contract = match &export.target {
            PeExportTarget::ForwardByName { library, .. } => library.clone(),
            other => panic!("CreateRemoteThreadEx is a forwarder on this host: {other:?}"),
        };
        assert!(ApiSetMap::is_contract_name(&contract), "{contract}");
        assert_eq!(map.resolve(&contract, None), Some("kernel32.dll"));
        assert_eq!(
            map.resolve(&contract, Some("kernel32.dll")),
            Some("kernelbase.dll")
        );
        let resolved = |importer: Option<&str>| match resolve_forwarder_from_typed(
            &export.target,
            importer,
            &modules,
            Some(&map),
        )
        .unwrap()
        {
            ForwarderResolution::Resolved(end) => end,
            other => panic!("{other:?}"),
        };
        let without = resolved(None);
        assert_eq!(
            without.chain,
            vec![
                (
                    "kernel32.dll".to_string(),
                    "CreateRemoteThreadEx".to_string()
                ),
                (
                    "kernelbase.dll".to_string(),
                    "CreateRemoteThreadEx".to_string()
                )
            ],
            "without the importer the first hop lands on the same forwarder"
        );
        assert_eq!(without.hops, 2);
        let end = resolved(Some("kernel32.dll"));
        assert_eq!(
            end.hops, 1,
            "told the importer, the chain is the loader's one hop"
        );
        assert_eq!(
            (end.module.as_str(), end.symbol().as_str()),
            ("kernelbase.dll", "CreateRemoteThreadEx")
        );
        assert_eq!(end.export, without.export);
        assert_eq!(
            host_address("kernel32.dll", "CreateRemoteThreadEx"),
            host_address("kernelbase.dll", "CreateRemoteThreadEx")
        );
        eprintln!(
            "apiset oracle: kernel32!CreateRemoteThreadEx -> {contract}: kernel32.dll by default (2 hops), kernelbase.dll for kernel32 as importer (1 hop); GetProcAddress agrees"
        );
    }

    #[test]
    fn every_forwarder_of_the_three_dlls_ends_where_get_proc_address_ends() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let map = schema_file_map();
        let modules = exports_by_name();
        let mut followed = 0usize;
        let mut through_contracts = 0usize;
        let mut deepest = 0usize;
        let mut stops: Vec<String> = Vec::new();
        let mut by_end: BTreeMap<String, usize> = BTreeMap::new();
        for path in FORWARDER_MODULES {
            let file = std::fs::read(path).unwrap_or_else(|error| panic!("{path}: {error}"));
            let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{path}: {error:#}"));
            let exports = read_pe_exports(&image).unwrap();
            let dll = path.rsplit('\\').next().unwrap();
            for export in exports.iter().filter(|e| e.is_forward()) {
                let symbol = export
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("#{}", export.ordinal));
                let contract_hop = matches!(
                    &export.target,
                    PeExportTarget::ForwardByName { library, .. } | PeExportTarget::ForwardByOrdinal { library, .. }
                        if ApiSetMap::is_contract_name(library)
                );
                match resolve_forwarder_from_typed(&export.target, Some(dll), &modules, Some(&map))
                    .unwrap()
                {
                    ForwarderResolution::Resolved(end) => {
                        let ours = host_address(&end.module, &end.symbol());
                        let host = host_address(dll, &symbol);
                        assert!(
                            !host.is_null() && host == ours,
                            "{dll}!{symbol} -> {:?}: rdex ends at {}!{} ({ours:?}), GetProcAddress at {host:?}",
                            export.target,
                            end.module,
                            end.symbol()
                        );
                        followed += 1;
                        if contract_hop {
                            through_contracts += 1;
                        }
                        deepest = deepest.max(end.hops);
                        *by_end.entry(end.module.clone()).or_default() += 1;
                    }
                    ForwarderResolution::Stopped { reason, chain, .. } => {
                        // A stop is allowed only where the host stops too.
                        let host = host_address(dll, &symbol);
                        assert!(
                            host.is_null(),
                            "{dll}!{symbol}: rdex stopped ({reason}) after {chain:?} but GetProcAddress answers {host:?}"
                        );
                        stops.push(format!("{dll}!{symbol}: {reason}"));
                        assert!(matches!(
                            reason,
                            ForwarderStop::ModuleNotLoaded { .. }
                                | ForwarderStop::ContractWithoutHost { .. }
                                | ForwarderStop::NotExported { .. }
                        ));
                    }
                    other => {
                        panic!("{dll}!{symbol}: a resolution this oracle does not know: {other:?}")
                    }
                }
            }
        }
        assert!(followed >= 100, "only {followed} forwarders followed");
        assert!(
            through_contracts >= 1,
            "no forwarder went through an API-set contract"
        );
        eprintln!(
            "apiset oracle: {followed} forwarders of kernel32/kernelbase/advapi32 followed to the end and equal to GetProcAddress ({through_contracts} through API-set contracts, deepest chain {deepest} hops); ends by module: {by_end:?}; {} stopped where the host stops too: {stops:?}",
            stops.len()
        );
    }

    // =======================================================================
    // 4. Item 22: a full dump — Memory64List slices, the map out of the PEB
    // =======================================================================

    /// One full-memory dump of this process per test binary.
    fn full_dump() -> PathBuf {
        static DUMP: OnceLock<PathBuf> = OnceLock::new();
        DUMP.get_or_init(|| {
            let path = dump_fixture::dump_directory("rdex-apiset-oracle-").join("full.dmp");
            dump_fixture::write_dump(
                &path,
                MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO,
                Vec::new(),
            );
            path
        })
        .clone()
    }

    /// `MINIDUMP_STREAM_TYPE::Memory64ListStream`.
    const MEMORY64_LIST_STREAM: u32 = 9;

    #[test]
    fn memory64_list_regions_are_slices_of_the_mapping_not_copies() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let path = full_dump();
        let dump = minidump::Minidump::read_path(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        // The stream's own bytes are a slice of the mapping, and its
        // directory entry says where in the file it sits: from those two the
        // mapping's base address follows, and every region must lie in it
        // at exactly its file offset.
        let raw = dump
            .get_raw_stream(MEMORY64_LIST_STREAM)
            .expect("a full dump has a Memory64ListStream");
        let stream_rva = dump
            .all_streams()
            .find(|d| d.stream_type == MEMORY64_LIST_STREAM)
            .map(|d| u64::from(d.location.rva))
            .expect("the directory names the stream");
        let mapping_base = raw.as_ptr() as u64 - stream_rva;
        let count = u64::from_le_bytes(raw[..8].try_into().unwrap());
        let mut file_rva = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let descriptors = &raw[16..];
        let mut expected: BTreeMap<u64, (u64, u64)> = BTreeMap::new(); // base -> (file rva, size)
        for i in 0..count as usize {
            let d = &descriptors[i * 16..i * 16 + 16];
            let start = u64::from_le_bytes(d[..8].try_into().unwrap());
            let size = u64::from_le_bytes(d[8..].try_into().unwrap());
            expected.insert(start, (file_rva, size));
            file_rva += size;
        }
        let file_len = std::fs::metadata(&path).unwrap().len();
        assert_eq!(
            file_rva, file_len,
            "a full dump's memory runs to the end of the file"
        );

        let memory = MinidumpMemory::new(&dump);
        assert!(memory.overlapping_regions().is_empty());
        let mut regions = 0usize;
        let mut bytes = 0u64;
        for region in memory.regions() {
            let (rva, size) = expected.get(&region.address).unwrap_or_else(|| {
                panic!("region {:#x} is not in the Memory64List", region.address)
            });
            assert_eq!(region.data.len() as u64, *size);
            // Pointer identity: the slice starts at the mapping's base plus
            // the region's file offset. A copy would live in the heap.
            assert_eq!(
                region.data.as_ptr() as u64,
                mapping_base + rva,
                "region {:#x} ({size:#x} bytes) is served from {:p}, not from the mapping at {:#x}",
                region.address,
                region.data.as_ptr(),
                mapping_base + rva
            );
            regions += 1;
            bytes += size;
        }
        assert_eq!(
            regions,
            expected.len(),
            "every Memory64List region is served"
        );
        // Measured 2026-09-19: 213 regions, 0x244f000 bytes (36 MiB) for
        // this test process; the floors are well under that.
        assert!(
            regions >= 100 && bytes >= 16 << 20,
            "{regions} regions, {bytes:#x} bytes"
        );
        // And through the loader's owned view, the same identity holds:
        // `create_memory` shares the mapping, it does not re-read the file.
        let loader = MinidumpLoader::load(&path).unwrap();
        let view = loader.create_memory().unwrap();
        let (probe_base, (probe_rva, _)) = expected.iter().next_back().unwrap();
        let mut first = [0u8; 16];
        view.read(*probe_base, &mut first).unwrap();
        let on_disk = {
            let mut file = std::fs::File::open(&path).unwrap();
            use std::io::{Read, Seek, SeekFrom};
            file.seek(SeekFrom::Start(*probe_rva)).unwrap();
            let mut buf = [0u8; 16];
            file.read_exact(&mut buf).unwrap();
            buf
        };
        assert_eq!(first, on_disk);
        eprintln!(
            "apiset oracle (item 22): {regions} Memory64List regions, {bytes:#x} bytes, every one a slice of the mapping at its file offset (mapping base {mapping_base:#x}); no copy"
        );
    }

    #[test]
    fn the_api_set_map_out_of_a_full_dump_is_the_file_again() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let _serial = serial();
        let path = full_dump();
        let loader = MinidumpLoader::load(&path).unwrap();
        let memory = loader.create_memory().unwrap();
        let teb = loader.get_teb_address().unwrap();
        let peb = memory
            .read_u64(teb + 0x60)
            .expect("TEB.ProcessEnvironmentBlock in the dump");
        assert_eq!(peb, peb_base(), "the dump's PEB is this process's PEB");
        let pointer = api_set_map_pointer(&*memory, peb, ProcessArchitecture::X64)
            .expect("PEB.ApiSetMap out of the dump");
        let from_dump = ApiSetMap::from_peb(&*memory, peb, ProcessArchitecture::X64)
            .expect("the map out of the dump");
        assert_eq!(
            from_dump,
            schema_file_map(),
            "the map out of the dump is the file's"
        );
        assert_eq!(from_dump, process_map());
        assert_eq!(
            from_dump.resolve("api-ms-win-core-heap-l1-1-0", None),
            Some("kernelbase.dll")
        );
        eprintln!(
            "apiset oracle (item 22): PEB.ApiSetMap = {pointer:#x} in the dump; {} entries equal to apisetschema.dll",
            from_dump.entries.len()
        );
    }
}
