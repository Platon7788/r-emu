//! Hardening wave 3, task 4: `rdex::pe_exception` against the host's **own
//! unwinder** — the table `RtlLookupFunctionTable` hands out for a really
//! mapped module, entry for entry, and the entry `RtlLookupFunctionEntry`
//! finds for an address, probe for probe.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' loader and its unwinder — and what is being compared is
//! `rdex`'s reading of a PE structure. A red case in this file is a **PE
//! reader** defect; `docs/CLAIMS.md` draws the line, and nothing here executes
//! an instruction.
//!
//! # What is compared, and against what
//!
//! Two functions, two references:
//!
//! 1. **The reader.** `read_pe_exception_directory` on the *file* bytes,
//!    against `RtlLookupFunctionTable(base, &image_base, &size)` on the *same
//!    module really mapped* into this process by `LoadLibraryW`. The host's
//!    pointer is the exception directory of the mapped image — the very
//!    `.pdata` the unwinder will binary-search when a frame of that module is
//!    unwound — and the comparison is the count and every entry, all three
//!    RVAs. `.pdata` carries RVAs only, so nothing about relocation can make
//!    the two legitimately differ; a differing byte is a reader bug.
//!    `RtlLookupFunctionTable` is an ntdll export that the SDK does not
//!    document; if a host does not export it the comparison falls back to
//!    `RtlLookupFunctionEntry` at every entry's `begin`, which proves every
//!    entry we read is one the host finds but cannot prove the host has no
//!    others, and the printout says which reference was used.
//!
//! 2. **The lookup.** For every 64th entry: `begin`, `begin + 1` and
//!    `end - 1` must resolve, on both sides, to that entry; and `end`, when the
//!    next entry does not start there, must resolve to nothing on both sides.
//!    The host side is `RtlLookupFunctionEntry(base + rva, &image_base, NULL)`,
//!    ours is `lookup_runtime_function(&table, rva)`.
//!
//! # The one translation the oracle makes, and why it is the host's rule
//!
//! `RtlLookupFunctionEntry` on x64 does one thing beyond the binary search:
//! when the entry it finds has the `RUNTIME_FUNCTION_INDIRECT` bit (bit 0 of
//! `UnwindInfoAddress`) set, it returns the `RUNTIME_FUNCTION` that RVA
//! (minus the bit) points at, not the table entry. `lookup_runtime_function`
//! returns the table entry, uninterpreted, as the reader's contract says. So
//! for an indirect entry the expected host answer is the entry at
//! `unwind_info & !1`, read from the mapped image, and the printout counts
//! how many probes took that path — zero on a host whose sample carries no
//! indirect entries, which is a measurement rather than a claim that the
//! translation is exercised.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_PE_EXCEPTION_ORACLE=1` turns the skip
//! into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate and is deliberately exempt: asking the host's
//! own unwinder for its table and its answers is the entire point.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_PE_EXCEPTION_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that genuinely
/// is Windows. Same shape as `RDEX_REQUIRE_PE_PROCESS_ORACLE`'s.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_PE_EXCEPTION_ORACLE=1 but this host is not Windows on x86-64: the exception-directory comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its unwinder cannot be asked for the reference table and lookups for rdex::pe_exception"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_pe_exception_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so a
    /// host the gate says can run the oracle whose comparisons are nonetheless
    /// not compiled is a named build error rather than a binary that reports
    /// `ok` having compared nothing.
    pub(super) const COMPILED: () = ();

    use rdex::{PeImage, PeRuntimeFunction, lookup_runtime_function, read_pe_exception_directory};

    /// The modules compared, as `(path, module name)`.
    ///
    /// Mirrors `pe_process_host_oracle.rs::REFERENCE_MODULES` entry for entry,
    /// so that `structure_census.rs::PE_SAMPLE` — the union of every PE
    /// oracle's list — does not change when this oracle is added, and the
    /// census's presence counts stay over exactly the images the oracles
    /// compare. Unlike that file, this one needs the modules **really
    /// mapped**: `RtlLookupFunctionEntry` finds a module through the loader's
    /// inverted function table, which an image-resource or
    /// `DONT_RESOLVE_DLL_REFERENCES` mapping is not entered into. So they are
    /// loaded with plain `LoadLibraryW`, and never freed — a module handle
    /// another test thread may be probing is not one to release.
    const REFERENCE_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
        ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ];

    /// Every `PROBE_STRIDE`th entry is probed at four addresses.
    const PROBE_STRIDE: usize = 64;

    /// `RUNTIME_FUNCTION_INDIRECT`, bit 0 of `UnwindInfoAddress`.
    const RUNTIME_FUNCTION_INDIRECT: u32 = 1;

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;

        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const core::ffi::c_void;
            pub fn GetLastError() -> u32;
        }

        /// `PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase, PUNWIND_HISTORY_TABLE HistoryTable)`.
        pub type RtlLookupFunctionEntry =
            unsafe extern "system" fn(u64, *mut u64, *mut core::ffi::c_void) -> *const u8;

        /// `PRUNTIME_FUNCTION RtlLookupFunctionTable(PVOID ControlPc, PVOID *ImageBase, PULONG SizeOfTable)` — ntdll, undocumented.
        pub type RtlLookupFunctionTable =
            unsafe extern "system" fn(u64, *mut u64, *mut u32) -> *const u8;
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `LoadLibraryW(name)`: the host's really-mapped module, loaded if this
    /// process does not already have it. Never freed — see [`REFERENCE_MODULES`].
    fn host_module(name: &str) -> u64 {
        // SAFETY: `wide` NUL-terminates; the handle is a module handle that
        // this file deliberately never releases.
        let handle = unsafe { win32::LoadLibraryW(wide(name).as_ptr()) };
        assert!(
            !handle.is_null(),
            "this host cannot load `{name}` (GetLastError = {}), so it cannot be a reference module",
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        handle as u64
    }

    /// `GetProcAddress(LoadLibraryW(dll), name)`, or null when `dll` does not
    /// export `name` — the caller decides whether that is a skip or a failure.
    fn system_export(dll: &str, name: &std::ffi::CStr) -> *const core::ffi::c_void {
        let module = host_module(dll);
        // SAFETY: the module handle is live and `name` is NUL-terminated.
        unsafe { win32::GetProcAddress(module as win32::Handle, name.as_ptr() as *const u8) }
    }

    fn rtl_lookup_function_entry() -> win32::RtlLookupFunctionEntry {
        let address = system_export("kernel32.dll", c"RtlLookupFunctionEntry");
        assert!(
            !address.is_null(),
            "this host's kernel32 does not export RtlLookupFunctionEntry, which every x64 Windows since Server 2003 does"
        );
        // SAFETY: the export has the documented signature the type spells.
        unsafe {
            std::mem::transmute::<*const core::ffi::c_void, win32::RtlLookupFunctionEntry>(address)
        }
    }

    fn rtl_lookup_function_table() -> Option<win32::RtlLookupFunctionTable> {
        let address = system_export("ntdll.dll", c"RtlLookupFunctionTable");
        if address.is_null() {
            return None;
        }
        // SAFETY: the export has the signature every x64 ntdll has carried
        // for it — (ControlPc, out ImageBase, out SizeOfTable in bytes).
        Some(unsafe {
            std::mem::transmute::<*const core::ffi::c_void, win32::RtlLookupFunctionTable>(address)
        })
    }

    /// The `RUNTIME_FUNCTION` at `address` in the host's mapped image.
    fn host_entry_at(address: *const u8) -> PeRuntimeFunction {
        // SAFETY: `address` was handed out by the host's unwinder as a pointer
        // into a module that is mapped for the life of this process.
        let bytes = unsafe { std::slice::from_raw_parts(address, 12) };
        let field = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        PeRuntimeFunction {
            begin: field(0),
            end: field(4),
            unwind_info: field(8),
        }
    }

    /// `RtlLookupFunctionEntry(base + rva)`, as `(entry, image base it named)`.
    fn host_lookup(
        lookup: win32::RtlLookupFunctionEntry,
        base: u64,
        rva: u32,
    ) -> Option<(PeRuntimeFunction, u64)> {
        let mut image_base = 0u64;
        // SAFETY: the address is inside a module mapped for the life of this
        // process, and a null history table is the documented "none".
        let entry = unsafe {
            lookup(
                base + u64::from(rva),
                &mut image_base,
                core::ptr::null_mut(),
            )
        };
        if entry.is_null() {
            None
        } else {
            Some((host_entry_at(entry), image_base))
        }
    }

    /// What the host will answer for a table entry `ours` found by our lookup:
    /// the entry itself, or — the host's one rule beyond the search — the
    /// `RUNTIME_FUNCTION` an indirect entry points at.
    fn expected_host_answer(
        base: u64,
        ours: &PeRuntimeFunction,
        indirect: &mut usize,
    ) -> PeRuntimeFunction {
        if ours.unwind_info & RUNTIME_FUNCTION_INDIRECT == 0 {
            return *ours;
        }
        *indirect += 1;
        let target = ours.unwind_info & !RUNTIME_FUNCTION_INDIRECT;
        host_entry_at((base + u64::from(target)) as *const u8)
    }

    fn file_table(path: &str) -> (PeImage, Vec<PeRuntimeFunction>) {
        let file = std::fs::read(path)
            .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
        let image = PeImage::load(&file).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped system DLL and this loader refused it: {error:#}")
        });
        let table = read_pe_exception_directory(&image).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped x64 system DLL and its exception directory was refused: {error:#}")
        });
        assert!(
            table.len() >= 64,
            "`{path}` has {} RUNTIME_FUNCTION entries; the sample was chosen for images with thousands, so either the file changed or the reader lost most of the table",
            table.len()
        );
        (image, table)
    }

    /// The reader's oracle: the table we read from the file is, entry for
    /// entry, the table the host's unwinder holds for the mapped module.
    #[test]
    fn every_runtime_function_we_read_is_the_one_the_host_unwinds_with() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let lookup_table = rtl_lookup_function_table();
        let lookup_entry = rtl_lookup_function_entry();
        let mut entries_compared = 0usize;
        let mut indirect = 0usize;
        let mut modules = 0usize;

        for (path, module) in REFERENCE_MODULES {
            let (image, ours) = file_table(path);
            let base = host_module(module);
            let (directory_rva, directory_size) = image
                .data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
                .unwrap_or_else(|| panic!("`{path}` declares no exception directory"));

            match lookup_table {
                Some(lookup_table) => {
                    let mut image_base = 0u64;
                    let mut size = 0u32;
                    // SAFETY: `base` is a mapped module; both out-pointers are live locals.
                    let table = unsafe { lookup_table(base, &mut image_base, &mut size) };
                    assert!(
                        !table.is_null(),
                        "RtlLookupFunctionTable found no function table for `{module}` at {base:#x}, which is a really mapped x64 module with a .pdata section"
                    );
                    assert_eq!(
                        image_base, base,
                        "the host named a different image base for `{module}` than the one LoadLibraryW returned"
                    );
                    assert_eq!(
                        table as u64 - base,
                        u64::from(directory_rva),
                        "the host's table for `{module}` is at a different RVA than the file's exception directory"
                    );
                    assert_eq!(
                        size, directory_size,
                        "the host's table size for `{module}` and the file's directory size disagree"
                    );
                    assert_eq!(
                        size as usize % 12,
                        0,
                        "the host's table size for `{module}` is not a whole number of RUNTIME_FUNCTIONs"
                    );
                    let count = size as usize / 12;
                    // SAFETY: the host said `size` bytes at `table` are its function table, in a module mapped for the life of this process.
                    let bytes = unsafe { std::slice::from_raw_parts(table, size as usize) };
                    let theirs: Vec<PeRuntimeFunction> = (0..count)
                        .map(|index| host_entry_at(bytes[index * 12..].as_ptr()))
                        .collect();
                    assert_eq!(
                        ours.len(),
                        theirs.len(),
                        "`{module}`: we read {} RUNTIME_FUNCTIONs and the host holds {}",
                        ours.len(),
                        theirs.len()
                    );
                    for (index, (mine, host)) in ours.iter().zip(&theirs).enumerate() {
                        assert_eq!(
                            mine, host,
                            "`{module}` RUNTIME_FUNCTION {index}: we read {mine:?}, the host holds {host:?}"
                        );
                    }
                    entries_compared += count;
                }
                None => {
                    for (index, mine) in ours.iter().enumerate() {
                        let (host, image_base) = host_lookup(lookup_entry, base, mine.begin)
                            .unwrap_or_else(|| {
                                panic!("`{module}` RUNTIME_FUNCTION {index} begins at RVA {:#x} and the host finds no entry there", mine.begin)
                            });
                        assert_eq!(
                            image_base, base,
                            "`{module}` RUNTIME_FUNCTION {index}: the host named another image"
                        );
                        let expected = expected_host_answer(base, mine, &mut indirect);
                        assert_eq!(
                            host, expected,
                            "`{module}` RUNTIME_FUNCTION {index}: we read {mine:?}, the host finds {host:?} at its begin"
                        );
                    }
                    entries_compared += ours.len();
                }
            }
            modules += 1;
        }

        assert_eq!(modules, REFERENCE_MODULES.len());
        // A sanity floor, not a measurement: the census ratchets are the
        // gate, this only refuses a run that compared next to nothing.
        assert!(
            entries_compared >= 4 * 64,
            "only {entries_compared} entries were compared across {modules} modules; the sample is meant to carry thousands"
        );
        eprintln!(
            "pe_exception oracle (reader): {entries_compared} RUNTIME_FUNCTION entries across {modules} modules matched the host, {}",
            if lookup_table.is_some() {
                "byte for byte against the table RtlLookupFunctionTable returned".to_string()
            } else {
                format!(
                    "each found by RtlLookupFunctionEntry at its begin (this host's ntdll does not export RtlLookupFunctionTable, so the host's count was not available); {indirect} of them are RUNTIME_FUNCTION_INDIRECT entries compared through the host's redirection"
                )
            }
        );
    }

    /// The lookup's oracle: `lookup_runtime_function` and
    /// `RtlLookupFunctionEntry` give the same answer at the edges of every
    /// 64th function — inside at `begin`, `begin + 1`, `end - 1`, and nothing
    /// at `end` when no function starts there.
    #[test]
    fn our_lookup_and_the_hosts_agree_at_the_edges_of_every_sixty_fourth_function() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let lookup_entry = rtl_lookup_function_entry();
        let mut inside_probes = 0usize;
        let mut none_probes = 0usize;
        let mut empty_entries_skipped = 0usize;
        let mut indirect = 0usize;
        let mut modules = 0usize;

        for (path, module) in REFERENCE_MODULES {
            let (_, table) = file_table(path);
            let base = host_module(module);

            for index in (0..table.len()).step_by(PROBE_STRIDE) {
                let entry = table[index];
                // No linker emits an empty range, and the reader does not
                // refuse one (its rule is strictly increasing `begin`, nothing
                // about `end`). An empty entry has no inside to probe, and
                // `end - 1` would be `begin - 1` — so it is skipped and
                // counted rather than probed at an address it does not cover.
                if entry.begin >= entry.end {
                    empty_entries_skipped += 1;
                    continue;
                }
                let mut inside = vec![entry.begin, entry.end - 1];
                if entry.begin + 1 < entry.end {
                    inside.push(entry.begin + 1);
                }
                for rva in inside {
                    let ours = lookup_runtime_function(&table, rva).unwrap_or_else(|| {
                        panic!("`{module}` RVA {rva:#x} is inside RUNTIME_FUNCTION {index} {entry:?} and our lookup found nothing")
                    });
                    assert_eq!(
                        ours, &entry,
                        "`{module}` RVA {rva:#x}: our lookup found another entry than the one it is inside"
                    );
                    let expected = expected_host_answer(base, ours, &mut indirect);
                    let (host, image_base) = host_lookup(lookup_entry, base, rva).unwrap_or_else(|| {
                        panic!("`{module}` RVA {rva:#x} is inside RUNTIME_FUNCTION {index} {entry:?} and RtlLookupFunctionEntry found nothing")
                    });
                    assert_eq!(
                        image_base, base,
                        "`{module}` RVA {rva:#x}: the host named another image"
                    );
                    assert_eq!(
                        host, expected,
                        "`{module}` RVA {rva:#x}: we found {ours:?}, the host found {host:?}"
                    );
                    inside_probes += 1;
                }

                let next_starts_at_end = table
                    .get(index + 1)
                    .is_some_and(|next| next.begin <= entry.end);
                if !next_starts_at_end {
                    let rva = entry.end;
                    let ours = lookup_runtime_function(&table, rva);
                    let host = host_lookup(lookup_entry, base, rva);
                    assert!(
                        ours.is_none(),
                        "`{module}` RVA {rva:#x} is the end of RUNTIME_FUNCTION {index} {entry:?} and no function starts there, but our lookup found {ours:?}"
                    );
                    assert!(
                        host.is_none(),
                        "`{module}` RVA {rva:#x} is the end of RUNTIME_FUNCTION {index} {entry:?} and no function starts there, but RtlLookupFunctionEntry found {host:?}"
                    );
                    none_probes += 1;
                }
            }
            modules += 1;
        }

        assert_eq!(modules, REFERENCE_MODULES.len());
        // A sanity floor, not a measurement: the census ratchets are the
        // gate, this only refuses a run that compared next to nothing.
        assert!(
            inside_probes >= 3 * 4 && none_probes >= 1,
            "{inside_probes} inside probes and {none_probes} none probes across {modules} modules is too few to have compared anything"
        );
        eprintln!(
            "pe_exception oracle (lookup): {inside_probes} inside probes and {none_probes} end-of-function probes across {modules} modules agreed with RtlLookupFunctionEntry; {indirect} of the inside probes hit a RUNTIME_FUNCTION_INDIRECT entry and were compared through the host's redirection; {empty_entries_skipped} sampled entries were empty ranges and were skipped"
        );
    }

    /// Hardening wave 5, task 7 (VectRE item 11): `chain_parent` on **every**
    /// entry of the four modules, the image mapped into an `OwnedMemory` the
    /// way a dump would hold it.
    ///
    /// Two things are checked per chained entry. The parent it names is a
    /// primary — its own `UNWIND_INFO` is not chained — so the walk went to
    /// the end of the chain and not one hop; and the host's
    /// `RtlLookupFunctionEntry` on the fragment's `begin` answers the
    /// **fragment**, not the parent: the chain is data the unwinder follows,
    /// never something the lookup resolves, and a consumer that wants "which
    /// function is this chunk of" must ask `chain_parent`, because the host
    /// will not tell it. Every unchained entry must answer `None` with its
    /// own info not chained, so a `None` is a measured answer rather than a
    /// silence.
    #[test]
    fn chain_parent_names_a_primary_for_every_chained_entry_and_the_host_answers_the_fragment() {
        use rdex::{chain_parent, read_unwind_info};
        use remu64::memory::OwnedMemory;
        if !super::host_can_run_the_oracle() {
            return;
        }
        let lookup_entry = rtl_lookup_function_entry();
        let mut chained = 0usize;
        let mut primaries = 0usize;
        let mut indirect = 0usize;
        let mut modules = 0usize;

        for (path, module) in REFERENCE_MODULES {
            let (image, table) = file_table(path);
            let base = host_module(module);
            let mut memory = OwnedMemory::new();
            image
                .map_into(&mut memory)
                .unwrap_or_else(|error| panic!("`{module}` maps into an OwnedMemory: {error:#}"));
            let image_base = image.base();

            for index in 0..table.len() {
                let entry = table[index];
                let parent = chain_parent(&table, &memory, image_base, index).unwrap_or_else(|error| {
                    panic!("`{module}` RUNTIME_FUNCTION {index} {entry:?}: chain_parent refused a shipped entry: {error:#}")
                });
                if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
                    indirect += 1;
                    continue;
                }
                let own = read_unwind_info(&memory, image_base, entry.unwind_info).unwrap_or_else(|error| {
                    panic!("`{module}` RUNTIME_FUNCTION {index} {entry:?}: its UNWIND_INFO does not read: {error:#}")
                });
                match parent {
                    None => {
                        assert_eq!(
                            own.chained, None,
                            "`{module}` RUNTIME_FUNCTION {index} {entry:?}: chain_parent says primary and the entry's UNWIND_INFO chains to {:?}",
                            own.chained
                        );
                        primaries += 1;
                    }
                    Some(parent_index) => {
                        let parent_entry = table.get(parent_index).unwrap_or_else(|| {
                            panic!("`{module}` RUNTIME_FUNCTION {index}: chain_parent named index {parent_index}, outside a table of {}", table.len())
                        });
                        assert!(
                            own.chained.is_some(),
                            "`{module}` RUNTIME_FUNCTION {index} {entry:?}: chain_parent names {parent_index} {parent_entry:?} and the entry's own UNWIND_INFO is not chained"
                        );
                        assert_ne!(
                            parent_index, index,
                            "`{module}` RUNTIME_FUNCTION {index}: a fragment is not its own primary"
                        );
                        let parents_info = read_unwind_info(&memory, image_base, parent_entry.unwind_info).unwrap_or_else(|error| {
                            panic!("`{module}` RUNTIME_FUNCTION {parent_index} {parent_entry:?}, the primary of {index}: its UNWIND_INFO does not read: {error:#}")
                        });
                        assert_eq!(
                            parents_info.chained, None,
                            "`{module}` RUNTIME_FUNCTION {index} {entry:?}: chain_parent stopped at {parent_index} {parent_entry:?}, which chains on to {:?} — one hop, not the end of the chain",
                            parents_info.chained
                        );
                        if entry.begin < entry.end {
                            let (host, host_image) = host_lookup(lookup_entry, base, entry.begin).unwrap_or_else(|| {
                                panic!("`{module}` RUNTIME_FUNCTION {index} {entry:?} is a fragment and RtlLookupFunctionEntry finds nothing at its begin")
                            });
                            assert_eq!(host_image, base);
                            assert_eq!(
                                host, entry,
                                "`{module}` RUNTIME_FUNCTION {index}: RtlLookupFunctionEntry at the fragment's begin answers {host:?}, not the fragment — the chain would be lookup, not data"
                            );
                            assert_ne!(
                                host, *parent_entry,
                                "`{module}` RUNTIME_FUNCTION {index}: the host resolved the fragment to its primary"
                            );
                        }
                        chained += 1;
                    }
                }
            }
            modules += 1;
        }

        assert_eq!(modules, REFERENCE_MODULES.len());
        assert!(
            chained >= 16 && primaries >= 4 * 64,
            "{chained} chained entries and {primaries} primaries across {modules} modules is too few to have compared anything; wintrust.dll alone ships dozens of fragments"
        );
        eprintln!(
            "pe_exception oracle (chain_parent): {chained} chained entries across {modules} modules name a primary whose own UNWIND_INFO is not chained, and the host's RtlLookupFunctionEntry answers each fragment rather than its primary; {primaries} primaries answer None; {indirect} RUNTIME_FUNCTION_INDIRECT entries were not read for their own info"
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
