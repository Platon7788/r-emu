//! The file door and the memory door of each ported reader held to each
//! other over the same bytes (task ARCH-AUDIT-3a): `pe_debug` and
//! `pe_exception`, and since task ARCH-AUDIT-3b `pe_exports`, `pe_imports`
//! and the delay-load imports, over the committed coverage samples
//! (`remu64-coverage/samples/deep64.list` and `deep32.list`, both widths).
//!
//! # The three legs
//!
//! * **(a) Same bytes, same answer.** Each module is loaded with
//!   [`PeImage::load`] and mapped into an [`OwnedMemory`] at its base with
//!   [`PeImage::map_into`] — the header page and every section at its RVA, as
//!   the loader lays them out. The file door over the image, the memory door
//!   over the memory, and the file door over
//!   [`PeImage::from_mapped_memory`] of that memory must give identical
//!   answers, compared structurally (entries field for field; a refusal by
//!   its variant and its numbers, with only the text that names *which*
//!   image and the memory's own sentence blanked). There is no exception
//!   list. The data directory slots of both doors are compared too, all
//!   sixteen, by the one rule the readers use (present when the RVA and the
//!   size are both non-zero).
//! * **(b) A hole is never zeros.** One page under a directory a reader reads
//!   is unmapped: the page holding the debug directory's first entry, the
//!   page holding a payload (when one lies on a page of its own), and the
//!   page holding the middle of the `.pdata` table. The memory door, and the
//!   file door over `PeImage::from_mapped_memory` of that memory, must both
//!   refuse — the directory `Unreadable`, or the payload `NotRead` with the
//!   `Unreadable` refusal — and agree with each other. Neither may answer
//!   with the zeros a page it never saw would read as (defect D3).
//!   Task ARCH-AUDIT-3b adds, one page at a time: the export directory, the
//!   export address, name pointer and ordinal tables, an export name; the
//!   import descriptors, a lookup table, a hint/name entry, the import
//!   address table; the delay-load descriptors, a delay name table, a delay
//!   hint/name entry, the delay import address table. A page the reader
//!   reads must be refused `Unreadable` by both doors alike; a page it does
//!   not read (an import address table behind a lookup table) must leave the
//!   answer what it was with the page there. Neither is ever an answer read
//!   from zeros.
//! * **The rebuild** (task ARCH-AUDIT-3c). `pe_imports_rebuild` has a
//!   memory door only, so it is held to the import walk's memory door where
//!   the two claim the same facts. (a) Its delay-load door, with no loaded
//!   modules, gives the walk's imports slot for slot, or the walk's refusal
//!   whole (`PeImportsRebuildError::DelayDirectory`); its IAT-range door over
//!   directory 12 finds exactly the walk's import slots non-zero. (b) A page
//!   under the delay-load descriptors, a delay name table or a delay
//!   hint/name entry is refused with the walk's own refusal, value for
//!   value; a page under a delay-load IAT or under the IAT range, which the
//!   rebuild reads and the walk does not, is refused `Unreadable` by it.
//! * **Floors** on what was compared, so the oracle cannot pass having
//!   compared nothing: modules of each width, debug entries, `.pdata`
//!   entries, export, import and delay-load directories and entries, and
//!   holes of each kind.
//!
//! # Host requirements
//!
//! **Windows on x86-64**, for the sample DLLs. A path in a sample list that
//! is not marked `?` and is missing fails the test, as `cargo xtask
//! coverage` does. `RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE=1` turns the skip
//! on any other host into a failure, and `cargo xtask gate` sets it.

mod host_files;

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that is
/// Windows.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE=1 but this host is not Windows on x86-64: the file-door and memory-door comparisons over the sample DLLs did not run, so this test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so it has none of the sample DLLs the file and memory doors of rdex's readers are compared over"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
    assert!(oracle_check(true, true), "a capable host runs the oracle");
}

#[test]
fn the_file_and_memory_doors_agree_and_a_hole_is_never_zeros() {
    if !host_can_run_the_oracle() {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    host::run();
}

/// Task ARCH-AUDIT-3d: the same three legs for type recovery
/// (`rdex::rtti`) and the pointer-table scan (`rdex::pointer_tables`), over
/// the blind RTTI fixtures and the C++ DLLs of System32 and SysWOW64 — see
/// [`cxx`].
/// O1 (task ARCH-AUDIT-3d fix round 1): `msedge.dll`, whose `.text` is one
/// segment of more than 256 MiB, keeps its vtables without RTTI through
/// both doors. On `12af10f7` the file door found 2 (its code scan refused
/// the segment whole) and the memory door 62,476 (it read the module page
/// by page and decoded 256 MiB); after the one body, both found 2 until
/// the scan decoded up to its ceiling. Measured 2026-10-13 on this host:
/// 66,458 through each door; the floor sits a little under it, and above
/// the old memory door's 62,476. Edge's own `msedge.dll` (EdgeCore or
/// WebView2) is on every Windows 11 host; strict mode fails without it.
#[test]
fn msedge_keeps_its_vtables_without_rtti_through_both_doors() {
    if !host_can_run_the_oracle() {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        const FLOOR_RTTILESS: usize = 65_000;
        let found = ["EdgeCore", "EdgeWebView/Application"]
            .iter()
            .filter_map(|dir| {
                std::fs::read_dir(format!("C:/Program Files (x86)/Microsoft/{dir}")).ok()
            })
            .flatten()
            .filter_map(Result::ok)
            .map(|entry| entry.path().join("msedge.dll"))
            .find(|path| path.exists());
        let Some(path) = found else {
            assert!(
                std::env::var("RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE").as_deref() != Ok("1"),
                "RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE=1 and no msedge.dll under EdgeCore or EdgeWebView: the O1 pin did not run"
            );
            eprintln!("skipping: no msedge.dll on this host");
            return;
        };
        let file = crate::host_files::read_or_panic(&path);
        let image = rdex::pe_image::PeImage::load(&file).expect("msedge.dll loads");
        let mut memory = remu64::memory::OwnedMemory::new();
        image.map_into(&mut memory).expect("maps");
        let on_file = rdex::rtti::recover_types_typed(&image, None).expect("file door");
        let in_memory = rdex::rtti::recover_types_from_memory_typed(&memory, image.base(), None)
            .expect("memory door");
        eprintln!(
            "msedge.dll: {} / {} vtables without RTTI (file / memory)",
            on_file.rttiless.len(),
            in_memory.rttiless.len()
        );
        for (door, info) in [("file", &on_file), ("memory", &in_memory)] {
            assert!(
                info.rttiless.len() >= FLOOR_RTTILESS,
                "msedge.dll, {door} door: {} vtables without RTTI, below the floor of {FLOOR_RTTILESS}",
                info.rttiless.len()
            );
        }
        assert_eq!(on_file.rttiless, in_memory.rttiless);
        assert_eq!(on_file.vtables, in_memory.vtables);
    }
}

#[test]
fn the_type_recovery_and_pointer_table_doors_agree_and_a_hole_is_never_zeros() {
    if !host_can_run_the_oracle() {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    cxx::run();
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod pe_fixture;
#[cfg(all(windows, target_arch = "x86_64"))]
mod rtti_fixture;

/// Type recovery and the pointer-table scan, file door against memory door
/// (task ARCH-AUDIT-3d).
///
/// * **(a)** Each module through three doors over the same bytes — the file
///   door over [`PeImage::load`], the memory door over the `OwnedMemory`
///   `map_into` filled, and the file door over `PeImage::from_mapped_memory`
///   of that memory — must give the same [`rdex::rtti::TypeInfo`] (every
///   class, vtable, descriptor, VTT and vtable without RTTI, field for field)
///   and the same tables, and the same diagnostics with two numbers and
///   the source's own sentence for a hole normalised (`cxx::diagnostics`
///   says which and why).
/// * **(b)** One page removed under a vtable's slots (type recovery) and
///   under a table's slots (pointer tables): the memory door and the file
///   door over the image read back out of that memory must each mark the
///   page not read — a `Degraded` diagnostic naming its RVA — and no
///   vtable or table may end at a word inside it as though the word had
///   been read (`NotCode`, `NotAddressTaken`, `Foreign`, `NonPointer`,
///   `NotATarget` with `at` in the page: a value the page never gave). The
///   two doors must agree.
/// * Floors on modules, vtables, tables and holes.
#[cfg(all(windows, target_arch = "x86_64"))]
mod cxx {
    use std::path::Path;

    use rdex::diagnostics::{Diagnostics, Severity};
    use rdex::pe_image::PeImage;
    use rdex::pointer_tables::{
        PointerTablesError, PtrTable, TableEnd, TableShape,
        pointer_tables_from_memory_with_diagnostics, pointer_tables_with_diagnostics,
    };
    use rdex::rtti::{
        Abi, PeRttiError, TypeInfo, VTableEnd, recover_types_from_memory_typed, recover_types_typed,
    };
    use remu64::memory::{MemoryTrait, OwnedMemory};

    const PAGE: u64 = 0x1000;

    /// The C++ DLLs: rich MSVC RTTI, COM vtables, both widths. The two
    /// marked optional are installed by a redistributable.
    const MODULES: &[(&str, bool)] = &[
        ("C:/Windows/System32/msvcp140.dll", true),
        ("C:/Windows/System32/combase.dll", false),
        ("C:/Windows/System32/d3d11.dll", false),
        ("C:/Windows/System32/ole32.dll", false),
        ("C:/Windows/System32/mfc140u.dll", true),
        ("C:/Windows/SysWOW64/msvcp140.dll", true),
        ("C:/Windows/SysWOW64/combase.dll", false),
        ("C:/Windows/SysWOW64/d3d11.dll", false),
    ];

    // Measured 2026-10-12 on this host: 17 modules (the nine fixtures and
    // the eight DLLs), 1,117 vtables, 2,408 tables, 11 and 17 holes. Each
    // floor a little under its measurement.
    const FLOOR_MODULES: usize = 15;
    const FLOOR_VTABLES: usize = 1_000;
    const FLOOR_TABLES: usize = 2_200;
    const FLOOR_RTTI_HOLES: usize = 10;
    const FLOOR_TABLE_HOLES: usize = 15;
    const FLOOR_JUMP_HOLES: usize = 2;

    #[derive(Default, Debug)]
    struct Tally {
        modules: usize,
        vtables: usize,
        tables: usize,
        rtti_holes: usize,
        table_holes: usize,
        jump_holes: usize,
    }

    type Diag = (&'static str, Severity, String, String);
    type Rtti = Result<(TypeInfo, Vec<Diag>), String>;
    type Tables = Result<(Vec<PtrTable>, Vec<Diag>), String>;

    /// The diagnostics as `(code, severity, subject, message)`, with three
    /// things normalised and nothing else:
    ///
    /// * the door word of the summary (`file` / `memory`);
    /// * how many bytes the code scan decoded. A memory holds a code
    ///   section's last page to its end, where a file holds its raw data
    ///   and the rest is zero fill no segment stores, and the scan decodes
    ///   what is held: measured on this sample, every module's count differs
    ///   by that tail (1,024 against 4,096 bytes on the fixtures) and
    ///   nothing found differs — which the classes, vtables and every other
    ///   sentence, compared exactly, show;
    /// * the source's own sentence for a byte it does not hold, which ends a
    ///   hole's sentence (leg (b) only).
    fn diagnostics(diagnostics: &Diagnostics) -> Vec<Diag> {
        diagnostics
            .iter()
            .map(|d| {
                let mut message = d.message.replace(" image (memory)", " image (file)");
                // A hole's sentence ends with the source's own account of
                // the byte it does not hold — the memory's read error, or
                // the read-back image's range — which names the door, as
                // the legs of `host` blank it too.
                for own in [
                    "Memory not mapped for ",
                    "the memory this image was read back from did not hold ",
                ] {
                    if let Some(at) = message.find(own) {
                        message.truncate(at);
                        message.push_str("<the source's sentence>");
                    }
                }
                if let Some(rest) = message.strip_prefix("the code scan decoded ")
                    && let Some((_, tail)) = rest.split_once(' ')
                {
                    message = format!("the code scan decoded _ {tail}");
                }
                (d.code, d.severity, d.subject.clone(), message)
            })
            .collect()
    }

    fn rtti_shape(answer: Result<TypeInfo, PeRttiError>) -> Rtti {
        match answer {
            Ok(mut info) => {
                let diagnostics = diagnostics(&info.diagnostics);
                info.diagnostics = Diagnostics::new();
                Ok((info, diagnostics))
            }
            Err(error) => Err(format!("{error:?}")),
        }
    }

    fn tables_shape(answer: Result<(Vec<PtrTable>, Diagnostics), PointerTablesError>) -> Tables {
        answer
            .map(|(tables, found)| (tables, diagnostics(&found)))
            .map_err(|error| format!("{error:?}"))
    }

    struct Doors {
        rtti: Rtti,
        tables: Tables,
    }

    fn file_doors(image: &PeImage) -> Doors {
        Doors {
            rtti: rtti_shape(recover_types_typed(image, None)),
            tables: tables_shape(pointer_tables_with_diagnostics(image, None, &[])),
        }
    }

    fn memory_doors(memory: &OwnedMemory, base: u64) -> Doors {
        Doors {
            rtti: rtti_shape(recover_types_from_memory_typed(memory, base, None)),
            tables: tables_shape(pointer_tables_from_memory_with_diagnostics(
                memory,
                base,
                None,
                &[],
            )),
        }
    }

    fn read_back_doors(memory: &OwnedMemory, base: u64) -> Doors {
        let image = PeImage::from_mapped_memory(memory, base)
            .unwrap_or_else(|error| panic!("read back at {base:#x}: {error:#}"));
        file_doors(&image)
    }

    /// The first difference between two answers, briefly: the lists are
    /// long, so the first element that differs is what a reader needs.
    fn first_difference<T: PartialEq + std::fmt::Debug>(what: &str, a: &[T], b: &[T]) -> String {
        if a.len() != b.len() {
            return format!("{what}: {} against {}", a.len(), b.len());
        }
        match a.iter().zip(b).position(|(x, y)| x != y) {
            Some(i) => format!("{what}[{i}]: {:?}\n    against {:?}", a[i], b[i]),
            None => format!("{what}: equal"),
        }
    }

    fn describe_rtti(a: &Rtti, b: &Rtti) -> String {
        match (a, b) {
            (Ok((x, dx)), Ok((y, dy))) => [
                first_difference("classes", &x.classes, &y.classes),
                first_difference("vtables", &x.vtables, &y.vtables),
                first_difference("type descriptors", &x.type_descriptors, &y.type_descriptors),
                first_difference("vtts", &x.vtts, &y.vtts),
                first_difference("rttiless", &x.rttiless, &y.rttiless),
                first_difference("sections", &x.sections_scanned, &y.sections_scanned),
                first_difference("diagnostics", dx, dy),
            ]
            .into_iter()
            .filter(|line| !line.ends_with(": equal"))
            .collect::<Vec<_>>()
            .join("\n  "),
            _ => format!("{:?}\n  against {:?}", a.as_ref().err(), b.as_ref().err()),
        }
    }

    fn describe_tables(a: &Tables, b: &Tables) -> String {
        match (a, b) {
            (Ok((x, dx)), Ok((y, dy))) => [
                first_difference("tables", x, y),
                first_difference("diagnostics", dx, dy),
            ]
            .into_iter()
            .filter(|line| !line.ends_with(": equal"))
            .collect::<Vec<_>>()
            .join("\n  "),
            _ => format!("{:?}\n  against {:?}", a.as_ref().err(), b.as_ref().err()),
        }
    }

    fn mapped(image: &PeImage) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        image
            .map_into(&mut memory)
            .expect("a loaded image maps into an empty memory");
        memory
    }

    /// `memory` with the page at `rva` of the module at `base` unmapped, the
    /// doors run over it, and the page put back.
    fn with_hole<T>(
        memory: &mut OwnedMemory,
        base: u64,
        rva: u64,
        run: impl FnOnce(&OwnedMemory) -> T,
    ) -> T {
        let address = base + rva;
        let permissions = memory.permissions(address).expect("a mapped page");
        let mut bytes = vec![0u8; PAGE as usize];
        memory.read(address, &mut bytes).expect("a readable page");
        memory
            .unmap(address, PAGE as usize)
            .expect("one page unmaps");
        let answer = run(memory);
        memory
            .map(address, PAGE as usize, permissions)
            .expect("the page maps back");
        memory.write_code(address, &bytes).expect("and is restored");
        answer
    }

    /// Whether a `Degraded` diagnostic names the page at `hole`.
    fn names_the_hole(diagnostics: &[Diag], hole: u64) -> bool {
        let rva = format!("{hole:#x}");
        diagnostics.iter().any(|(_, severity, _, message)| {
            *severity == Severity::Degraded && message.contains(&rva)
        })
    }

    /// A vtable end that states a word read at `at`.
    fn vtable_end_read_at(end: &VTableEnd) -> Option<u64> {
        match end {
            VTableEnd::NotCode { at, .. }
            | VTableEnd::Foreign { at, .. }
            | VTableEnd::NotAddressTaken { at, .. } => Some(*at),
            _ => None,
        }
    }

    /// A table end that states a word read at `at`.
    fn table_end_read_at(end: &TableEnd) -> Option<u64> {
        match end {
            TableEnd::NonPointer { at, .. }
            | TableEnd::NotATarget { at, .. }
            | TableEnd::Foreign { at, .. } => Some(*at),
            _ => None,
        }
    }

    pub fn run() {
        let mut tally = Tally::default();
        let mut failures: Vec<String> = Vec::new();
        for fixture in crate::rtti_fixture::all_images() {
            let image = PeImage::load(&fixture.file)
                .unwrap_or_else(|error| panic!("{}: {error:#}", fixture.name));
            compare_module(&fixture.name, &image, &mut tally, &mut failures);
        }
        for &(path, optional) in MODULES {
            if !Path::new(path).exists() {
                assert!(optional, "{path} is not on this host");
                continue;
            }
            let file = crate::host_files::read_or_panic(path);
            let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{path}: {error:#}"));
            compare_module(path, &image, &mut tally, &mut failures);
        }
        eprintln!("type recovery and pointer tables parity: {tally:?}");
        assert!(
            failures.is_empty(),
            "{} disagreement(s) between the doors:\n{}",
            failures.len(),
            failures.join("\n")
        );
        for (what, compared, floor) in [
            ("modules", tally.modules, FLOOR_MODULES),
            ("vtables", tally.vtables, FLOOR_VTABLES),
            ("pointer tables", tally.tables, FLOOR_TABLES),
            ("type recovery holes", tally.rtti_holes, FLOOR_RTTI_HOLES),
            ("pointer table holes", tally.table_holes, FLOOR_TABLE_HOLES),
            ("jump table holes", tally.jump_holes, FLOOR_JUMP_HOLES),
        ] {
            assert!(
                compared >= floor,
                "{what}: {compared} compared, below the floor of {floor}; the oracle compared too little to mean anything ({tally:?})"
            );
        }
    }

    fn compare_module(name: &str, image: &PeImage, tally: &mut Tally, failures: &mut Vec<String>) {
        let base = image.base();
        let width = if image.is_64_bit() { 8 } else { 4 };
        tally.modules += 1;
        let mut memory = mapped(image);

        // (a) Three doors over the same bytes.
        let file = file_doors(image);
        let in_memory = memory_doors(&memory, base);
        let read_back = read_back_doors(&memory, base);
        for (door, other) in [("memory", &in_memory), ("read back", &read_back)] {
            if file.rtti != other.rtti {
                failures.push(format!(
                    "{name}: type recovery, file against {door}:\n  {}",
                    describe_rtti(&file.rtti, &other.rtti)
                ));
            }
            if file.tables != other.tables {
                failures.push(format!(
                    "{name}: pointer tables, file against {door}:\n  {}",
                    describe_tables(&file.tables, &other.tables)
                ));
            }
        }
        let info = match &file.rtti {
            Ok((info, _)) => info,
            Err(error) => {
                failures.push(format!("{name}: type recovery refused the file: {error}"));
                return;
            }
        };
        let tables = match &file.tables {
            Ok((tables, _)) => tables,
            Err(error) => {
                failures.push(format!("{name}: pointer tables refused the file: {error}"));
                return;
            }
        };
        tally.vtables += info.vtables.len();
        tally.tables += tables.len();

        // (b) A page removed under the middle slot of the longest vtable of
        // an ABI with RTTI, away from the header page.
        let vtable = info
            .vtables
            .iter()
            .filter(|v| v.abi != Abi::Rust && v.slots.len() >= 2)
            .max_by_key(|v| v.slots.len());
        if let Some(vtable) = vtable {
            let middle = vtable.va + width * (vtable.slots.len() as u64 / 2) - base;
            let hole = middle & !(PAGE - 1);
            if hole != 0 {
                tally.rtti_holes += 1;
                let (memory_answer, read_back_answer) =
                    with_hole(&mut memory, base, hole, |memory| {
                        (
                            rtti_shape(recover_types_from_memory_typed(memory, base, None)),
                            read_back_doors(memory, base).rtti,
                        )
                    });
                let range = base + hole..base + hole + PAGE;
                for (door, answer) in [("memory", &memory_answer), ("read back", &read_back_answer)]
                {
                    let Ok((found, diagnostics)) = answer else {
                        continue;
                    };
                    if !names_the_hole(diagnostics, hole) {
                        failures.push(format!(
                            "{name}: type recovery, {door} door, the page at RVA {hole:#x} under the vtable at {:#x} removed: no Degraded diagnostic names it",
                            vtable.va
                        ));
                    }
                    let ends = found
                        .vtables
                        .iter()
                        .map(|v| (v.va, &v.ended_by))
                        .chain(found.rttiless.iter().map(|v| (v.va, &v.ended_by)));
                    for (va, end) in ends {
                        if let Some(at) = vtable_end_read_at(end)
                            && range.contains(&at)
                        {
                            failures.push(format!(
                                "{name}: type recovery, {door} door, the page at RVA {hole:#x} removed: the vtable at {va:#x} ends with {end:?}, a word the page never gave"
                            ));
                        }
                    }
                }
                if memory_answer != read_back_answer {
                    failures.push(format!(
                        "{name}: type recovery, the hole at RVA {hole:#x}: memory against read back:\n  {}",
                        describe_rtti(&memory_answer, &read_back_answer)
                    ));
                }
            }
        }

        // (b) A page removed under the middle slot of the longest table
        // whose slots are words at its address: not a jump table (its
        // entries may be narrower) and not a Rust vtable (a header first).
        let table = tables
            .iter()
            .filter(|t| {
                t.slots.len() >= 2
                    && !matches!(
                        t.shape,
                        TableShape::JumpTable { .. } | TableShape::RustVTable { .. }
                    )
            })
            .max_by_key(|t| t.slots.len());
        if let Some(table) = table {
            let middle = table.va + width * (table.slots.len() as u64 / 2) - base;
            let hole = middle & !(PAGE - 1);
            if hole != 0 {
                tally.table_holes += 1;
                let (memory_answer, read_back_answer) =
                    with_hole(&mut memory, base, hole, |memory| {
                        (
                            tables_shape(pointer_tables_from_memory_with_diagnostics(
                                memory,
                                base,
                                None,
                                &[],
                            )),
                            read_back_doors(memory, base).tables,
                        )
                    });
                let range = base + hole..base + hole + PAGE;
                for (door, answer) in [("memory", &memory_answer), ("read back", &read_back_answer)]
                {
                    let Ok((found, diagnostics)) = answer else {
                        continue;
                    };
                    if !names_the_hole(diagnostics, hole) {
                        failures.push(format!(
                            "{name}: pointer tables, {door} door, the page at RVA {hole:#x} under the table at {:#x} removed: no Degraded diagnostic names it",
                            table.va
                        ));
                    }
                    for found in found {
                        if let Some(at) = table_end_read_at(&found.ended_by)
                            && range.contains(&at)
                        {
                            failures.push(format!(
                                "{name}: pointer tables, {door} door, the page at RVA {hole:#x} removed: the table at {:#x} ends with {:?}, a word the page never gave",
                                found.va, found.ended_by
                            ));
                        }
                    }
                }
                if memory_answer != read_back_answer {
                    failures.push(format!(
                        "{name}: pointer tables, the hole at RVA {hole:#x}: memory against read back:\n  {}",
                        describe_tables(&memory_answer, &read_back_answer)
                    ));
                }
            }
        }

        // (b) A page removed under the entries of the longest jump table
        // whose dispatch lies on another page, so the dispatch is still
        // decoded and the table is what is missing: neither door may check
        // or hold the table from zeros — no table at that address, and no
        // refusal of it (`PE0060`) — and each names the page.
        let jump = tables
            .iter()
            .filter(|t| match &t.shape {
                TableShape::JumpTable { sites, .. } => sites
                    .iter()
                    .all(|site| site.index.dispatch_site & !(PAGE - 1) != t.va & !(PAGE - 1)),
                _ => false,
            })
            .max_by_key(|t| t.slots.len());
        if let Some(table) = jump {
            let hole = (table.va - base) & !(PAGE - 1);
            if hole != 0 {
                tally.jump_holes += 1;
                let (memory_answer, read_back_answer) =
                    with_hole(&mut memory, base, hole, |memory| {
                        (
                            tables_shape(pointer_tables_from_memory_with_diagnostics(
                                memory,
                                base,
                                None,
                                &[],
                            )),
                            read_back_doors(memory, base).tables,
                        )
                    });
                let at = format!("table at {:#x}", table.va);
                for (door, answer) in [("memory", &memory_answer), ("read back", &read_back_answer)]
                {
                    let Ok((found, diagnostics)) = answer else {
                        continue;
                    };
                    if !names_the_hole(diagnostics, hole) {
                        failures.push(format!(
                            "{name}: pointer tables, {door} door, the page at RVA {hole:#x} under the jump table at {:#x} removed: no Degraded diagnostic names it",
                            table.va
                        ));
                    }
                    let held = found.iter().any(|t| t.va == table.va);
                    let refused = diagnostics
                        .iter()
                        .any(|(code, _, _, message)| *code == "PE0060" && message.contains(&at));
                    if held || refused {
                        failures.push(format!(
                            "{name}: pointer tables, {door} door, the page at RVA {hole:#x} under the jump table at {:#x} removed: the table was {} from the zeros the page never gave",
                            table.va,
                            if held { "held" } else { "refused" }
                        ));
                    }
                }
                if memory_answer != read_back_answer {
                    failures.push(format!(
                        "{name}: pointer tables, the jump-table hole at RVA {hole:#x}: memory against read back:\n  {}",
                        describe_tables(&memory_answer, &read_back_answer)
                    ));
                }
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::path::{Path, PathBuf};

    use rdex::pe_debug::{
        DebugEntry, DebugPayload, PeDebugError, read_pe_debug_directory_from_memory_typed,
        read_pe_debug_directory_typed,
    };
    use rdex::pe_exception::{
        PeExceptionError, PeRuntimeFunction, read_pe_exception_directory_from_memory_typed,
        read_pe_exception_directory_typed,
    };
    use rdex::pe_exports::{
        PeExport, PeExportsError, read_pe_exports_from_memory_with_notes_typed,
        read_pe_exports_with_notes_typed,
    };
    use rdex::pe_image::{PeImage, mapped_data_directory};
    use rdex::pe_imports::{
        ImportNote, PeImport, PeImportsError, iat_range_from_memory,
        read_pe_delay_imports_from_memory_typed, read_pe_delay_imports_typed,
        read_pe_imports_from_memory_with_notes_typed, read_pe_imports_with_notes_typed,
    };
    use rdex::pe_imports_rebuild::{
        PeImportsRebuildError, RebuiltImports, rebuild_delay_imports_from_memory_typed,
        rebuild_imports_from_memory_typed,
    };
    use rdex::pe_load_note::LoadNote;
    use remu64::memory::{MemoryTrait, OwnedMemory};

    /// `IMAGE_DIRECTORY_ENTRY_DEBUG`.
    const DEBUG: usize = 6;
    /// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
    const EXCEPTION: usize = 3;
    /// `IMAGE_DIRECTORY_ENTRY_EXPORT`.
    const EXPORT: usize = 0;
    /// `IMAGE_DIRECTORY_ENTRY_IMPORT`.
    const IMPORT: usize = 1;
    /// `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`.
    const DELAY_IMPORT: usize = 13;
    const PAGE: u64 = 0x1000;

    // Measured 2026-10-12 on this host: 53 + 43 modules (the six optional
    // rustup and `target/release` entries of deep64.list absent), 384 debug
    // entries, 421,571 `.pdata` entries, 1,536 slots, and 96, 90 and 53
    // holes. Each floor sits a little under its measurement, so a Windows
    // update that moves a table does not fail the oracle and a sample that
    // stops loading does.
    const FLOOR_MODULES_64: usize = 50;
    const FLOOR_MODULES_32: usize = 40;
    const FLOOR_DEBUG_ENTRIES: usize = 350;
    const FLOOR_PDATA_ENTRIES: usize = 380_000;
    const FLOOR_SLOTS: usize = 1_500;
    const FLOOR_DIRECTORY_HOLES: usize = 90;
    const FLOOR_PAYLOAD_HOLES: usize = 80;
    const FLOOR_PDATA_HOLES: usize = 50;
    // Task ARCH-AUDIT-3b, measured 2026-10-12 on this host over the same
    // 96 modules: 91 export, 94 import and 72 delay-load directories; 56,161
    // exports, 32,378 imports and 14,648 delay-load imports; 364 holes under
    // the export directory and its tables, 62 under an export name, 188 under
    // import descriptors and lookup tables, 57 under a hint/name entry, 128
    // under an import address table, 144 under delay-load descriptors and
    // name tables, 19 under a delay-load hint/name entry.
    const FLOOR_EXPORT_DIRECTORIES: usize = 85;
    const FLOOR_EXPORTS: usize = 50_000;
    const FLOOR_IMPORT_DIRECTORIES: usize = 88;
    const FLOOR_IMPORTS: usize = 29_000;
    const FLOOR_DELAY_DIRECTORIES: usize = 65;
    const FLOOR_DELAY_IMPORTS: usize = 13_000;
    const FLOOR_EXPORT_HOLES: usize = 340;
    const FLOOR_EXPORT_NAME_HOLES: usize = 55;
    const FLOOR_IMPORT_HOLES: usize = 175;
    const FLOOR_IMPORT_STRING_HOLES: usize = 50;
    const FLOOR_IAT_HOLES: usize = 115;
    const FLOOR_DELAY_HOLES: usize = 130;
    // HOST-26300, 2026-11-09, build 26300.9818: old floor 15 -> 14.
    // Unmodified 7b5485bb and batch both exercise 14 on the same 96 files.
    // Recovered historical subset: page co-residence removes 7 eligible
    // holes, adds 3; the live set adds 3 outside that subset. Equality at
    // base separates this input change from a batch reader regression.
    const FLOOR_DELAY_STRING_HOLES: usize = 14;
    // Task ARCH-AUDIT-3c, the rebuild (`pe_imports_rebuild`) held to the
    // import walk's memory door where the two claim the same facts.
    // Measured 2026-10-13 on this host over the same 96 modules: 72
    // delay-load directories and 14,648 delay-load imports rebuilt, each
    // the walk's; 94 IAT ranges whose 32,378 non-zero slots are exactly the
    // walk's import slots; 144 holes under delay-load descriptors and name
    // tables and 19 under a delay hint/name entry, each refused with the
    // walk's refusal; 72 under a delay-load IAT and 94 under an IAT range,
    // each refused `Unreadable` by the rebuild.
    const FLOOR_REBUILD_DELAY_DIRECTORIES: usize = 65;
    const FLOOR_REBUILD_DELAY_IMPORTS: usize = 13_000;
    const FLOOR_REBUILD_IAT_RANGES: usize = 88;
    const FLOOR_REBUILD_IAT_SLOTS: usize = 29_000;
    const FLOOR_REBUILD_DELAY_HOLES: usize = 130;
    // HOST-26300, 2026-11-09, build 26300.9818: old floor 15 -> 14.
    // Same page-co-residence attribution as the walk above; independently
    // measured rebuild count 14 at unmodified 7b5485bb and at the batch.
    const FLOOR_REBUILD_DELAY_STRING_HOLES: usize = 14;
    const FLOOR_REBUILD_DELAY_IAT_HOLES: usize = 65;
    const FLOOR_REBUILD_IAT_RANGE_HOLES: usize = 88;

    #[derive(Default, Debug)]
    struct Tally {
        modules_64: usize,
        modules_32: usize,
        debug_entries: usize,
        pdata_entries: usize,
        slots: usize,
        directory_holes: usize,
        payload_holes: usize,
        pdata_holes: usize,
        export_directories: usize,
        exports: usize,
        import_directories: usize,
        imports: usize,
        delay_directories: usize,
        delay_imports: usize,
        /// Holes under the export directory and its three tables.
        export_holes: usize,
        /// Holes under an export name on a page of its own.
        export_name_holes: usize,
        /// Holes under the import descriptors and a lookup table.
        import_holes: usize,
        /// Holes under a hint/name entry on a page of its own.
        import_string_holes: usize,
        /// Holes under an import or delay import address table the walk
        /// does not read.
        iat_holes: usize,
        /// Holes under the delay-load descriptors and a delay name table.
        delay_holes: usize,
        /// Holes under a delay hint/name entry on a page of its own.
        delay_string_holes: usize,
        /// Delay-load directories the rebuild and the walk both read.
        rebuild_delay_directories: usize,
        /// Delay-load imports the rebuild gave, each equal to the walk's.
        rebuild_delay_imports: usize,
        /// IAT ranges (directory 12) the rebuild read.
        rebuild_iat_ranges: usize,
        /// Non-zero IAT slots the rebuild read, each the slot of one of the
        /// walk's imports.
        rebuild_iat_slots: usize,
        /// Holes under delay-load descriptors and name tables, rebuilt.
        rebuild_delay_holes: usize,
        /// Holes under a delay hint/name entry, rebuilt.
        rebuild_delay_string_holes: usize,
        /// Holes under a delay-load IAT, which the rebuild reads.
        rebuild_delay_iat_holes: usize,
        /// Holes under an IAT range the rebuild reads.
        rebuild_iat_range_holes: usize,
    }

    /// The sample: every path of both coverage lists present on this host.
    fn sample() -> Vec<PathBuf> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("rdex is one directory below the workspace root");
        let mut out = Vec::new();
        for list in ["deep64.list", "deep32.list"] {
            let path = root.join("remu64-coverage/samples").join(list);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            for line in text.lines().map(str::trim) {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let (optional, entry) = match line.strip_prefix('?') {
                    Some(entry) => (true, entry),
                    None => (false, line),
                };
                let file = if Path::new(entry).is_absolute() {
                    PathBuf::from(entry)
                } else {
                    root.join(entry)
                };
                if !file.exists() {
                    assert!(
                        optional,
                        "{} is listed in {list} without `?` and is not on this host",
                        file.display()
                    );
                    continue;
                }
                out.push(file);
            }
        }
        out
    }

    /// A refusal with the text that names the image and the memory's own
    /// sentence blanked: everything else is compared.
    fn blank_debug(mut error: PeDebugError) -> PeDebugError {
        match &mut error {
            PeDebugError::Headers { reason, .. } => reason.clear(),
            PeDebugError::Unreadable { image, reason, .. } => {
                image.clear();
                reason.clear();
            }
            PeDebugError::NotWholeEntries { image, .. }
            | PeDebugError::TooManyEntries { image, .. }
            | PeDebugError::OverflowsRva { image, .. }
            | PeDebugError::OutsideImage { image, .. }
            | PeDebugError::PayloadAboveCeiling { image, .. }
            | PeDebugError::RvaAboveBase { image, .. } => image.clear(),
            other => panic!("a debug refusal this oracle does not normalise: {other:?}"),
        }
        error
    }

    fn debug_shape(
        answer: Result<Vec<DebugEntry>, PeDebugError>,
    ) -> Result<Vec<DebugEntry>, PeDebugError> {
        answer
            .map(|entries| {
                entries
                    .into_iter()
                    .map(|mut entry| {
                        if let DebugPayload::NotRead { refusal, .. } = &mut entry.payload {
                            *refusal = blank_debug(refusal.clone());
                        }
                        entry
                    })
                    .collect()
            })
            .map_err(blank_debug)
    }

    fn blank_exception(mut error: PeExceptionError) -> PeExceptionError {
        match &mut error {
            PeExceptionError::Headers { reason } | PeExceptionError::Unreadable { reason, .. } => {
                reason.clear()
            }
            PeExceptionError::OverflowsRva { image, .. }
            | PeExceptionError::OutsideImage { image, .. }
            | PeExceptionError::AboveCeiling { image, .. }
            | PeExceptionError::UnsupportedMachine { image, .. } => image.clear(),
            PeExceptionError::NotWholeEntries { .. }
            | PeExceptionError::RvaAboveBase { .. }
            | PeExceptionError::NotSorted { .. } => {}
            other => panic!("an exception refusal this oracle does not normalise: {other:?}"),
        }
        error
    }

    fn exception_shape(
        answer: Result<Vec<PeRuntimeFunction>, PeExceptionError>,
    ) -> Result<Vec<PeRuntimeFunction>, PeExceptionError> {
        answer.map_err(blank_exception)
    }

    /// The module's bytes as the loader lays them out, at its base.
    fn mapped(image: &PeImage) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        image
            .map_into(&mut memory)
            .expect("a loaded image maps into an empty memory");
        memory
    }

    /// `memory` with the page at `rva` of the module at `base` unmapped, the
    /// doors run over it, and the page put back.
    fn with_hole<T>(
        memory: &mut OwnedMemory,
        base: u64,
        rva: u64,
        run: impl FnOnce(&OwnedMemory) -> T,
    ) -> T {
        let address = base + (rva & !(PAGE - 1));
        let permissions = memory.permissions(address).expect("a mapped page");
        let mut bytes = vec![0u8; PAGE as usize];
        memory.read(address, &mut bytes).expect("a readable page");
        memory
            .unmap(address, PAGE as usize)
            .expect("one page unmaps");
        let answer = run(memory);
        memory
            .map(address, PAGE as usize, permissions)
            .expect("the page maps back");
        memory.write_code(address, &bytes).expect("and is restored");
        answer
    }

    fn page_of(rva: u64) -> u64 {
        rva & !(PAGE - 1)
    }

    pub fn run() {
        let mut tally = Tally::default();
        let mut failures: Vec<String> = Vec::new();
        for path in sample() {
            let name = path.display().to_string();
            let file = crate::host_files::read_or_panic(&path);
            let image = match PeImage::load(&file) {
                Ok(image) => image,
                Err(error) => panic!("{name}: a sample module does not load: {error:#}"),
            };
            compare_module(&name, &image, &mut tally, &mut failures);
        }
        eprintln!("module source parity: {tally:?}");
        assert!(
            failures.is_empty(),
            "{} disagreement(s) between the doors:\n{}",
            failures.len(),
            failures.join("\n")
        );
        let floors = [
            ("64-bit modules", tally.modules_64, FLOOR_MODULES_64),
            ("32-bit modules", tally.modules_32, FLOOR_MODULES_32),
            ("debug entries", tally.debug_entries, FLOOR_DEBUG_ENTRIES),
            (".pdata entries", tally.pdata_entries, FLOOR_PDATA_ENTRIES),
            ("directory slots", tally.slots, FLOOR_SLOTS),
            (
                "debug directory holes",
                tally.directory_holes,
                FLOOR_DIRECTORY_HOLES,
            ),
            (
                "debug payload holes",
                tally.payload_holes,
                FLOOR_PAYLOAD_HOLES,
            ),
            (".pdata holes", tally.pdata_holes, FLOOR_PDATA_HOLES),
            (
                "export directories",
                tally.export_directories,
                FLOOR_EXPORT_DIRECTORIES,
            ),
            ("exports", tally.exports, FLOOR_EXPORTS),
            (
                "import directories",
                tally.import_directories,
                FLOOR_IMPORT_DIRECTORIES,
            ),
            ("imports", tally.imports, FLOOR_IMPORTS),
            (
                "delay-load directories",
                tally.delay_directories,
                FLOOR_DELAY_DIRECTORIES,
            ),
            (
                "delay-load imports",
                tally.delay_imports,
                FLOOR_DELAY_IMPORTS,
            ),
            ("export holes", tally.export_holes, FLOOR_EXPORT_HOLES),
            (
                "export name holes",
                tally.export_name_holes,
                FLOOR_EXPORT_NAME_HOLES,
            ),
            ("import holes", tally.import_holes, FLOOR_IMPORT_HOLES),
            (
                "import hint/name holes",
                tally.import_string_holes,
                FLOOR_IMPORT_STRING_HOLES,
            ),
            (
                "import address table holes",
                tally.iat_holes,
                FLOOR_IAT_HOLES,
            ),
            ("delay-load holes", tally.delay_holes, FLOOR_DELAY_HOLES),
            (
                "delay-load hint/name holes",
                tally.delay_string_holes,
                FLOOR_DELAY_STRING_HOLES,
            ),
            (
                "delay-load directories rebuilt",
                tally.rebuild_delay_directories,
                FLOOR_REBUILD_DELAY_DIRECTORIES,
            ),
            (
                "delay-load imports rebuilt",
                tally.rebuild_delay_imports,
                FLOOR_REBUILD_DELAY_IMPORTS,
            ),
            (
                "IAT ranges rebuilt",
                tally.rebuild_iat_ranges,
                FLOOR_REBUILD_IAT_RANGES,
            ),
            (
                "IAT slots rebuilt",
                tally.rebuild_iat_slots,
                FLOOR_REBUILD_IAT_SLOTS,
            ),
            (
                "delay-load holes rebuilt",
                tally.rebuild_delay_holes,
                FLOOR_REBUILD_DELAY_HOLES,
            ),
            (
                "delay-load hint/name holes rebuilt",
                tally.rebuild_delay_string_holes,
                FLOOR_REBUILD_DELAY_STRING_HOLES,
            ),
            (
                "delay-load IAT holes rebuilt",
                tally.rebuild_delay_iat_holes,
                FLOOR_REBUILD_DELAY_IAT_HOLES,
            ),
            (
                "IAT range holes rebuilt",
                tally.rebuild_iat_range_holes,
                FLOOR_REBUILD_IAT_RANGE_HOLES,
            ),
        ];
        for (what, compared, floor) in floors {
            assert!(
                compared >= floor,
                "{what}: {compared} compared, below the floor of {floor}; the oracle compared too little to mean anything ({tally:?})"
            );
        }
    }

    fn compare_module(name: &str, image: &PeImage, tally: &mut Tally, failures: &mut Vec<String>) {
        let base = image.base();
        if image.is_64_bit() {
            tally.modules_64 += 1;
        } else {
            tally.modules_32 += 1;
        }
        let mut memory = mapped(image);

        // (a) The slots, all sixteen, by the readers' rule.
        for index in 0..16 {
            let file_slot = image.data_directory(index);
            let memory_slot = mapped_data_directory(&memory, base, index)
                .unwrap_or_else(|error| panic!("{name}: slot {index}: {error:#}"))
                .filter(|&(rva, size)| rva != 0 && size != 0);
            tally.slots += 1;
            if file_slot != memory_slot {
                failures.push(format!(
                    "{name}: data directory {index}: the file says {file_slot:?}, the memory {memory_slot:?}"
                ));
            }
        }

        // (a) The readers, three doors over the same bytes.
        let read_back = PeImage::from_mapped_memory(&memory, base)
            .unwrap_or_else(|error| panic!("{name}: read back: {error:#}"));
        let debug_file = debug_shape(read_pe_debug_directory_typed(image));
        let debug_memory = debug_shape(read_pe_debug_directory_from_memory_typed(&memory, base));
        let debug_read_back = debug_shape(read_pe_debug_directory_typed(&read_back));
        if debug_file != debug_memory || debug_file != debug_read_back {
            failures.push(format!(
                "{name}: debug directory: file {debug_file:?}\n  memory {debug_memory:?}\n  read back {debug_read_back:?}"
            ));
        }
        let exception_file = exception_shape(read_pe_exception_directory_typed(image));
        let exception_memory =
            exception_shape(read_pe_exception_directory_from_memory_typed(&memory, base));
        let exception_read_back = exception_shape(read_pe_exception_directory_typed(&read_back));
        if exception_file != exception_memory || exception_file != exception_read_back {
            failures.push(format!(
                "{name}: exception directory: file {:?}, memory {:?}, read back {:?} (lengths or refusals)",
                exception_file.as_ref().map(Vec::len),
                exception_memory.as_ref().map(Vec::len),
                exception_read_back.as_ref().map(Vec::len),
            ));
        }
        compare_name_readers(name, image, &read_back, &memory, tally, failures);
        compare_rebuild(name, image, &memory, tally, failures);
        if let Ok(entries) = &debug_file {
            tally.debug_entries += entries.len();
        }
        if let Ok(entries) = &exception_file {
            tally.pdata_entries += entries.len();
        }

        // (b) A hole under the debug directory's first entry.
        if let (Some((directory_rva, directory_size)), Ok(entries)) =
            (image.data_directory(DEBUG), &debug_file)
        {
            let hole = page_of(u64::from(directory_rva));
            let (memory_answer, read_back_answer) = with_hole(&mut memory, base, hole, |memory| {
                doors_over_debug(memory, base)
            });
            tally.directory_holes += 1;
            let refused = |answer: &Result<Vec<DebugEntry>, PeDebugError>| {
                matches!(answer, Err(PeDebugError::Unreadable { .. }))
            };
            if !refused(&memory_answer) || !refused(&read_back_answer) {
                failures.push(format!(
                    "{name}: the page at RVA {hole:#x} under the debug directory removed: memory {memory_answer:?}\n  read back {read_back_answer:?}"
                ));
            } else if memory_answer != read_back_answer {
                failures.push(format!(
                    "{name}: the debug directory hole at RVA {hole:#x}: the doors refuse differently: memory {memory_answer:?}, read back {read_back_answer:?}"
                ));
            }

            // (b) A hole under one payload on a page the directory does not
            // touch: that entry alone is NotRead, every other as in (a).
            let directory_pages = page_of(u64::from(directory_rva))
                ..=page_of(u64::from(directory_rva) + u64::from(directory_size) - 1);
            let payload_page = entries
                .iter()
                .filter(|entry| entry.rva != 0 && entry.size != 0)
                .filter(|entry| !matches!(entry.payload, DebugPayload::NotRead { .. }))
                .map(|entry| page_of(u64::from(entry.rva)))
                .find(|page| !directory_pages.contains(page) && *page != 0);
            if let Some(hole) = payload_page {
                let (memory_answer, read_back_answer) =
                    with_hole(&mut memory, base, hole, |memory| {
                        doors_over_debug(memory, base)
                    });
                tally.payload_holes += 1;
                let expected: Vec<DebugEntry> = entries
                    .iter()
                    .map(|entry| {
                        let start = u64::from(entry.rva);
                        let end = start + u64::from(entry.size);
                        let touched =
                            entry.rva != 0 && entry.size != 0 && start < hole + PAGE && end > hole;
                        if !touched {
                            return entry.clone();
                        }
                        let mut entry = entry.clone();
                        entry.payload = match memory_answer.as_ref().ok().and_then(|got| {
                            got.iter()
                                .find(|got| got.rva == entry.rva && got.kind == entry.kind)
                                .map(|got| got.payload.clone())
                        }) {
                            Some(payload @ DebugPayload::NotRead { .. }) => payload,
                            _ => DebugPayload::Other(b"expected NotRead (Unreadable)".to_vec()),
                        };
                        entry
                    })
                    .collect();
                let not_read_unreadable = |answer: &Result<Vec<DebugEntry>, PeDebugError>| {
                    answer.as_ref().is_ok_and(|got| {
                        got.iter().all(|entry| match &entry.payload {
                            DebugPayload::NotRead { refusal, .. } => {
                                matches!(refusal, PeDebugError::Unreadable { .. })
                            }
                            _ => true,
                        })
                    })
                };
                if memory_answer.as_ref().ok() != Some(&expected)
                    || read_back_answer != memory_answer
                    || !not_read_unreadable(&memory_answer)
                {
                    failures.push(format!(
                        "{name}: the page at RVA {hole:#x} under a debug payload removed: expected {expected:?}\n  memory {memory_answer:?}\n  read back {read_back_answer:?}"
                    ));
                }
            }
        }

        holes_under_name_readers(name, image, &mut memory, tally, failures);
        holes_under_rebuild(name, image, &mut memory, tally, failures);

        // (b) A hole in the middle of the `.pdata` table.
        if let (Some((directory_rva, directory_size)), Ok(table)) =
            (image.data_directory(EXCEPTION), &exception_file)
            && image.is_64_bit()
            && !table.is_empty()
        {
            let hole = page_of(u64::from(directory_rva) + u64::from(directory_size) / 2);
            let (memory_answer, read_back_answer) = with_hole(&mut memory, base, hole, |memory| {
                let read_back = PeImage::from_mapped_memory(memory, base)
                    .unwrap_or_else(|error| panic!("{name}: read back: {error:#}"));
                (
                    exception_shape(read_pe_exception_directory_from_memory_typed(memory, base)),
                    exception_shape(read_pe_exception_directory_typed(&read_back)),
                )
            });
            tally.pdata_holes += 1;
            let refused = |answer: &Result<Vec<PeRuntimeFunction>, PeExceptionError>| {
                matches!(answer, Err(PeExceptionError::Unreadable { .. }))
            };
            if !refused(&memory_answer)
                || !refused(&read_back_answer)
                || memory_answer != read_back_answer
            {
                failures.push(format!(
                    "{name}: the page at RVA {hole:#x} in the middle of .pdata removed: memory {:?}, read back {:?}",
                    memory_answer.as_ref().map(Vec::len),
                    read_back_answer.as_ref().map(Vec::len),
                ));
            }
        }
    }

    /// The memory door, and the file door over the image read back out of
    /// the memory.
    fn doors_over_debug(
        memory: &OwnedMemory,
        base: u64,
    ) -> (
        Result<Vec<DebugEntry>, PeDebugError>,
        Result<Vec<DebugEntry>, PeDebugError>,
    ) {
        let read_back = PeImage::from_mapped_memory(memory, base)
            .unwrap_or_else(|error| panic!("read back at {base:#x}: {error:#}"));
        (
            debug_shape(read_pe_debug_directory_from_memory_typed(memory, base)),
            debug_shape(read_pe_debug_directory_typed(&read_back)),
        )
    }

    // -----------------------------------------------------------------------
    // Exports, imports and delay-load imports (task ARCH-AUDIT-3b)
    // -----------------------------------------------------------------------

    type Exports = Result<(Vec<PeExport>, Vec<LoadNote>), PeExportsError>;
    type Imports = Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError>;
    type Delay = Result<Vec<PeImport>, PeImportsError>;

    fn blank_exports(mut error: PeExportsError) -> PeExportsError {
        match &mut error {
            PeExportsError::Headers { reason } => reason.clear(),
            PeExportsError::Unreadable { image, reason, .. } => {
                image.clear();
                reason.clear();
            }
            PeExportsError::TooSmall { image, .. }
            | PeExportsError::TableOverflowsRva { image, .. }
            | PeExportsError::CountOverflowsSize { image, .. }
            | PeExportsError::OutsideImage { image, .. }
            | PeExportsError::OrdinalBaseAboveU16 { image, .. }
            | PeExportsError::OrdinalsPastU16 { image, .. }
            | PeExportsError::NamesWithoutOrdinals { image, .. }
            | PeExportsError::CountAboveCeiling { image, .. }
            | PeExportsError::NameTooLong { image, .. }
            | PeExportsError::NameNotUtf8 { image, .. }
            | PeExportsError::ForwarderUnterminated { image, .. }
            | PeExportsError::ForwarderWithoutDot { image, .. }
            | PeExportsError::ForwarderWithoutSymbol { image, .. }
            | PeExportsError::ForwarderOrdinalNotU16 { image, .. } => image.clear(),
            other => panic!("an export refusal this oracle does not normalise: {other:?}"),
        }
        error
    }

    fn blank_imports(mut error: PeImportsError) -> PeImportsError {
        match &mut error {
            PeImportsError::Headers { reason } => reason.clear(),
            PeImportsError::Unreadable { image, reason, .. } => {
                image.clear();
                reason.clear();
            }
            PeImportsError::OutsideImage { image, .. }
            | PeImportsError::ChainUnterminated { image, .. }
            | PeImportsError::StringUnterminated { image, .. }
            | PeImportsError::NameTooLong { image, .. }
            | PeImportsError::EmptyImportName { image, .. }
            | PeImportsError::NoLibraryName { image, .. }
            | PeImportsError::ThunkNotAnRva { image, .. }
            | PeImportsError::BoundWithoutLookupTable { image, .. }
            | PeImportsError::NullFirstThunk { image, .. }
            | PeImportsError::SlotOutsideImage { image, .. }
            | PeImportsError::SlotOutsideIatDirectory { image, .. }
            | PeImportsError::TooManyDescriptors { image, .. }
            | PeImportsError::TooManySlots { image, .. }
            | PeImportsError::NameBytesAboveCeiling { image, .. }
            | PeImportsError::DelayNotRvaBased { image, .. }
            | PeImportsError::DelayDescriptorIncomplete { image, .. } => image.clear(),
            other => panic!("an import refusal this oracle does not normalise: {other:?}"),
        }
        error
    }

    /// The three readers' answers through one door.
    #[derive(Debug, PartialEq)]
    struct NameReaders {
        exports: Exports,
        imports: Imports,
        delay: Delay,
    }

    fn file_door(image: &PeImage) -> NameReaders {
        NameReaders {
            exports: read_pe_exports_with_notes_typed(image).map_err(blank_exports),
            imports: read_pe_imports_with_notes_typed(image).map_err(blank_imports),
            delay: read_pe_delay_imports_typed(image).map_err(blank_imports),
        }
    }

    fn memory_door(memory: &OwnedMemory, base: u64) -> NameReaders {
        NameReaders {
            exports: read_pe_exports_from_memory_with_notes_typed(memory, base)
                .map_err(blank_exports),
            imports: read_pe_imports_from_memory_with_notes_typed(memory, base)
                .map_err(blank_imports),
            delay: read_pe_delay_imports_from_memory_typed(memory, base).map_err(blank_imports),
        }
    }

    /// (a) for the three readers: the file door over the image, the memory
    /// door, and the file door over the image read back out of the memory.
    fn compare_name_readers(
        name: &str,
        image: &PeImage,
        read_back: &PeImage,
        memory: &OwnedMemory,
        tally: &mut Tally,
        failures: &mut Vec<String>,
    ) {
        let file = file_door(image);
        let from_memory = memory_door(memory, image.base());
        let from_read_back = file_door(read_back);
        for (what, differs) in [
            (
                "exports",
                file.exports != from_memory.exports || file.exports != from_read_back.exports,
            ),
            (
                "imports",
                file.imports != from_memory.imports || file.imports != from_read_back.imports,
            ),
            (
                "delay-load imports",
                file.delay != from_memory.delay || file.delay != from_read_back.delay,
            ),
        ] {
            if differs {
                failures.push(format!(
                    "{name}: {what}: the doors disagree:\n  file {:?}\n  memory {:?}\n  read back {:?}",
                    shorten(&file),
                    shorten(&from_memory),
                    shorten(&from_read_back)
                ));
            }
        }
        if image.data_directory(EXPORT).is_some() {
            tally.export_directories += 1;
        }
        if image.data_directory_rva(IMPORT).is_some() {
            tally.import_directories += 1;
        }
        if image.data_directory_rva(DELAY_IMPORT).is_some() {
            tally.delay_directories += 1;
        }
        if let Ok((exports, _)) = &file.exports {
            tally.exports += exports.len();
        }
        if let Ok((imports, _)) = &file.imports {
            tally.imports += imports.len();
        }
        if let Ok(imports) = &file.delay {
            tally.delay_imports += imports.len();
        }
    }

    /// A failure message's view of the three answers: lengths and refusals.
    fn shorten(readers: &NameReaders) -> String {
        format!(
            "exports {:?}, imports {:?}, delay {:?}",
            readers
                .exports
                .as_ref()
                .map(|(exports, notes)| (exports.len(), notes.len())),
            readers
                .imports
                .as_ref()
                .map(|(imports, notes)| (imports.len(), notes.len())),
            readers.delay.as_ref().map(Vec::len),
        )
    }

    fn u32_at(memory: &OwnedMemory, base: u64, rva: u32) -> u32 {
        memory.read_u32(base + u64::from(rva)).unwrap_or(0)
    }

    /// What the walk must answer with a page removed: `Read` — a page it
    /// reads — is refused `Unreadable` by both doors; `NotRead` leaves the
    /// answer what it was with the page there, or is refused `Unreadable`
    /// when the page holds something else the walk reads.
    #[derive(Clone, Copy, PartialEq)]
    enum Expect {
        Read,
        NotRead,
    }

    /// One reader's hole: its answer from the memory door and from the file
    /// door over the image read back, held to the rule.
    #[expect(
        clippy::too_many_arguments,
        reason = "a test's one check, named in place"
    )]
    fn check_hole<T: PartialEq + std::fmt::Debug, E: PartialEq + std::fmt::Debug>(
        name: &str,
        kind: &str,
        page: u64,
        expect: Expect,
        whole: &Result<T, E>,
        memory_answer: &Result<T, E>,
        read_back_answer: &Result<T, E>,
        unreadable: impl Fn(&E) -> bool,
        failures: &mut Vec<String>,
    ) {
        let refused = |answer: &Result<T, E>| answer.as_ref().err().is_some_and(&unreadable);
        let ok = match expect {
            Expect::Read => refused(memory_answer) && refused(read_back_answer),
            Expect::NotRead => {
                (refused(memory_answer) || memory_answer == whole)
                    && (refused(read_back_answer) || read_back_answer == whole)
            }
        } && memory_answer == read_back_answer;
        if !ok {
            let brief = |answer: &Result<T, E>| match answer {
                Ok(_) if answer == whole => "Ok, as with the page there".to_string(),
                Ok(_) => "Ok, but not what the doors answer with the page there".to_string(),
                Err(error) => format!("{error:?}"),
            };
            failures.push(format!(
                "{name}: the page at RVA {page:#x} under {kind} removed: memory {}\n  read back {}",
                brief(memory_answer),
                brief(read_back_answer)
            ));
        }
    }

    /// (b) for the three readers.
    fn holes_under_name_readers(
        name: &str,
        image: &PeImage,
        memory: &mut OwnedMemory,
        tally: &mut Tally,
        failures: &mut Vec<String>,
    ) {
        let base = image.base();
        let size_of_image = image.size_of_image();
        let whole = memory_door(memory, base);
        let usable =
            |page: u64, taken: &[u64]| page != 0 && page < size_of_image && !taken.contains(&page);
        // Every hole runs both doors over the memory with the page removed.
        let run = |memory: &mut OwnedMemory, page: u64| {
            with_hole(memory, base, page, |memory| {
                let read_back = PeImage::from_mapped_memory(memory, base)
                    .unwrap_or_else(|error| panic!("{name}: read back: {error:#}"));
                (memory_door(memory, base), file_door(&read_back))
            })
        };
        let export_unreadable =
            |error: &PeExportsError| matches!(error, PeExportsError::Unreadable { .. });
        let import_unreadable =
            |error: &PeImportsError| matches!(error, PeImportsError::Unreadable { .. });
        let width: u32 = if image.is_64_bit() { 8 } else { 4 };
        let ordinal_flag: u64 = if image.is_64_bit() { 1 << 63 } else { 1 << 31 };
        let thunk = |memory: &OwnedMemory, rva: u32| -> u64 {
            if width == 8 {
                memory.read_u64(base + u64::from(rva)).unwrap_or(0)
            } else {
                u64::from(u32_at(memory, base, rva))
            }
        };
        // The first named thunk of the table at `table` whose hint/name page
        // is none of `taken`.
        let hint_name_page = |memory: &OwnedMemory, table: u32, taken: &[u64]| {
            (0..256u32)
                .map(|index| thunk(memory, table + index * width))
                .take_while(|&value| value != 0)
                .filter(|&value| value & ordinal_flag == 0)
                .map(|value| page_of(value & 0xFFFF_FFFF))
                .find(|&page| usable(page, taken))
        };

        // Exports.
        if let (Some((directory, _)), Ok((exports, _))) =
            (image.data_directory(EXPORT), &whole.exports)
            && !exports.is_empty()
        {
            let field = |offset: u32| u32_at(memory, base, directory + offset);
            let (functions, names) = (field(20), field(24));
            let (address_table, name_table, ordinal_table) = (field(28), field(32), field(36));
            let mut pages = vec![("the export directory", page_of(u64::from(directory)))];
            if functions != 0 && address_table != 0 {
                pages.push((
                    "the export address table",
                    page_of(u64::from(address_table) + 4 * u64::from(functions / 2)),
                ));
            }
            if names != 0 && name_table != 0 && ordinal_table != 0 {
                pages.push((
                    "the export name pointer table",
                    page_of(u64::from(name_table) + 4 * u64::from(names / 2)),
                ));
                pages.push((
                    "the export ordinal table",
                    page_of(u64::from(ordinal_table) + 2 * u64::from(names / 2)),
                ));
            }
            let taken: Vec<u64> = pages.iter().map(|&(_, page)| page).collect();
            let name_page = (names != 0 && name_table != 0)
                .then(|| {
                    (names / 2..names)
                        .chain(0..names / 2)
                        .take(256)
                        .map(|index| {
                            page_of(u64::from(u32_at(memory, base, name_table + 4 * index)))
                        })
                        .find(|&page| usable(page, &taken))
                })
                .flatten();
            for (kind, page) in pages
                .into_iter()
                .chain(name_page.map(|page| ("an export name", page)))
            {
                if page == 0 || page >= size_of_image {
                    continue;
                }
                let (memory_answer, read_back_answer) = run(memory, page);
                if kind == "an export name" {
                    tally.export_name_holes += 1;
                } else {
                    tally.export_holes += 1;
                }
                check_hole(
                    name,
                    kind,
                    page,
                    Expect::Read,
                    &whole.exports,
                    &memory_answer.exports,
                    &read_back_answer.exports,
                    export_unreadable,
                    failures,
                );
            }
        }

        // Imports.
        if let (Some(directory), Ok((imports, _))) =
            (image.data_directory_rva(IMPORT), &whole.imports)
            && !imports.is_empty()
        {
            let lookup = u32_at(memory, base, directory);
            let first_thunk = u32_at(memory, base, directory + 16);
            let table = if lookup != 0 { lookup } else { first_thunk };
            let mut pages = vec![
                (
                    "the import descriptors",
                    page_of(u64::from(directory)),
                    Expect::Read,
                ),
                (
                    "an import lookup table",
                    page_of(u64::from(table)),
                    Expect::Read,
                ),
            ];
            let taken: Vec<u64> = pages.iter().map(|&(_, page, _)| page).collect();
            if let Some(page) = hint_name_page(memory, table, &taken) {
                pages.push(("a hint/name entry", page, Expect::Read));
            }
            let taken: Vec<u64> = pages.iter().map(|&(_, page, _)| page).collect();
            let iat = page_of(u64::from(first_thunk));
            if lookup != 0 && usable(iat, &taken) {
                pages.push(("an import address table", iat, Expect::NotRead));
            }
            for (kind, page, expect) in pages {
                if page == 0 || page >= size_of_image {
                    continue;
                }
                let (memory_answer, read_back_answer) = run(memory, page);
                match (kind, expect) {
                    (_, Expect::NotRead) => tally.iat_holes += 1,
                    ("a hint/name entry", _) => tally.import_string_holes += 1,
                    _ => tally.import_holes += 1,
                }
                check_hole(
                    name,
                    kind,
                    page,
                    expect,
                    &whole.imports,
                    &memory_answer.imports,
                    &read_back_answer.imports,
                    import_unreadable,
                    failures,
                );
            }
        }

        // Delay-load imports.
        if let (Some(directory), Ok(imports)) =
            (image.data_directory_rva(DELAY_IMPORT), &whole.delay)
            && !imports.is_empty()
        {
            let iat = u32_at(memory, base, directory + 12);
            let table = u32_at(memory, base, directory + 16);
            let mut pages = vec![
                (
                    "the delay-load descriptors",
                    page_of(u64::from(directory)),
                    Expect::Read,
                ),
                (
                    "a delay-load name table",
                    page_of(u64::from(table)),
                    Expect::Read,
                ),
            ];
            let taken: Vec<u64> = pages.iter().map(|&(_, page, _)| page).collect();
            if let Some(page) = hint_name_page(memory, table, &taken) {
                pages.push(("a delay-load hint/name entry", page, Expect::Read));
            }
            let taken: Vec<u64> = pages.iter().map(|&(_, page, _)| page).collect();
            let iat = page_of(u64::from(iat));
            if usable(iat, &taken) {
                pages.push(("a delay-load import address table", iat, Expect::NotRead));
            }
            for (kind, page, expect) in pages {
                if page == 0 || page >= size_of_image {
                    continue;
                }
                let (memory_answer, read_back_answer) = run(memory, page);
                match (kind, expect) {
                    (_, Expect::NotRead) => tally.iat_holes += 1,
                    ("a delay-load hint/name entry", _) => tally.delay_string_holes += 1,
                    _ => tally.delay_holes += 1,
                }
                check_hole(
                    name,
                    kind,
                    page,
                    expect,
                    &whole.delay,
                    &memory_answer.delay,
                    &read_back_answer.delay,
                    import_unreadable,
                    failures,
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // The rebuild (task ARCH-AUDIT-3c)
    // -----------------------------------------------------------------------

    type Rebuilt = Result<RebuiltImports, PeImportsRebuildError>;

    /// The rebuild's delay-load door with no loaded modules: every slot's
    /// import comes from its descriptor's own table, so the answer claims
    /// what the walk claims.
    fn rebuild_delay(memory: &OwnedMemory, base: u64) -> Rebuilt {
        let exports_of = |_: u64| None;
        rebuild_delay_imports_from_memory_typed(memory, base, &[], &exports_of)
    }

    /// The rebuild's IAT-range door over directory 12, when the module
    /// declares one.
    fn rebuild_range(memory: &OwnedMemory, base: u64) -> Option<Rebuilt> {
        let range = iat_range_from_memory(memory, base).ok().flatten()?;
        let exports_of = |_: u64| None;
        Some(rebuild_imports_from_memory_typed(
            memory,
            base,
            range,
            &[],
            &exports_of,
        ))
    }

    /// The walk's imports as the rebuild lists them: one per slot (the
    /// last listing of a slot wins, as the rebuild's table does), by slot.
    fn per_slot(imports: &[PeImport]) -> Vec<PeImport> {
        let by_slot: std::collections::BTreeMap<u32, &PeImport> = imports
            .iter()
            .map(|import| (import.iat_rva, import))
            .collect();
        by_slot.into_values().cloned().collect()
    }

    /// (a) for the rebuild: its delay-load door against the walk's memory
    /// door — the same imports, slot for slot, or the walk's refusal carried
    /// whole — and its IAT-range door against the walk's import list: the
    /// range's non-zero slots are exactly the walk's import slots.
    fn compare_rebuild(
        name: &str,
        image: &PeImage,
        memory: &OwnedMemory,
        tally: &mut Tally,
        failures: &mut Vec<String>,
    ) {
        let base = image.base();
        let walked = read_pe_delay_imports_from_memory_typed(memory, base);
        match (&walked, rebuild_delay(memory, base)) {
            (Ok(walked), Ok(rebuilt)) => {
                let expected = per_slot(walked);
                if rebuilt.imports != expected || !rebuilt.unresolved.is_empty() {
                    failures.push(format!(
                        "{name}: the rebuild's delay-load imports differ from the walk's: {} imports and {} unresolved, against {} slots",
                        rebuilt.imports.len(),
                        rebuilt.unresolved.len(),
                        expected.len()
                    ));
                } else if image.data_directory_rva(DELAY_IMPORT).is_some() {
                    tally.rebuild_delay_directories += 1;
                    tally.rebuild_delay_imports += rebuilt.imports.len();
                }
            }
            (Err(walked), Err(PeImportsRebuildError::DelayDirectory(rebuilt)))
                if walked == &rebuilt => {}
            (walked, rebuilt) => failures.push(format!(
                "{name}: delay-load imports: the walk {:?}, the rebuild {:?}",
                walked.as_ref().map(Vec::len),
                rebuilt.as_ref().map(|r| r.imports.len())
            )),
        }

        let Some(range) = rebuild_range(memory, base) else {
            return;
        };
        let Ok((imports, notes)) = read_pe_imports_from_memory_with_notes_typed(memory, base)
        else {
            return;
        };
        if !notes.is_empty() {
            return;
        }
        match range {
            Ok(rebuilt) => {
                let mut slots: Vec<u32> = rebuilt.unresolved_rvas();
                slots.extend(rebuilt.imports.iter().map(|import| import.iat_rva));
                slots.sort_unstable();
                let mut expected: Vec<u32> = imports.iter().map(|import| import.iat_rva).collect();
                expected.sort_unstable();
                expected.dedup();
                if slots != expected {
                    failures.push(format!(
                        "{name}: the IAT range's non-zero slots are not the walk's import slots: {} against {}",
                        slots.len(),
                        expected.len()
                    ));
                } else {
                    tally.rebuild_iat_ranges += 1;
                    tally.rebuild_iat_slots += slots.len();
                }
            }
            Err(error) => failures.push(format!(
                "{name}: the walk reads the imports and the rebuild refuses their IAT range: {error}"
            )),
        }
    }

    /// (b) for the rebuild: a page under its delay-load descriptors, a
    /// delay name table or a delay hint/name entry is refused with the
    /// walk's refusal (the walk's memory door's, value for value); a page
    /// under a delay-load IAT or under the IAT range — which the rebuild
    /// reads and the walk does not — is refused `Unreadable` by the
    /// rebuild. Never an answer read from zeros.
    fn holes_under_rebuild(
        name: &str,
        image: &PeImage,
        memory: &mut OwnedMemory,
        tally: &mut Tally,
        failures: &mut Vec<String>,
    ) {
        let base = image.base();
        let size_of_image = image.size_of_image();
        let usable =
            |page: u64, taken: &[u64]| page != 0 && page < size_of_image && !taken.contains(&page);
        let width: u32 = if image.is_64_bit() { 8 } else { 4 };
        let ordinal_flag: u64 = if image.is_64_bit() { 1 << 63 } else { 1 << 31 };
        let unreadable =
            |answer: &Rebuilt| matches!(answer, Err(PeImportsRebuildError::Unreadable { .. }));

        // The delay-load directory.
        if let (Some(directory), Ok(walked)) = (
            image.data_directory_rva(DELAY_IMPORT),
            read_pe_delay_imports_from_memory_typed(memory, base),
        ) && !walked.is_empty()
        {
            let iat = u32_at(memory, base, directory + 12);
            let table = u32_at(memory, base, directory + 16);
            let mut pages = vec![
                (
                    "the delay-load descriptors",
                    page_of(u64::from(directory)),
                    true,
                ),
                ("a delay-load name table", page_of(u64::from(table)), true),
            ];
            let taken: Vec<u64> = pages.iter().map(|&(_, page, _)| page).collect();
            let thunk = |rva: u32| -> u64 {
                if width == 8 {
                    memory.read_u64(base + u64::from(rva)).unwrap_or(0)
                } else {
                    u64::from(u32_at(memory, base, rva))
                }
            };
            if let Some(page) = (0..256u32)
                .map(|index| thunk(table + index * width))
                .take_while(|&value| value != 0)
                .filter(|&value| value & ordinal_flag == 0)
                .map(|value| page_of(value & 0xFFFF_FFFF))
                .find(|&page| usable(page, &taken))
            {
                pages.push(("a delay-load hint/name entry", page, true));
            }
            let taken: Vec<u64> = pages.iter().map(|&(_, page, _)| page).collect();
            let iat = page_of(u64::from(iat));
            if usable(iat, &taken) {
                pages.push(("a delay-load import address table", iat, false));
            }
            for (kind, page, walked_reads_it) in pages {
                if !usable(page, &[]) {
                    continue;
                }
                let (walk, rebuilt) = with_hole(memory, base, page, |memory| {
                    (
                        read_pe_delay_imports_from_memory_typed(memory, base),
                        rebuild_delay(memory, base),
                    )
                });
                let ok = if walked_reads_it {
                    match (&walk, &rebuilt) {
                        (
                            Err(walk @ PeImportsError::Unreadable { .. }),
                            Err(PeImportsRebuildError::DelayDirectory(rebuilt)),
                        ) => walk == rebuilt,
                        _ => false,
                    }
                } else {
                    // The walk reads no IAT, the rebuild every slot. When
                    // the page holds something the walk reads too, the walk
                    // refuses it first, and the rebuild with it.
                    match (&walk, &rebuilt) {
                        (Ok(_), rebuilt) => unreadable(rebuilt),
                        (
                            Err(walk @ PeImportsError::Unreadable { .. }),
                            Err(PeImportsRebuildError::DelayDirectory(rebuilt)),
                        ) => walk == rebuilt,
                        _ => false,
                    }
                };
                match (kind, walked_reads_it) {
                    (_, false) => tally.rebuild_delay_iat_holes += 1,
                    ("a delay-load hint/name entry", _) => tally.rebuild_delay_string_holes += 1,
                    _ => tally.rebuild_delay_holes += 1,
                }
                if !ok {
                    failures.push(format!(
                        "{name}: the page at RVA {page:#x} under {kind} removed: the walk {:?}, the rebuild {:?}",
                        walk.as_ref().map(Vec::len),
                        rebuilt.as_ref().map(|r| r.imports.len())
                    ));
                }
            }
        }

        // The IAT range.
        if let Some(Ok(_)) = rebuild_range(memory, base)
            && let Ok(Some((rva, _))) = iat_range_from_memory(memory, base)
        {
            let page = page_of(u64::from(rva));
            if usable(page, &[]) {
                let rebuilt = with_hole(memory, base, page, |memory| rebuild_range(memory, base));
                tally.rebuild_iat_range_holes += 1;
                if !rebuilt.as_ref().is_some_and(unreadable) {
                    failures.push(format!(
                        "{name}: the page at RVA {page:#x} under the IAT range removed: the rebuild {:?}",
                        rebuilt.map(|r| r.map(|r| r.unresolved.len()))
                    ));
                }
            }
        }
    }
}
