//! Type recovery held to the host (wave 6, Task 6 — VectRE item 12).
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The references are the compilers on this host and what they wrote into
//! their PDBs, the linker's own export tables, and this process's own
//! memory. What is compared is *structure*: which classes exist, which
//! bases at which offsets, which vtables with which names and slots. A
//! red is a reader defect in `rdex/src/rtti/` or a demangler wrapper
//! defect. Nothing here executes an instruction.
//!
//! # Four legs, four references
//!
//! * **MSVC, the compiled fixture, both bitnesses** — `hierarchy.cpp` by
//!   this host's `cl.exe` for x64 and x86 (`cxx_fixture`). The reference
//!   is the source (we wrote the classes: `HIERARCHY_TYPE_DESCRIPTORS`,
//!   which class is a diamond, which has a vtordisp, which is
//!   `novtable`) and the **PDB**: every vftable's `??_7…` public symbol,
//!   which the reader must *compute* from the RTTI alone
//!   (`SymbolSource::Computed`) and match name for name — the
//!   compiler's own `computeVTablePaths` rule, held to the compiler. x64
//!   goes through `PeSymbolizer` (the crate's own PDB path); x86 through
//!   the `pdb` crate directly, since the symbolizer reads 64-bit images
//!   only. Both read the same public-symbol records `SymFromAddr` prints.
//! * **MSVC, shipped DLLs** — the four `PE_SAMPLE` images the PE oracles
//!   share, plus `msvcp140.dll`, `combase.dll` and `d3d11.dll` (rich C++),
//!   x64 from `System32` and the x86 twins from `SysWOW64`: every
//!   locator's self-check (`pSelf` on x64, the `type_info` vftable on both),
//!   every descriptor name demangled, every base-class array a tree,
//!   floors on classes, vtables, MI and VI classes per module, and the
//!   `TypeInfo` of `combase.dll` and `msvcp140.dll` written out as text
//!   for the consumer's-eye seat.
//! * **Itanium** — `itanium_rtti.cpp` by this host's clang for the gnu
//!   target (the source is the reference: `ITANIUM_TYPEINFO_NAMES`, the
//!   diamond, `Hidden`'s private base), its PDB's `_ZTV`/`_ZTC`/`_ZTT`
//!   symbols against the computed names; and a **real MinGW image** on the
//!   host — `libstdc++-6.dll` from Git for Windows — whose export table
//!   names every vtable group (`_ZTV…` at the group start) and every
//!   typeinfo (`_ZTI…`), held entry for entry; skipped by name when the
//!   host has none.
//! * **Rust** — this test binary: `&dyn Trait` values for its own types,
//!   the fat pointer's vtable address read from memory, and
//!   `recover_types` over the binary loaded at the process's own base
//!   must list a vtable at exactly that address with `size`/`align`
//!   equal to `size_of`/`align_of`, `drop_in_place` null for a type
//!   without drop glue and resolving through the PDB to
//!   `core::ptr::drop_in_place<T>` otherwise, the trait-upcasting slot
//!   pointing at the supertrait's own vtable, and the `impl$<T,
//!   Trait>::vtable$` PDB name turned into `<T as Trait>`. The memory
//!   door is held to the file door on the same image.
//!
//! # Host requirements
//!
//! Windows on x86-64, the compilers `cxx_fixture` finds, and the
//! `pdb-symbols` feature. `RDEX_REQUIRE_RTTI_ORACLE=1` turns every skip
//! into a failure naming this variable; `cargo xtask gate` sets it.

mod cxx_fixture;
mod host_files;

// Only the PDB-backed legs (the compiled fixtures, the MinGW image, this
// binary's own vtables) use these; without `pdb-symbols` the crate still
// builds and the shipped-DLL leg still runs.
#[cfg(feature = "pdb-symbols")]
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use rdex::pe_image::PeImage;
use rdex::rtti::{self, BaseOffset, SymbolSource, TypeInfo, TypeKind, VTableHeader};
#[cfg(feature = "pdb-symbols")]
use rdex::rtti::{Abi, SlotKind, SymbolLookup, VTableKind};

/// The strict-mode variable this file answers to.
const REQUIRE_RTTI_ORACLE: &str = "RDEX_REQUIRE_RTTI_ORACLE";

/// The shipped images of the second leg, every one in
/// `structure_census.rs`'s `PE_SAMPLE`: the four the PE oracles share, and
/// the three with rich C++ this task added to the sample.
const REFERENCE_MODULES: &[(&str, &str)] = &[
    ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
    ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
    ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
    ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ("C:\\Windows\\System32\\msvcp140.dll", "msvcp140.dll"),
    ("C:\\Windows\\System32\\combase.dll", "combase.dll"),
    ("C:\\Windows\\System32\\d3d11.dll", "d3d11.dll"),
    // Fix round 1, from the adversarial seat's §4: MFC is by far the
    // richest C++ RTTI population on this host (892 classes on x64, 904 on
    // x86) and — the point — the **x86** twin has no `.rdata` at all, so
    // its 776 vftables are found only by the code-section reference scan.
    // That was the implementer's own concern 1, and this row is what turns
    // the reviewer's paragraph into a test.
    ("C:\\Windows\\System32\\mfc140u.dll", "mfc140u.dll"),
];

/// The x86 twins, through the same reader at the other width.
const WOW64_MODULES: &[(&str, &str)] = &[
    ("C:\\Windows\\SysWOW64\\msvcp140.dll", "msvcp140.dll"),
    ("C:\\Windows\\SysWOW64\\combase.dll", "combase.dll"),
    ("C:\\Windows\\SysWOW64\\d3d11.dll", "d3d11.dll"),
    ("C:\\Windows\\SysWOW64\\mfc140u.dll", "mfc140u.dll"),
];

/// Modules a host may lack: the redistributable. Absent, the leg is a
/// named skip in lenient mode and a failure under the strict variable.
const OPTIONAL_MODULES: &[&str] = &["msvcp140.dll", "mfc140u.dll"];

/// `(classes, vtables, MI classes, VI classes)`.
type Floor = (usize, usize, usize, usize);

/// Floors per module, `(classes, vtables, MI classes, VI classes)`,
/// **measured 2026-09-19** on this host (Windows 11 10.0.26200) and set
/// below the measurement; the printout carries the numbers. A module below
/// its floor has lost RTTI the reader used to find — or the reader has.
const MSVC_FLOORS: &[(&str, Floor)] = &[
    ("wintrust.dll", (0, 0, 0, 0)),
    ("netapi32.dll", (0, 0, 0, 0)),
    ("winhttp.dll", (0, 0, 0, 0)),
    ("esent.dll", (0, 0, 0, 0)),
    ("msvcp140.dll", (90, 80, 45, 2)),
    ("combase.dll", (1, 1, 0, 0)),
    ("d3d11.dll", (10, 1, 0, 0)),
    // Measured 2026-09-21: x64 892/762/13/0, x86 904/776/13/0.
    ("mfc140u.dll", (850, 740, 10, 0)),
];

/// A MinGW image with Itanium RTTI, when the host has one: Git for
/// Windows ships `libstdc++-6.dll`, which exports every vtable and
/// typeinfo it carries. Skipped by name otherwise.
#[cfg(feature = "pdb-symbols")]
const MINGW_CANDIDATES: &[&str] = &[
    "C:\\Program Files\\Git\\mingw64\\bin\\libstdc++-6.dll",
    "C:\\msys64\\ucrt64\\bin\\libstdc++-6.dll",
    "C:\\msys64\\mingw64\\bin\\libstdc++-6.dll",
];

/// Floors on the MinGW leg, measured 2026-09-19 on Git for Windows'
/// `libstdc++-6.dll`.
#[cfg(feature = "pdb-symbols")]
const MINGW_CLASS_FLOOR: usize = 100;
#[cfg(feature = "pdb-symbols")]
const MINGW_VTABLE_FLOOR: usize = 100;
#[cfg(feature = "pdb-symbols")]
const MINGW_EXPORT_MATCH_FLOOR: usize = 100;

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(cfg!(all(windows, target_arch = "x86_64")), strict())
}

fn strict() -> bool {
    std::env::var(REQUIRE_RTTI_ORACLE).as_deref() == Ok("1")
}

fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE_RTTI_ORACLE}=1 but this host is not Windows on x86-64: the compilers, the PDBs and the shipped DLLs that are the references here are absent, so the comparisons did not run and this test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so it has no cl.exe, clang-gnu, PDB or System32 to hold the type recovery to"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

/// The floors table names exactly the reference modules.
#[test]
fn every_reference_module_has_a_floor() {
    for (_, name) in REFERENCE_MODULES {
        assert!(
            MSVC_FLOORS.iter().any(|(n, _)| n == name),
            "{name} has no floor"
        );
    }
}

/// A skip of one leg: named in lenient mode, a failure under the strict
/// variable.
fn skip(reason: &str) {
    if strict() {
        panic!(
            "{REQUIRE_RTTI_ORACLE}=1 but {reason}; the comparisons that need it did not run, so this test verified nothing"
        );
    }
    eprintln!("skipping: {reason}");
}

/// The public symbols of a PDB as `VA -> name`, through the `pdb` crate —
/// the x86 leg's lookup (the symbolizer reads 64-bit images only) and
/// the Itanium fixture's.
#[cfg(feature = "pdb-symbols")]
fn pdb_publics(path: &Path, base: u64) -> HashMap<u64, String> {
    use pdb::FallibleIterator;
    let file = std::fs::File::open(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut pdb = pdb::PDB::open(file).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let address_map = pdb.address_map().expect("address map");
    let mut out = HashMap::new();
    let mut add = |mut symbols: pdb::SymbolIter<'_>| {
        while let Ok(Some(symbol)) = symbols.next() {
            match symbol.parse() {
                // The public (mangled) symbol wins over the pretty debug name of
                // the same object: `_ZTVSt9type_info` over clang's
                // `std::type_info::_vtable$` — it is the linker's name.
                Ok(pdb::SymbolData::Public(data)) => {
                    if let Some(rva) = data.offset.to_rva(&address_map) {
                        out.insert(base + u64::from(rva.0), data.name.to_string().into_owned());
                    }
                }
                Ok(pdb::SymbolData::Data(data)) => {
                    if let Some(rva) = data.offset.to_rva(&address_map) {
                        out.entry(base + u64::from(rva.0))
                            .or_insert_with(|| data.name.to_string().into_owned());
                    }
                }
                _ => {}
            }
        }
    };
    if let Ok(table) = pdb.global_symbols() {
        add(table.iter());
    }
    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut modules) = dbi.modules()
    {
        while let Ok(Some(module)) = modules.next() {
            if let Ok(Some(info)) = pdb.module_info(&module)
                && let Ok(symbols) = info.symbols()
            {
                add(symbols);
            }
        }
    }
    out
}

/// A one-line summary of a recovered image, for the printouts and the
/// floors.
struct Measured {
    classes: usize,
    vtables: usize,
    multiple: usize,
    virtual_: usize,
    descriptors: usize,
}

fn measure(info: &TypeInfo) -> Measured {
    Measured {
        classes: info.classes.len(),
        vtables: info.vtables.len(),
        multiple: info
            .classes
            .iter()
            .filter(|c| c.is_multiple_inheritance)
            .count(),
        virtual_: info
            .classes
            .iter()
            .filter(|c| c.is_virtual_inheritance)
            .count(),
        descriptors: info.type_descriptors.len(),
    }
}

/// The invariants every MSVC image must satisfy, whatever it is.
fn msvc_invariants(name: &str, info: &TypeInfo) {
    info.validate()
        .unwrap_or_else(|why| panic!("{name}: {why}"));
    for vtable in &info.vtables {
        let VTableHeader::Msvc(header) = &vtable.header else {
            continue;
        };
        if info.is_64_bit {
            assert_eq!(header.signature, 1, "{name}: {:#x}", vtable.va);
        } else {
            assert_eq!(header.signature, 0, "{name}: {:#x}", vtable.va);
        }
        assert_eq!(vtable.subobject_offset, i64::from(header.offset));
        let class = info.class(vtable.class.expect("every MSVC vtable names a class"));
        assert!(
            class.vtables.contains(&vtable.id),
            "{name}: {:#x} is listed by its class",
            vtable.va
        );
        assert!(
            !vtable.slots.is_empty(),
            "{name}: vftable {:#x} has slots",
            vtable.va
        );
        if vtable.symbol_source == SymbolSource::Computed {
            let symbol = vtable.symbol.as_deref().unwrap();
            assert!(
                symbol.starts_with("??_7") && symbol.contains("6B"),
                "{name}: {symbol}"
            );
            assert!(
                vtable
                    .demangled
                    .as_deref()
                    .is_some_and(|d| d.contains("`vftable'")),
                "{name}: {symbol}"
            );
        }
    }
    for class in &info.classes {
        assert!(matches!(
            info.try_type_descriptor(class.type_descriptor)
                .unwrap()
                .kind,
            TypeKind::Class | TypeKind::Struct | TypeKind::Union
        ));
        for base in &class.bases {
            assert_eq!(base.depth, 1);
            assert!(info.try_class(base.base).is_some());
        }
        // The hierarchy walk terminates and every path ends at a root.
        for root in info.hierarchy.roots() {
            let _ = info.hierarchy.paths_to(class.id, root);
        }
    }
    for descriptor in &info.type_descriptors {
        assert!(
            descriptor.raw_name.starts_with('.'),
            "{name}: {}",
            descriptor.raw_name
        );
        assert_eq!(
            descriptor.vftable, info.type_descriptors[0].vftable,
            "{name}: one type_info vftable"
        );
    }
    let summary = info.diagnostics.by_code("PE0046");
    assert!(!summary.is_empty(), "{name}: the scan summary is written");
}

/// Every vftable name the reader computed equals the PDB's public symbol
/// at the address point. Returns how many were compared.
#[cfg(feature = "pdb-symbols")]
fn computed_names_match_the_pdb(
    name: &str,
    without: &TypeInfo,
    symbols: &dyn SymbolLookup,
) -> usize {
    let mut compared = 0;
    let mut missing = Vec::new();
    for vtable in without.vtables.iter().filter(|v| v.abi == Abi::Msvc) {
        let Some(pdb) = symbols.symbol_at(vtable.va) else {
            missing.push(format!("{:#x} ({:?})", vtable.va, vtable.symbol));
            continue;
        };
        compared += 1;
        assert_eq!(
            vtable.symbol.as_deref(),
            Some(pdb.as_str()),
            "{name}: the vftable at {:#x} (class `{}`, offset {:#x}) is named `{}` by the PDB; the reader computed {:?} from the RTTI",
            vtable.va,
            without.class(vtable.class.unwrap()).raw_name,
            vtable.subobject_offset,
            pdb,
            vtable.symbol
        );
        assert_eq!(vtable.symbol_source, SymbolSource::Computed);
        // The locator's name is the same path.
        let VTableHeader::Msvc(header) = &vtable.header else {
            unreachable!()
        };
        if let Some(col) = symbols.symbol_at(header.col_va) {
            let object = without
                .class(vtable.class.unwrap())
                .rtti_objects
                .iter()
                .find(|o| o.va == header.col_va)
                .expect("the COL is a nameable object");
            assert_eq!(object.symbol, col, "{name}: locator {:#x}", header.col_va);
            compared += 1;
        }
    }
    eprintln!(
        "{name}: {compared} vftable/locator names computed from the RTTI equal the PDB's; {} vftable(s) the PDB does not name",
        missing.len()
    );
    for m in missing.iter().take(5) {
        eprintln!("  unnamed by the PDB: {m}");
    }
    compared
}

/// Every `??_R0`..`??_R3` object the reader names equals the PDB's public
/// symbol at that address, where the PDB has one.
#[cfg(feature = "pdb-symbols")]
fn rtti_object_names_match_the_pdb(
    name: &str,
    info: &TypeInfo,
    symbols: &dyn SymbolLookup,
) -> usize {
    let mut compared = 0;
    let mut disagreed = Vec::new();
    for class in &info.classes {
        for object in &class.rtti_objects {
            let Some(pdb) = symbols.symbol_at(object.va) else {
                continue;
            };
            if pdb.starts_with("??_R") {
                compared += 1;
                if pdb != object.symbol {
                    disagreed.push(format!(
                        "{:#x}: reader `{}`, PDB `{pdb}`",
                        object.va, object.symbol
                    ));
                }
            }
        }
    }
    assert!(
        disagreed.is_empty(),
        "{name}: {} RTTI object name(s) disagree with the PDB:\n{}",
        disagreed.len(),
        disagreed.join("\n")
    );
    eprintln!("{name}: {compared} ??_R0..??_R4 object names equal the PDB's");
    compared
}

// ---------------------------------------------------------------------------
// MSVC, the compiled fixture
// ---------------------------------------------------------------------------

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
mod msvc_fixture {
    use super::*;
    use cxx_fixture::Target;
    use rdex::pe_process::PeProcess;
    use rdex::pe_symbolizer::PeSymbolizer;
    use rdex::process_trait::ProcessTrait;
    use rdex::symbolizer::Symbolizer;

    /// The source's truths, checked on both widths.
    fn source_truths(name: &str, info: &TypeInfo, w: i64) {
        // Every class the source lists is recovered with its name.
        for (raw, demangled) in cxx_fixture::HIERARCHY_TYPE_DESCRIPTORS {
            let descriptor = info
                .type_descriptors
                .iter()
                .find(|t| t.raw_name == *raw)
                .unwrap_or_else(|| panic!("{name}: no descriptor `{raw}`"));
            assert_eq!(
                descriptor.name.as_deref(),
                Some(*demangled),
                "{name}: {raw}"
            );
            let class_like = !raw.starts_with(".?AW4");
            assert_eq!(descriptor.class.is_some(), class_like, "{name}: {raw}");
        }
        let class = |raw: &str| {
            info.class_by_raw_name(raw)
                .unwrap_or_else(|| panic!("{name}: no class {raw}"))
        };
        let base_names = |c: &rtti::Class| {
            c.bases
                .iter()
                .map(|b| info.class(b.base).raw_name.clone())
                .collect::<Vec<_>>()
        };
        // Multi : Single, IWidget, IGadget — three direct bases, MI, three vftables.
        let multi = class(".?AVMulti@rdex_fixture@@");
        assert_eq!(
            base_names(multi),
            [
                ".?AVSingle@rdex_fixture@@",
                ".?AUIWidget@rdex_fixture@@",
                ".?AUIGadget@rdex_fixture@@"
            ]
        );
        assert!(multi.is_multiple_inheritance && !multi.is_virtual_inheritance);
        assert_eq!(multi.vtables.len(), 3, "{name}: Multi has three vftables");
        // The transitive list: Single, Base, IWidget, IUnknownLike, IGadget, IUnknownLike.
        let all: Vec<(String, u32)> = info
            .hierarchy
            .all_bases(multi.id)
            .iter()
            .map(|b| (info.class(b.base).raw_name.clone(), b.depth))
            .collect();
        assert_eq!(
            all,
            [
                (".?AVSingle@rdex_fixture@@".to_string(), 1),
                (".?AVBase@rdex_fixture@@".to_string(), 2),
                (".?AUIWidget@rdex_fixture@@".to_string(), 1),
                (".?AUIUnknownLike@rdex_fixture@@".to_string(), 2),
                (".?AUIGadget@rdex_fixture@@".to_string(), 1),
                (".?AUIUnknownLike@rdex_fixture@@".to_string(), 2),
            ]
        );
        // IUnknownLike, IWidget, IGadget are novtable: no vftable, no COL.
        for raw in [
            ".?AUIUnknownLike@rdex_fixture@@",
            ".?AUIWidget@rdex_fixture@@",
            ".?AUIGadget@rdex_fixture@@",
        ] {
            assert!(class(raw).vtables.is_empty(), "{name}: {raw} is novtable");
        }
        // Diamond : Left, Right, both virtual Base: the diamond; Left and Right are VI.
        let diamond = class(".?AVDiamond@rdex_fixture@@");
        assert!(
            diamond.is_diamond && diamond.is_multiple_inheritance && diamond.is_virtual_inheritance
        );
        assert_eq!(
            base_names(diamond),
            [".?AVLeft@rdex_fixture@@", ".?AVRight@rdex_fixture@@"]
        );
        let base = class(".?AVBase@rdex_fixture@@").id;
        assert_eq!(info.hierarchy.paths_to(diamond.id, base).len(), 2);
        for raw in [".?AVLeft@rdex_fixture@@", ".?AVRight@rdex_fixture@@"] {
            let c = class(raw);
            // Measured 2026-09-19 (cl.exe 19.51): `CHD_VIRTINH` is set on
            // Diamond (attributes 3) and NOT on Left, Right or Displaced
            // (0) — the compiler marks the class whose virtual base is
            // shared, not every class with a virtual base. The raw bit is
            // what the field carries; the base entry says the base is virtual.
            assert!(
                !c.is_virtual_inheritance && !c.is_multiple_inheritance,
                "{name}: {raw} raw CHD attributes {:?}",
                c.raw_hierarchy_flags
            );
            let b = &c.bases[0];
            assert!(b.is_virtual && b.is_public == Some(true));
            let BaseOffset::ThroughVbtable {
                resolved_in_complete_object,
                ..
            } = b.offset
            else {
                panic!("{name}: {raw}'s Base is virtual");
            };
            assert!(
                resolved_in_complete_object.is_some(),
                "{name}: {raw}'s Base offset resolves through its vftable"
            );
        }
        // Every virtual entry of Diamond resolves, and Base's is one offset.
        let resolved: BTreeSet<i64> = info
            .hierarchy
            .all_bases(diamond.id)
            .iter()
            .filter(|b| info.class(b.base).id == base)
            .map(|b| match b.offset {
                BaseOffset::ThroughVbtable {
                    resolved_in_complete_object,
                    ..
                } => resolved_in_complete_object.expect("resolved"),
                _ => panic!(),
            })
            .collect();
        assert_eq!(
            resolved.len(),
            1,
            "{name}: Diamond's Base has one offset through two paths: {resolved:?}"
        );
        // Displaced : virtual VBase with a vtordisp: cdOffset non-zero.
        let displaced = class(".?AVDisplaced@rdex_fixture@@");
        let vt = info.vtable(displaced.vtables[0]);
        assert_eq!(
            vt.constructor_displacement,
            Some(4),
            "{name}: Displaced's vftable carries cdOffset 4"
        );
        // Its vfptr is VBase's, at a non-zero offset; the name is unqualified.
        assert!(vt.subobject_offset > 0);
        assert_eq!(
            vt.symbol.as_deref(),
            Some("??_7Displaced@rdex_fixture@@6B@")
        );
        // The enum and the thrown struct: descriptors, and PlainError a class without vtables.
        assert!(class(".?AUPlainError@rdex_fixture@@").vtables.is_empty());
        assert!(
            info.class_by_raw_name(".?AW4Reason@rdex_fixture@@")
                .is_none()
        );
        // Templates and nested namespaces demangle.
        assert_eq!(
            class(".?AV?$Boxed@N@rdex_fixture@@").name,
            "class rdex_fixture::Boxed<double>"
        );
        assert_eq!(
            class(".?AVNested@deep@inner@rdex_fixture@@").name,
            "class rdex_fixture::inner::deep::Nested"
        );
        // Single's Base is at offset 0; Multi's IWidget at a positive pointer-aligned offset.
        let single = class(".?AVSingle@rdex_fixture@@");
        assert!(
            matches!(single.bases[0].offset, BaseOffset::Fixed { 0: 0, .. }),
            "{:?}",
            single.bases[0].offset
        );
        assert!(
            matches!(multi.bases[1].offset, BaseOffset::Fixed { 0: o, .. } if o > 0 && o % w == 0)
        );
        // `.H` (thrown int) is a builtin descriptor, not a class.
        let int = info
            .type_descriptors
            .iter()
            .find(|t| t.raw_name == ".H")
            .unwrap_or_else(|| panic!("{name}: `.H`"));
        assert_eq!(int.kind, TypeKind::Builtin);
        assert_eq!(int.name.as_deref(), Some("int"));
    }

    #[test]
    fn hierarchy_x64_names_equal_the_pdb_and_the_source() {
        if !host_can_run_the_oracle() {
            return;
        }
        let built = match cxx_fixture::build("hierarchy.cpp", Target::MSVC_X64) {
            Ok(built) => built,
            Err(why) => {
                why.require(REQUIRE_RTTI_ORACLE);
                return;
            }
        };
        let process = PeProcess::open(&built.dll).expect("loads as a process");
        let base = process.base();
        let memory = process.create_memory().expect("maps");
        let mut symbolizer = PeSymbolizer::new(process);
        // One resolution analyses the module and loads the PDB.
        let _ = symbolizer.resolve_address(&*memory, base);
        let image = PeImage::load(&built.bytes()).expect("loads");
        let without = rtti::recover_types(&image, None).expect("recovers");
        let with = rtti::recover_types(&image, Some(&symbolizer)).expect("recovers");
        let m = measure(&without);
        eprintln!(
            "hierarchy.dll x64: {} classes, {} vtables, {} MI, {} VI, {} descriptors; built by {}",
            m.classes, m.vtables, m.multiple, m.virtual_, m.descriptors, built.compiler
        );
        eprintln!("hierarchy.dll x64: diagnostics:\n{}", without.diagnostics);
        msvc_invariants("hierarchy.dll x64", &without);
        source_truths("hierarchy.dll x64", &without, 8);
        let compared = computed_names_match_the_pdb("hierarchy.dll x64", &without, &symbolizer);
        assert!(
            compared >= 20,
            "hierarchy.dll x64: only {compared} names compared"
        );
        rtti_object_names_match_the_pdb("hierarchy.dll x64", &without, &symbolizer);
        // With the PDB the names come from it, unchanged, and slots are named.
        let mut named_slots = 0;
        let mut thunks = 0;
        for vtable in with.vtables.iter().filter(|v| v.abi == Abi::Msvc) {
            assert_eq!(vtable.symbol_source, SymbolSource::Pdb, "{:#x}", vtable.va);
            let twin = without.vtable_at(vtable.va).unwrap();
            assert_eq!(vtable.symbol, twin.symbol);
            for slot in &vtable.slots {
                if slot.symbol.is_some() {
                    named_slots += 1;
                }
                if slot.kind == SlotKind::Thunk {
                    thunks += 1;
                }
            }
        }
        eprintln!(
            "hierarchy.dll x64: {named_slots} slots named by the PDB, {thunks} of them thunks"
        );
        assert!(named_slots >= 30, "the PDB names the methods");
        assert!(
            thunks >= 2,
            "Multi's IWidget/IGadget vftables and Displaced's vtordisp thunks are thunks"
        );
        let multi = with.class_by_raw_name(".?AVMulti@rdex_fixture@@").unwrap();
        let names: Vec<String> = multi
            .vtables
            .iter()
            .map(|id| with.vtable(*id).symbol.clone().unwrap())
            .collect();
        eprintln!("hierarchy.dll x64: Multi's vftables: {names:?}");
        // The IWidget vftable's first slot is QueryInterface (a thunk for the adjusted this).
        let widget = with.vtable(multi.vtables[1]);
        let first = widget.slots[0].symbol.as_deref().unwrap_or("");
        assert!(first.contains("QueryInterface"), "{first}");
    }

    #[test]
    fn hierarchy_x86_names_equal_the_pdb_and_the_source() {
        if !host_can_run_the_oracle() {
            return;
        }
        let built = match cxx_fixture::build("hierarchy.cpp", Target::MSVC_X86) {
            Ok(built) => built,
            Err(why) => {
                why.require(REQUIRE_RTTI_ORACLE);
                return;
            }
        };
        let image = PeImage::load(&built.bytes()).expect("loads");
        assert!(!image.is_64_bit());
        let pdb_path = built.pdb.clone().expect("cl.exe writes a PDB");
        let symbols = pdb_publics(&pdb_path, image.base());
        let without = rtti::recover_types(&image, None).expect("recovers");
        let m = measure(&without);
        eprintln!(
            "hierarchy.dll x86: {} classes, {} vtables, {} MI, {} VI, {} descriptors; {} PDB symbols",
            m.classes,
            m.vtables,
            m.multiple,
            m.virtual_,
            m.descriptors,
            symbols.len()
        );
        eprintln!("hierarchy.dll x86: diagnostics:\n{}", without.diagnostics);
        msvc_invariants("hierarchy.dll x86", &without);
        source_truths("hierarchy.dll x86", &without, 4);
        let compared = computed_names_match_the_pdb("hierarchy.dll x86", &without, &symbols);
        assert!(
            compared >= 20,
            "hierarchy.dll x86: only {compared} names compared"
        );
        rtti_object_names_match_the_pdb("hierarchy.dll x86", &without, &symbols);
        let with = rtti::recover_types(&image, Some(&symbols)).expect("recovers");
        assert!(
            with.vtables
                .iter()
                .all(|v| v.symbol_source == SymbolSource::Pdb)
        );
    }
}

// ---------------------------------------------------------------------------
// MSVC, shipped DLLs
// ---------------------------------------------------------------------------

#[cfg(all(windows, target_arch = "x86_64"))]
mod msvc_shipped {
    use super::*;

    /// Where the consumer's-eye listings go: `RDEX_RTTI_LISTING_DIR` when
    /// set (the report copies them into the plan workspace), else
    /// `target/rtti-listings`.
    fn listing_dir() -> PathBuf {
        if let Some(dir) = std::env::var_os("RDEX_RTTI_LISTING_DIR") {
            return PathBuf::from(dir);
        }
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .expect("target/tmp")
            .join("rtti-listings");
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    /// The `TypeInfo` as a listing: one line per class with its bases, one
    /// per vtable with its symbol and slot count.
    fn listing(name: &str, info: &TypeInfo) -> String {
        let mut out = String::new();
        let m = measure(info);
        out.push_str(&format!(
            "# {name} — type recovery listing (rdex task 6, {} image, base {:#x})\n# {} classes, {} vtables, {} MI, {} VI, {} type descriptors; sections {:?}\n\n",
            if info.is_64_bit { "PE32+" } else { "PE32" },
            info.image_base,
            m.classes,
            m.vtables,
            m.multiple,
            m.virtual_,
            m.descriptors,
            info.sections_scanned
        ));
        out.push_str("## classes\n");
        for class in &info.classes {
            let bases: Vec<String> = info
                .hierarchy
                .all_bases(class.id)
                .iter()
                .map(|b| {
                    let offset = match b.offset {
                        BaseOffset::Fixed { 0: o, .. } => format!("{o:#x}"),
                        BaseOffset::ThroughVbtable { vbtable_offset_in_object, index_in_vbtable, mdisp, resolved_in_complete_object, .. } => format!(
                            "vbtable(pdisp {vbtable_offset_in_object}, vdisp {index_in_vbtable}, mdisp {mdisp}){}",
                            resolved_in_complete_object.map(|o| format!("={o:#x}")).unwrap_or_default()
                        ),
                        BaseOffset::ThroughVtable { vtable_offset, resolved_in_complete_object, .. } => format!(
                            "vtable({vtable_offset}){}",
                            resolved_in_complete_object.map(|o| format!("={o:#x}")).unwrap_or_default()
                        ),
                        _ => "?".to_string(),
                    };
                    format!("{}{} {} @ {offset}", "  ".repeat(b.depth as usize - 1), info.class(b.base).name, if b.is_virtual { "(virtual)" } else { "" })
                })
                .collect();
            out.push_str(&format!(
                "{:#x} {} [{}]{}{}{}{} vtables: {}\n",
                class.type_descriptor_va,
                class.name,
                class.raw_name,
                if class.is_multiple_inheritance {
                    " MI"
                } else {
                    ""
                },
                if class.is_virtual_inheritance {
                    " VI"
                } else {
                    ""
                },
                if class.is_diamond { " diamond" } else { "" },
                if class.has_repeated_base {
                    " repeated-base"
                } else {
                    ""
                },
                class.vtables.len()
            ));
            for base in bases {
                out.push_str(&format!("    base {base}\n"));
            }
        }
        out.push_str("\n## vtables\n");
        for vtable in &info.vtables {
            let class = vtable
                .class
                .map(|c| info.class(c).name.clone())
                .unwrap_or_default();
            out.push_str(&format!(
                "{:#x} {} slots={} offset={:#x}{} {} ended_by={:?}\n",
                vtable.va,
                vtable.symbol.as_deref().unwrap_or("(unnamed)"),
                vtable.slots.len(),
                vtable.subobject_offset,
                vtable
                    .constructor_displacement
                    .map(|c| format!(" cdOffset={c}"))
                    .unwrap_or_default(),
                class,
                vtable.ended_by
            ));
        }
        out.push_str("\n## type descriptors that are not classes\n");
        for descriptor in info.type_descriptors.iter().filter(|t| t.class.is_none()) {
            out.push_str(&format!(
                "{:#x} {} [{}] {:?}\n",
                descriptor.va,
                descriptor.name.as_deref().unwrap_or("?"),
                descriptor.raw_name,
                descriptor.kind
            ));
        }
        out.push_str("\n## diagnostics\n");
        out.push_str(&info.diagnostics.to_string());
        out.push('\n');
        out
    }

    #[test]
    fn shipped_dlls_satisfy_the_invariants_and_the_floors() {
        if !host_can_run_the_oracle() {
            return;
        }
        let mut table = Vec::new();
        for (path, name) in REFERENCE_MODULES.iter().chain(WOW64_MODULES) {
            let bytes = match crate::host_files::read(path) {
                Ok(bytes) => bytes,
                Err(error) if OPTIONAL_MODULES.contains(name) => {
                    skip(&format!("`{path}` is absent ({error})"));
                    continue;
                }
                Err(error) => panic!("this host cannot read {error}"),
            };
            let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{path}: {e:#}"));
            let started = std::time::Instant::now();
            let info =
                rtti::recover_types(&image, None).unwrap_or_else(|e| panic!("{path}: {e:#}"));
            let elapsed = started.elapsed();
            let width = if image.is_64_bit() { "x64" } else { "x86" };
            let label = format!("{name} {width}");
            msvc_invariants(&label, &info);
            let m = measure(&info);
            eprintln!(
                "{label}: {} classes, {} vtables, {} MI, {} VI, {} descriptors in {elapsed:?}",
                m.classes, m.vtables, m.multiple, m.virtual_, m.descriptors
            );
            for entry in info.diagnostics.iter().filter(|d| d.code != "PE0040") {
                eprintln!("  {entry}");
            }
            let refused = info.diagnostics.by_code("PE0040").len();
            eprintln!("  {refused} PE0040 candidate refusal(s)");
            table.push((label.clone(), m.classes, m.vtables, m.multiple, m.virtual_));
            if image.is_64_bit()
                && let Some((_, floor)) = MSVC_FLOORS.iter().find(|(n, _)| n == name)
            {
                assert!(
                    m.classes >= floor.0
                        && m.vtables >= floor.1
                        && m.multiple >= floor.2
                        && m.virtual_ >= floor.3,
                    "{label}: ({}, {}, {}, {}) is below the floor {floor:?}; the module lost RTTI the reader used to find, or the reader did",
                    m.classes,
                    m.vtables,
                    m.multiple,
                    m.virtual_
                );
            }
            // Every descriptor name either demangles, or is **named** as
            // refused — the one outcome this crate does not ship is a wrong
            // answer with no flag (review M2). `mfc140u.dll` has exactly one
            // such name at each width: the `__unaligned` pointer modifier
            // `msvc-demangler` rendered as a different type (rdex's MSVC
            // demangler until task DEMANGLE-UNDNAME).
            let undemangled: Vec<&str> = info
                .type_descriptors
                .iter()
                .filter(|t| t.name.is_none())
                .map(|t| t.raw_name.as_str())
                .collect();
            let refusals = info.diagnostics.by_code("PE0040");
            for raw in &undemangled {
                assert!(
                    refusals.iter().any(|entry| entry.message.contains(raw)),
                    "{label}: `{raw}` has no demangled name and no PE0040 entry names it"
                );
            }
            if !undemangled.is_empty() {
                eprintln!(
                    "  {} descriptor name(s) refused **by name**: {undemangled:?}",
                    undemangled.len()
                );
            }
            // Every class's hierarchy walked to the end.
            let degraded = info
                .classes
                .iter()
                .filter(|c| c.hierarchy_status == rtti::HierarchyStatus::Degraded)
                .count();
            assert_eq!(
                degraded, 0,
                "{label}: {degraded} class(es) with a degraded hierarchy"
            );
            let unknown = info
                .classes
                .iter()
                .filter(|c| c.hierarchy_status == rtti::HierarchyStatus::Unknown)
                .count();
            eprintln!("  {unknown} class(es) with no hierarchy descriptor (thrown or caught only)");
            // The two listings for the consumer's-eye seat.
            if name == &"combase.dll" || name == &"msvcp140.dll" {
                let file = listing_dir().join(format!(
                    "task-6-typeinfo-{}-{width}.txt",
                    name.trim_end_matches(".dll")
                ));
                if let Err(error) = std::fs::write(&file, listing(&label, &info)) {
                    eprintln!("could not write {}: {error}", file.display());
                } else {
                    eprintln!("  listing written to {}", file.display());
                }
            }
        }
        eprintln!("\nmodule | classes | vtables | MI | VI");
        for (label, classes, vtables, mi, vi) in &table {
            eprintln!("{label} | {classes} | {vtables} | {mi} | {vi}");
        }
        assert!(
            table.len() >= REFERENCE_MODULES.len(),
            "every reference module was measured"
        );
    }

    /// The memory door over a shipped image equals the file door.
    #[test]
    fn the_memory_door_equals_the_file_door() {
        if !host_can_run_the_oracle() {
            return;
        }
        let path = "C:\\Windows\\System32\\d3d11.dll";
        let bytes = crate::host_files::read_or_panic(path);
        let image = PeImage::load(&bytes).unwrap();
        let from_file = rtti::recover_types(&image, None).unwrap();
        let from_memory =
            rtti::recover_types_from_memory(&image.as_memory(), image.base(), None).unwrap();
        assert_eq!(from_file.classes, from_memory.classes);
        assert_eq!(from_file.vtables, from_memory.vtables);
        assert_eq!(from_file.type_descriptors, from_memory.type_descriptors);
        eprintln!(
            "d3d11.dll: the memory door recovered the same {} classes and {} vtables as the file door",
            from_file.classes.len(),
            from_file.vtables.len()
        );
    }
}

// ---------------------------------------------------------------------------
// Itanium
// ---------------------------------------------------------------------------

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
mod itanium {
    use super::*;
    use cxx_fixture::Target;

    #[test]
    fn itanium_fixture_names_equal_the_pdb_and_the_source() {
        if !host_can_run_the_oracle() {
            return;
        }
        let built = match cxx_fixture::build("itanium_rtti.cpp", Target::CLANG_GNU_X64) {
            Ok(built) => built,
            Err(why) => {
                why.require(REQUIRE_RTTI_ORACLE);
                return;
            }
        };
        let image = PeImage::load(&built.bytes()).expect("loads");
        let symbols: HashMap<u64, String> = built
            .pdb
            .as_ref()
            .map(|p| pdb_publics(p, image.base()))
            .unwrap_or_default();
        let without = rtti::recover_types(&image, None).expect("recovers");
        without.validate().unwrap();
        let m = measure(&without);
        eprintln!(
            "itanium_rtti.dll: {} classes, {} vtables, {} MI, {} VI, {} typeinfos, {} VTTs; {} PDB symbols; built by {}",
            m.classes,
            m.vtables,
            m.multiple,
            m.virtual_,
            m.descriptors,
            without.vtts.len(),
            symbols.len(),
            built.compiler
        );
        eprintln!("itanium_rtti.dll: diagnostics:\n{}", without.diagnostics);
        assert!(without.abi_seen.contains(&Abi::Itanium));
        // The source's classes, by name.
        for (zts, demangled) in cxx_fixture::ITANIUM_TYPEINFO_NAMES {
            let descriptor = without
                .type_descriptors
                .iter()
                .find(|t| t.raw_name == *zts)
                .unwrap_or_else(|| panic!("itanium_rtti.dll: no typeinfo `{zts}`"));
            assert_eq!(descriptor.name.as_deref(), Some(*demangled), "{zts}");
            assert!(descriptor.class.is_some(), "{zts} is a class");
        }
        let class = |zts: &str| {
            without
                .class_by_raw_name(zts)
                .unwrap_or_else(|| panic!("no class {zts}"))
        };
        let multi = class("_ZTSN12rdex_fixture5MultiE");
        assert_eq!(multi.bases.len(), 2);
        assert!(multi.is_multiple_inheritance);
        assert_eq!(
            multi.vtables.len(),
            2,
            "Multi: primary and the IWidget secondary"
        );
        let left = class("_ZTSN12rdex_fixture4LeftE");
        assert!(left.bases[0].is_virtual && left.is_virtual_inheritance);
        let BaseOffset::ThroughVtable {
            vtable_offset,
            resolved_in_complete_object,
            ..
        } = left.bases[0].offset
        else {
            panic!("a virtual base is ThroughVtable");
        };
        assert_eq!(
            vtable_offset, -24,
            "Left's vbase offset word is the first before the header"
        );
        assert!(
            resolved_in_complete_object.is_some_and(|o| o > 0),
            "resolved through Left's primary vtable"
        );
        let diamond = class("_ZTSN12rdex_fixture7DiamondE");
        assert!(
            diamond.is_diamond,
            "Diamond's __flags carries __diamond_shaped_mask"
        );
        assert_eq!(
            diamond.vtables.len(),
            3,
            "Diamond: primary, Right-in-Diamond, Base-in-Diamond"
        );
        let vtt = without
            .vtts
            .iter()
            .find(|v| v.class == diamond.id)
            .expect("Diamond's VTT");
        let construction: Vec<&rtti::VTable> = without
            .vtables
            .iter()
            .filter(|v| matches!(v.kind, VTableKind::Construction { .. }))
            .collect();
        assert!(
            construction.len() >= 4,
            "{} construction vtables",
            construction.len()
        );
        for c in &construction {
            let VTableKind::Construction {
                in_class, vtt_va, ..
            } = c.kind
            else {
                unreachable!()
            };
            assert_eq!(in_class, diamond.id);
            assert_eq!(vtt_va, vtt.va);
        }
        let hidden = class("_ZTSN12rdex_fixture6HiddenE");
        assert_eq!(
            hidden.bases[0].is_public,
            Some(false),
            "Hidden : private Base"
        );
        assert!(
            without
                .vtables
                .iter()
                .all(|v| v.kind != VTableKind::Ambiguous),
            "every vtable's kind is settled by a VTT"
        );
        // Every computed group symbol equals the PDB's public symbol at the
        // group start: `_ZTV…`, `_ZTC…`, and the VTT's `_ZTT…`.
        let mut compared = 0;
        let mut unnamed = 0;
        for vtable in &without.vtables {
            let VTableHeader::Itanium(header) = &vtable.header else {
                unreachable!()
            };
            assert_eq!(vtable.symbol_va, header.group_start);
            match symbols.get(&header.group_start) {
                Some(pdb) => {
                    compared += 1;
                    assert_eq!(
                        vtable.symbol.as_deref(),
                        Some(pdb.as_str()),
                        "vtable {:#x}: the PDB names the group start `{pdb}`",
                        vtable.va
                    );
                    assert_eq!(vtable.symbol_source, SymbolSource::Computed);
                }
                None => unnamed += 1,
            }
        }
        if let Some(pdb) = symbols.get(&vtt.va) {
            assert_eq!(&vtt.symbol, pdb);
            compared += 1;
        }
        for descriptor in &without.type_descriptors {
            if let Some(pdb) = symbols.get(&descriptor.va) {
                assert_eq!(&descriptor.symbol, pdb, "typeinfo {:#x}", descriptor.va);
                compared += 1;
            }
            if let (Some(name_va), Some(pdb)) = (
                descriptor.type_name_va,
                descriptor.type_name_va.and_then(|va| symbols.get(&va)),
            ) {
                assert_eq!(
                    format!("_ZTS{}", descriptor.raw_name.trim_start_matches("_ZTS")),
                    *pdb,
                    "type name {name_va:#x}"
                );
                compared += 1;
            }
        }
        eprintln!(
            "itanium_rtti.dll: {compared} _ZTV/_ZTC/_ZTT/_ZTI/_ZTS names computed equal the PDB's; {unnamed} vtable(s) the PDB does not name"
        );
        assert!(compared >= 30, "only {compared} names compared");
        assert_eq!(unnamed, 0, "clang's PDB names every vtable group");
        // With the PDB: `SymbolSource::Pdb`, the same names.
        let with = rtti::recover_types(&image, Some(&symbols)).expect("recovers");
        for (a, b) in with.vtables.iter().zip(&without.vtables) {
            assert_eq!(a.symbol, b.symbol);
            assert_eq!(a.symbol_source, SymbolSource::Pdb);
        }
        // The thunks in the secondary vtables are marked by their PDB names.
        let thunks = with
            .vtables
            .iter()
            .flat_map(|v| &v.slots)
            .filter(|s| s.kind == SlotKind::Thunk)
            .count();
        eprintln!("itanium_rtti.dll: {thunks} thunk slots named by the PDB");
        assert!(thunks >= 5);
    }

    #[test]
    fn a_mingw_image_on_the_host_names_every_vtable_group_it_exports() {
        if !host_can_run_the_oracle() {
            return;
        }
        let Some(path) = MINGW_CANDIDATES.iter().find(|p| Path::new(p).is_file()) else {
            skip(
                "no MinGW image with Itanium RTTI is on this host (looked for libstdc++-6.dll under Git for Windows and msys64)",
            );
            return;
        };
        let bytes = crate::host_files::read_or_panic(path);
        let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{path}: {e:#}"));
        let started = std::time::Instant::now();
        let info = rtti::recover_types(&image, None).unwrap_or_else(|e| panic!("{path}: {e:#}"));
        let elapsed = started.elapsed();
        info.validate().unwrap();
        let m = measure(&info);
        eprintln!(
            "{path}: {} classes, {} vtables, {} MI, {} VI, {} typeinfos, {} VTTs, {} construction vtables in {elapsed:?}",
            m.classes,
            m.vtables,
            m.multiple,
            m.virtual_,
            m.descriptors,
            info.vtts.len(),
            info.vtables
                .iter()
                .filter(|v| matches!(v.kind, VTableKind::Construction { .. }))
                .count()
        );
        for entry in info.diagnostics.iter().filter(|d| d.code != "PE0040") {
            eprintln!("  {entry}");
        }
        assert!(info.abi_seen.contains(&Abi::Itanium));
        assert!(
            m.classes >= MINGW_CLASS_FLOOR,
            "{} classes, below {MINGW_CLASS_FLOOR}",
            m.classes
        );
        assert!(
            m.vtables >= MINGW_VTABLE_FLOOR,
            "{} vtables, below {MINGW_VTABLE_FLOOR}",
            m.vtables
        );
        // The export table is the reference: every `_ZTV<enc>` export
        // whose class the reader found must be the group start of that
        // class's primary vtable; every `_ZTI<enc>` export a typeinfo.
        let exports = rdex::pe_exports::read_pe_exports(&image).unwrap();
        let mut by_name: BTreeMap<String, u64> = BTreeMap::new();
        for export in exports {
            if let (Some(name), rdex::pe_exports::PeExportTarget::Address { rva }) =
                (export.name, export.target)
            {
                by_name.insert(name, image.base() + u64::from(rva));
            }
        }
        let mut groups_matched = 0;
        let mut groups_disagreed = Vec::new();
        let mut typeinfos_matched = 0;
        for class in &info.classes {
            let encoding = class
                .raw_name
                .trim_start_matches("_ZTS")
                .trim_start_matches('*');
            if let Some(&va) = by_name.get(&format!("_ZTI{encoding}")) {
                assert_eq!(class.type_descriptor_va, va, "{}: _ZTI export", class.name);
                typeinfos_matched += 1;
            }
            if let Some(&va) = by_name.get(&format!("_ZTV{encoding}")) {
                let primary = class
                    .vtables
                    .iter()
                    .map(|id| info.vtable(*id))
                    .find(|v| v.subobject_offset == 0 && v.kind == VTableKind::Complete);
                match primary {
                    Some(primary) if primary.symbol_va == va => groups_matched += 1,
                    Some(primary) => groups_disagreed.push(format!(
                        "{}: _ZTV export {va:#x}, reader group start {:#x} (address point {:#x})",
                        class.name, primary.symbol_va, primary.va
                    )),
                    None => groups_disagreed.push(format!(
                        "{}: _ZTV export {va:#x} but no complete primary vtable recovered",
                        class.name
                    )),
                }
            }
        }
        eprintln!(
            "{path}: {groups_matched} exported _ZTV group starts match, {typeinfos_matched} exported _ZTI typeinfos match, {} disagree",
            groups_disagreed.len()
        );
        for line in groups_disagreed.iter().take(10) {
            eprintln!("  {line}");
        }
        assert!(
            groups_disagreed.is_empty(),
            "{} vtable group(s) disagree with the export table:\n{}",
            groups_disagreed.len(),
            groups_disagreed.join("\n")
        );
        assert!(
            groups_matched >= MINGW_EXPORT_MATCH_FLOOR,
            "{groups_matched} matched, below {MINGW_EXPORT_MATCH_FLOOR}"
        );
        // Every typeinfo name demangles, and the kinds beyond the class ones appear.
        let undemangled = info
            .type_descriptors
            .iter()
            .filter(|t| t.name.is_none())
            .count();
        assert_eq!(
            undemangled, 0,
            "{undemangled} typeinfo names the demangler refused"
        );
        let kinds: BTreeSet<String> = info
            .type_descriptors
            .iter()
            .map(|t| {
                format!("{:?}", t.kind)
                    .split(' ')
                    .next()
                    .unwrap()
                    .trim_end_matches('{')
                    .to_string()
            })
            .collect();
        eprintln!("{path}: typeinfo kinds seen: {kinds:?}");
        assert!(
            kinds.contains("Class") && kinds.contains("Pointer"),
            "{kinds:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Rust — this process's own fat pointers
// ---------------------------------------------------------------------------

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[allow(dead_code)]
mod rust_self {
    use super::*;
    use rdex::pe_process::PeProcess;
    use rdex::pe_symbolizer::PeSymbolizer;
    use rdex::process_trait::ProcessTrait;
    use rdex::symbolizer::Symbolizer;

    pub trait A {
        fn a(&self) -> u32;
    }
    pub trait B {
        fn b(&self) -> u32;
    }
    pub trait Sub: A + B {
        fn s(&self) -> u32;
    }
    pub trait Vac {
        fn x(&self) -> u32;
        fn y(&self) -> u32
        where
            Self: Sized;
        fn z(&self) -> u32;
    }
    /// A type with drop glue.
    pub struct Owned(pub String);
    impl A for Owned {
        fn a(&self) -> u32 {
            1
        }
    }
    impl B for Owned {
        fn b(&self) -> u32 {
            2
        }
    }
    impl Sub for Owned {
        fn s(&self) -> u32 {
            3
        }
    }
    impl Vac for Owned {
        fn x(&self) -> u32 {
            4
        }
        fn y(&self) -> u32 {
            5
        }
        fn z(&self) -> u32 {
            6
        }
    }
    /// A zero-sized type with drop glue.
    pub struct Unit;
    impl Drop for Unit {
        fn drop(&mut self) {
            std::hint::black_box(());
        }
    }
    impl A for Unit {
        fn a(&self) -> u32 {
            7
        }
    }
    /// An over-aligned type without drop glue.
    #[repr(align(64))]
    #[derive(Clone, Copy)]
    pub struct Wide(pub [u8; 16]);
    impl A for Wide {
        fn a(&self) -> u32 {
            8
        }
    }

    fn vtable_of<D: ?Sized>(r: &D) -> u64 {
        // SAFETY: a `&dyn Trait` is two words, `(data, vtable)`; only the
        // second is read, and only as a number.
        let raw: [usize; 2] = unsafe { core::mem::transmute_copy(&r) };
        raw[1] as u64
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
    }

    #[test]
    fn this_binarys_fat_pointers_name_its_vtables() {
        if !host_can_run_the_oracle() {
            return;
        }
        let exe = std::env::current_exe().expect("this binary");
        // SAFETY: `GetModuleHandleW(NULL)` is the running executable's base.
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
        assert_ne!(base, 0);
        let bytes = std::fs::read(&exe).unwrap();
        let image = PeImage::load_at(&bytes, base).expect("loads at the process's base");
        let process = PeProcess::open_at(&exe, base).expect("as a process");
        let memory = process.create_memory().expect("maps");
        let mut symbolizer = PeSymbolizer::new(process);
        let _ = symbolizer.resolve_address(&*memory, base);
        let started = std::time::Instant::now();
        let info = rtti::recover_types(&image, Some(&symbolizer)).expect("recovers");
        let elapsed = started.elapsed();
        info.validate().unwrap();
        let rust = info.vtables.iter().filter(|v| v.abi == Abi::Rust).count();
        let named = info
            .vtables
            .iter()
            .filter(|v| v.abi == Abi::Rust && v.symbol_source == SymbolSource::Pdb)
            .count();
        let with_path = info
            .vtables
            .iter()
            .filter(|v| matches!(&v.header, VTableHeader::Rust(h) if h.trait_path.is_some()))
            .count();
        eprintln!(
            "{}: {} vtables in {elapsed:?}, {rust} Rust-shaped, {named} named by the PDB, {with_path} with a trait path; {} MSVC classes",
            exe.display(),
            info.vtables.len(),
            info.classes.len()
        );
        for entry in info.diagnostics.iter().filter(|d| d.code != "PE0040") {
            eprintln!("  {entry}");
        }
        assert!(
            rust >= 100,
            "a test binary has hundreds of trait-object vtables"
        );
        assert!(
            named * 2 >= rust,
            "the PDB names most of them ({named} of {rust})"
        );

        let owned = Owned("x".into());
        let sub: &dyn Sub = &owned;
        let vac: &dyn Vac = &owned;
        let plain_a: &dyn A = &owned;
        let send_a: &(dyn A + Send) = &owned;
        let b: &dyn B = &owned;
        let unit = Unit;
        let unit_a: &dyn A = &unit;
        let wide = Wide([0; 16]);
        let wide_a: &dyn A = &wide;
        let debug: &dyn std::fmt::Debug = &5i32;

        let at = |ap: u64, what: &str| {
            let vtable = info.vtable_at(ap).unwrap_or_else(|| {
                panic!("{what}: no vtable at {ap:#x} (the fat pointer's second word)")
            });
            let VTableHeader::Rust(header) = &vtable.header else {
                panic!("{what}: not a Rust header")
            };
            (vtable, header)
        };
        let mut compared = 0;
        // dyn Sub for Owned: [drop, size, align, a, b, vptr(B), s].
        let (vtable, header) = at(vtable_of(sub), "dyn Sub");
        assert_eq!(
            (header.size, header.align),
            (
                std::mem::size_of::<Owned>() as u64,
                std::mem::align_of::<Owned>() as u64
            )
        );
        let drop = header.drop_in_place.expect("Owned has drop glue");
        let drop_name = symbolizer.symbol_at(drop).or_else(|| {
            symbolizer
                .resolve_symbol_with_offset(drop)
                .and_then(|h| h.symbol.name.clone())
        });
        let drop_name = drop_name.map(|n| rdex::demangle::any(&n).map(|d| d.name).unwrap_or(n));
        eprintln!("dyn Sub: drop_in_place {drop:#x} = {drop_name:?}");
        assert!(
            drop_name
                .as_deref()
                .is_some_and(|n| n.contains("drop_in_place") || n.contains("drop_glue")),
            "{drop_name:?}"
        );
        let kinds: Vec<SlotKind> = vtable.slots.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds[..4],
            [
                SlotKind::FunctionEntry,
                SlotKind::FunctionEntry,
                SlotKind::TraitVPtr,
                SlotKind::FunctionEntry
            ],
            "{kinds:?}"
        );
        assert_eq!(
            vtable.slots[2].va,
            vtable_of(b),
            "the upcast slot is <Owned as B>'s own vtable"
        );
        let path = header
            .trait_path
            .as_deref()
            .expect("the PDB names the vtable");
        eprintln!("dyn Sub: {path} ({:?})", vtable.symbol);
        assert!(path.contains("Owned") && path.contains("Sub"), "{path}");
        let method_names: Vec<String> = vtable
            .slots
            .iter()
            .map(|s| {
                s.symbol
                    .clone()
                    .map(|n| rdex::demangle::any(&n).map(|d| d.name).unwrap_or(n))
                    .unwrap_or_default()
            })
            .collect();
        eprintln!("dyn Sub: slots {method_names:?}");
        assert!(
            method_names[0].contains("::a")
                && method_names[1].contains("::b")
                && method_names[3].contains("::s"),
            "{method_names:?}"
        );
        compared += 1;
        // dyn Vac: x, z — y (where Self: Sized) has no slot.
        let (vtable, _) = at(vtable_of(vac), "dyn Vac");
        assert_eq!(vtable.slots.len(), 2, "{:?}", vtable.slots);
        compared += 1;
        // dyn A + Send is dyn A.
        assert_eq!(vtable_of(plain_a), vtable_of(send_a));
        let (vtable, _) = at(vtable_of(plain_a), "dyn A");
        assert_eq!(vtable.slots.len(), 1);
        compared += 1;
        // A ZST with drop glue: size 0, align 1, a code drop slot.
        let (_, header) = at(vtable_of(unit_a), "dyn A for Unit");
        assert_eq!((header.size, header.align), (0, 1));
        assert!(header.drop_in_place.is_some());
        compared += 1;
        // An over-aligned Copy type: no drop glue, align 64.
        let (_, header) = at(vtable_of(wide_a), "dyn A for Wide");
        assert_eq!((header.size, header.align), (64, 64));
        assert_eq!(
            header.drop_in_place, None,
            "Wide has no drop glue: the slot is null"
        );
        compared += 1;
        // i32 as Debug: [0, 4, 4, fmt].
        let (vtable, header) = at(vtable_of(debug), "dyn Debug for i32");
        assert_eq!(
            (header.size, header.align, header.drop_in_place),
            (4, 4, None)
        );
        assert_eq!(vtable.slots.len(), 1);
        eprintln!("dyn Debug for i32: {:?}", header.trait_path);
        compared += 1;
        eprintln!("{compared} of this binary's own fat pointers matched their recovered vtables");
        assert_eq!(compared, 6);

        // The memory door over the same image agrees with the file door.
        let from_memory =
            rtti::recover_types_from_memory(&image.as_memory(), base, Some(&symbolizer))
                .expect("recovers from memory");
        assert_eq!(from_memory.vtables.len(), info.vtables.len());
        for (a, b) in from_memory.vtables.iter().zip(&info.vtables) {
            assert_eq!(a, b, "the memory door equals the file door");
        }
    }
}
