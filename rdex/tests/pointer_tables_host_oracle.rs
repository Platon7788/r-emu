//! Pointer tables held to the host (wave 6, Task 6b — VectRE item 13).
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The references are this process's own memory, the compilers on this
//! host and what they wrote into their PDBs, the Windows SDK's headers, the
//! host's own `.pdata`, and — for "this table means these targets" — the
//! emulator executing compiled `switch` statements. A red is a defect in
//! `rdex/src/pointer_tables/` (or in the type recovery it consumes).
//!
//! # The legs
//!
//! * **Rust, this test binary** (brief Step 1 (a), (e)) — `&dyn Trait` fat
//!   pointers for its own types: every one is a `RustVTable` whose `size`,
//!   `align` and method count are `size_of`, `align_of` and the trait's
//!   dispatchable methods, and whose slots are the addresses the methods
//!   have in this process (function pointers cast to `usize`); a static
//!   `[fn() -> u32; 3]` between two non-pointer words is an
//!   `FnSlice { len: 3 }` with the functions' addresses. And the binary's
//!   own `switch`es — rustc's are LLVM's `RelativeToTable` shape — every one
//!   inside its function, above a floor.
//! * **C++ vtables** (b) — `hierarchy.cpp` by `cl.exe` x64 and x86 and
//!   `itanium_rtti.cpp` by clang: every vtable type recovery found is a
//!   table with the shape naming its class, and its extent agrees with the
//!   PDB's public symbols: it does not run into the next symbol, and a run
//!   ended at a header ends at the next vftable's locator word.
//! * **COM** (c) — every row of the known-interface table held to the
//!   Windows SDK's `MIDL_INTERFACE("…")` GUID and its C `Vtbl` struct's
//!   members in order; and the code-derived rule (slot 0 a
//!   `QueryInterface` that compares the IID, IID_IUnknown among them) held
//!   to the PDBs of eight System32 DLLs from the local symbol store: no
//!   claim whose slot 0 the PDB does not name `QueryInterface`, and recall
//!   above a floor.
//! * **Precision of the other shapes** — no `RustVTable` in five images
//!   with no Rust in them; on MinGW's `libstdc++-6.dll` no GCC table
//!   overlapping another or naming a target inside an instruction.
//! * **Jump tables** (d) — on the four `PE_SAMPLE` DLLs every `JumpTable`
//!   is re-read here from the raw bytes by its kind and held to the
//!   one-function invariant through this file's own reading of `.pdata`
//!   and its chains and its own linear decode (every target the first byte
//!   of an instruction), with a floor per kind; and `switches.c` compiled by
//!   `cl.exe` x64 and x86 at `/Od` and `/O2` is **executed by the engine**
//!   for every index of every table decoded, the target reached equal to
//!   the table's entry.
//!
//! # Host requirements
//!
//! Windows on x86-64, the compilers `cxx_fixture` finds, the Windows SDK
//! headers, and the `pdb-symbols` feature for the PDB legs.
//! `RDEX_REQUIRE_POINTER_TABLES_ORACLE=1` turns every skip into a failure
//! naming this variable; `cargo xtask gate` sets it.

mod cxx_fixture;
mod host_files;
#[cfg(feature = "pdb-symbols")]
mod symbol_store;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use rdex::pe_image::PeImage;
#[cfg(feature = "pdb-symbols")]
use rdex::pointer_tables::SlotsBound;
use rdex::pointer_tables::{
    self, FunctionExtent, JumpEntryKind, JumpSite, JumpTableKind, PtrTable, TableEnd, TableShape,
};
use rdex::{chain_parent, read_pe_exception_directory};
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, Register};

/// The strict-mode variable this file answers to.
const REQUIRE_POINTER_TABLES_ORACLE: &str = "RDEX_REQUIRE_POINTER_TABLES_ORACLE";

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

fn strict() -> bool {
    std::env::var(REQUIRE_POINTER_TABLES_ORACLE).as_deref() == Ok("1")
}

fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE_POINTER_TABLES_ORACLE}=1 but this host is not Windows on x86-64: the compilers, the SDK, the System32 DLLs and this process's own vtables are the references here, so the comparisons did not run and this test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so it has no cl.exe, SDK or System32 to hold the pointer tables to"
    );
    false
}

fn host_can_run_the_oracle() -> bool {
    oracle_check(cfg!(all(windows, target_arch = "x86_64")), strict())
}

/// A skip of one leg: named in lenient mode, a failure under the strict
/// variable.
fn skip(reason: &str) {
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict() {
        panic!(
            "{REQUIRE_POINTER_TABLES_ORACLE}=1 but {reason}; the comparisons that need it did not run, so this test verified nothing"
        );
    }
    eprintln!("skipping: {reason}");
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

fn jump_tables(tables: &[PtrTable]) -> impl Iterator<Item = &PtrTable> {
    tables
        .iter()
        .filter(|t| matches!(t.shape, TableShape::JumpTable { .. }))
}

fn kind_name(kind: &JumpTableKind) -> &'static str {
    match kind {
        JumpTableKind::RvaFromImageBase => "RvaFromImageBase",
        JumpTableKind::RelativeToTable => "RelativeToTable",
        JumpTableKind::Absolute32 => "Absolute32",
        JumpTableKind::Absolute64 => "Absolute64",
        JumpTableKind::ByteIndexed { .. } => "ByteIndexed",
        _ => "other",
    }
}

/// Every `JumpTable` re-read from the image's bytes by its kind, here, and
/// held to the one-function invariant through this file's own reading of
/// `.pdata` and `chain_parent`: a site `.pdata` holds names exactly the
/// primary and its chained fragments; any other names the range it was
/// held to, which holds the dispatch and lies in its section; every
/// non-null target lies inside the site's function and is the first byte of
/// an instruction of this file's own linear decode of it. Returns the count
/// per kind.
fn check_jump_tables(
    label: &str,
    image: &PeImage,
    tables: &[PtrTable],
) -> BTreeMap<&'static str, usize> {
    let base = image.base();
    let bytes = image.image().to_flat();
    let pdata = if image.is_64_bit() {
        read_pe_exception_directory(image).unwrap_or_default()
    } else {
        Vec::new()
    };
    let memory = image.as_memory();
    let roots = roots_of(&pdata, &memory, base);
    let mut counts = BTreeMap::new();
    for table in jump_tables(tables) {
        let TableShape::JumpTable { kind, sites, holes } = &table.shape else {
            unreachable!()
        };
        assert!(!sites.is_empty(), "{label}: {:#x} has no site", table.va);
        *counts.entry(kind_name(kind)).or_default() += 1;
        let read = |at: u64, width: usize| -> u64 {
            let rva = (at - base) as usize;
            let raw = &bytes[rva..rva + width];
            if width == 8 {
                u64::from_le_bytes(raw.try_into().unwrap())
            } else {
                u64::from(u32::from_le_bytes(raw.try_into().unwrap()))
            }
        };
        let entries = match kind {
            JumpTableKind::ByteIndexed { entries, .. } => *entries,
            JumpTableKind::RvaFromImageBase => JumpEntryKind::RvaFromImageBase,
            JumpTableKind::RelativeToTable => JumpEntryKind::RelativeToTable,
            JumpTableKind::Absolute32 => JumpEntryKind::Absolute32,
            _ => JumpEntryKind::Absolute64,
        };
        let width = usize::from(sites[0].index.entry_width);
        assert!(
            sites
                .iter()
                .all(|s| usize::from(s.index.entry_width) == width),
            "{label}: {:#x}: the sites disagree on the entry width",
            table.va
        );
        for (i, slot) in table.slots.iter().enumerate() {
            let raw = read(table.va + (i * width) as u64, width);
            let expected = if raw == 0 {
                0
            } else {
                match entries {
                    JumpEntryKind::RvaFromImageBase => base + raw,
                    JumpEntryKind::RelativeToTable => {
                        table.va.wrapping_add_signed(i64::from(raw as u32 as i32))
                    }
                    _ => raw,
                }
            };
            assert_eq!(*slot, expected, "{label}: table {:#x} entry {i}", table.va);
        }
        let zero: Vec<u32> = (0..table.slots.len() as u32)
            .filter(|&i| table.slots[i as usize] == 0)
            .collect();
        assert_eq!(holes, &zero, "{label}: {:#x}: the holes", table.va);
        for site in sites {
            let dispatch = site.index.dispatch_site;
            let site_rva = (dispatch - base) as u32;
            let own = pdata
                .iter()
                .position(|f| f.begin <= site_rva && site_rva < f.end);
            let ranges: Vec<(u64, u64)> = if let Some(own) = own {
                let primary = roots[own];
                let mut ranges = vec![(pdata[primary].begin, pdata[primary].end)];
                for (i, _) in pdata.iter().enumerate() {
                    if i != primary && roots[i] == primary {
                        ranges.push((pdata[i].begin, pdata[i].end));
                    }
                }
                let ranges: Vec<(u64, u64)> = ranges
                    .into_iter()
                    .map(|(b, e)| (base + u64::from(b), base + u64::from(e)))
                    .collect();
                assert_eq!(
                    site.function,
                    FunctionExtent::Pdata {
                        ranges: ranges.clone().into()
                    },
                    "{label}: {:#x} read at {dispatch:#x}",
                    table.va
                );
                ranges
            } else {
                // x86, or an x64 leaf: the range the site was held to, with
                // its evidence, holding the dispatch, in its section.
                let FunctionExtent::Derived { range, .. } = &site.function else {
                    panic!(
                        "{label}: {:#x} read at {dispatch:#x}: no RUNTIME_FUNCTION holds the dispatch, yet {:?}",
                        table.va, site.function
                    )
                };
                assert!(
                    range.0 <= dispatch && dispatch < range.1,
                    "{label}: {:#x}: the range {range:x?} does not hold its dispatch {dispatch:#x}",
                    table.va
                );
                let section = image
                    .sections()
                    .iter()
                    .find(|s| site_rva >= s.rva && site_rva < s.rva + s.mapped_size)
                    .unwrap();
                let (start, stop) = (
                    base + u64::from(section.rva),
                    base + u64::from(section.rva + section.mapped_size),
                );
                assert!(
                    range.0 >= start && range.1 <= stop,
                    "{label}: {:#x}: the range {range:x?} leaves the dispatch's section",
                    table.va
                );
                vec![*range]
            };
            let starts = instruction_starts(image, &ranges);
            for &target in table.slots.iter().filter(|&&t| t != 0) {
                assert!(
                    ranges.iter().any(|&(b, e)| target >= b && target < e),
                    "{label}: table {:#x} target {target:#x} outside its function {ranges:x?}",
                    table.va
                );
                assert!(
                    starts.contains(&target),
                    "{label}: table {:#x} target {target:#x} is not an instruction of this file's decode of {ranges:x?}",
                    table.va
                );
            }
        }
    }
    counts
}

/// The function every `.pdata` entry belongs to, by this file's own reading:
/// an entry whose `UnwindData` has bit 0 set (`RUNTIME_FUNCTION_INDIRECT`)
/// is the entry it names — `RtlLookupFunctionEntry` returns that one for
/// an address in its range — and an entry whose `UNWIND_INFO` chains is its
/// chain's primary (`chain_parent`, the unwinder's reader).
fn roots_of(pdata: &[rdex::PeRuntimeFunction], memory: &dyn MemoryTrait, base: u64) -> Vec<usize> {
    let step = |at: usize| -> usize {
        let entry = pdata[at];
        if entry.unwind_info & 1 != 0 {
            let mut raw = [0u8; 12];
            memory
                .read(base + u64::from(entry.unwind_info & !1), &mut raw)
                .unwrap();
            let named = rdex::PeRuntimeFunction::from_bytes(&raw);
            pdata
                .iter()
                .position(|f| *f == named)
                .expect("an indirect entry names an entry of the table")
        } else {
            chain_parent(pdata, memory, base, at).unwrap().unwrap_or(at)
        }
    };
    (0..pdata.len())
        .map(|i| {
            let mut at = i;
            for _ in 0..=pdata.len() {
                let next = step(at);
                if next == at {
                    return at;
                }
                at = next;
            }
            panic!("the .pdata entry {i} is on a loop of chains")
        })
        .collect()
}

/// The first byte of every instruction of a linear decode of `ranges` —
/// this file's own, independent of the reader's.
fn instruction_starts(image: &PeImage, ranges: &[(u64, u64)]) -> std::collections::HashSet<u64> {
    let bitness = if image.is_64_bit() { 64 } else { 32 };
    let bytes = image.image().to_flat();
    let mut out = std::collections::HashSet::new();
    for &(begin, end) in ranges {
        let from = (begin - image.base()) as usize;
        let to = ((end - image.base()) as usize).min(bytes.len());
        let mut decoder = iced_x86::Decoder::with_ip(
            bitness,
            &bytes[from..to],
            begin,
            iced_x86::DecoderOptions::NONE,
        );
        while decoder.can_decode() {
            out.insert(decoder.decode().ip());
        }
    }
    out
}

// ===========================================================================
// (a), (e): this binary's own vtables, function slice and switches
// ===========================================================================

mod rust_self {
    use super::*;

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
            std::hint::black_box(1)
        }
    }
    impl B for Owned {
        fn b(&self) -> u32 {
            std::hint::black_box(2)
        }
    }
    impl Sub for Owned {
        fn s(&self) -> u32 {
            std::hint::black_box(3)
        }
    }
    impl Vac for Owned {
        fn x(&self) -> u32 {
            std::hint::black_box(4)
        }
        fn y(&self) -> u32 {
            std::hint::black_box(5)
        }
        fn z(&self) -> u32 {
            std::hint::black_box(6)
        }
    }

    #[inline(never)]
    fn f1() -> u32 {
        std::hint::black_box(0x51)
    }
    #[inline(never)]
    fn f2() -> u32 {
        std::hint::black_box(0x52)
    }
    #[inline(never)]
    fn f3() -> u32 {
        std::hint::black_box(0x53)
    }

    /// Three function pointers between two words that are not pointers, so
    /// the run's extent is the slice's and not the linker's neighbour's
    /// (critique item 27: nothing in the bytes separates an array of
    /// functions from the next one).
    #[repr(C)]
    pub struct Guarded {
        pub before: u64,
        pub fns: [fn() -> u32; 3],
        pub after: u64,
    }
    pub static GUARDED: Guarded = Guarded {
        before: 0x0BAD_F00D_0BAD_F00D,
        fns: [f1, f2, f3],
        after: 0,
    };

    /// A `switch` the Rust compiler lowers to an LLVM jump table.
    #[inline(never)]
    pub fn dispatch(x: u32) -> u32 {
        match std::hint::black_box(x) {
            0 => f1(),
            1 => f2() + 7,
            2 => f3() * 3,
            3 => 0x1234,
            4 => f1() ^ 0x55,
            5 => f2().rotate_left(3),
            6 => 0x7777,
            _ => 0,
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

    fn rust_vtable(
        tables: &[PtrTable],
        va: u64,
        what: &str,
    ) -> (PtrTable, u64, u64, u32, u32, Option<u64>) {
        let table = tables.iter().find(|t| t.va == va).unwrap_or_else(|| {
            panic!("{what}: no table at {va:#x} (the fat pointer's second word)")
        });
        let TableShape::RustVTable {
            size,
            align,
            methods,
            trait_vptrs,
            drop_in_place,
        } = table.shape
        else {
            panic!("{what}: {:?}", table.shape)
        };
        (
            table.clone(),
            size,
            align,
            methods,
            trait_vptrs,
            drop_in_place,
        )
    }

    #[test]
    fn this_binarys_fat_pointers_slice_and_switches_are_tables_of_their_shape() {
        if !host_can_run_the_oracle() {
            return;
        }
        let exe = std::env::current_exe().expect("this binary");
        // SAFETY: `GetModuleHandleW(NULL)` is the running executable's base.
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
        assert_ne!(base, 0);
        let bytes = std::fs::read(&exe).unwrap();
        let image = PeImage::load_at(&bytes, base).expect("loads at the process's base");
        let started = std::time::Instant::now();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).expect("scans");
        eprintln!(
            "{}: {} tables in {:?}",
            exe.display(),
            tables.len(),
            started.elapsed()
        );
        for entry in diagnostics.by_code("PE0064") {
            eprintln!("  {entry}");
        }

        let owned = Owned("x".into());
        let sub: &dyn Sub = &owned;
        let b: &dyn B = &owned;
        let vac: &dyn Vac = &owned;
        let debug: &dyn std::fmt::Debug = &5i32;

        // dyn Sub for Owned: [drop, size, align, a, b, vptr(B), s].
        let (table, size, align, methods, vptrs, drop) =
            rust_vtable(&tables, vtable_of(sub), "dyn Sub");
        assert_eq!(
            (size, align),
            (
                std::mem::size_of::<Owned>() as u64,
                std::mem::align_of::<Owned>() as u64
            )
        );
        assert_eq!((methods, vptrs), (3, 1), "a, b, s and one upcast slot");
        assert!(drop.is_some(), "Owned has drop glue");
        let a = <Owned as A>::a as fn(&Owned) -> u32 as usize as u64;
        let bm = <Owned as B>::b as fn(&Owned) -> u32 as usize as u64;
        let s = <Owned as Sub>::s as fn(&Owned) -> u32 as usize as u64;
        assert_eq!(
            table.slots,
            vec![a, bm, vtable_of(b), s],
            "the slots are the methods' addresses in this process, the upcast slot <Owned as B>'s vtable"
        );
        // dyn Vac: x, z — `y` (where Self: Sized) has no slot.
        assert_eq!((owned.y(), owned.0.as_str()), (5, "x"));
        let (table, _, _, methods, vptrs, _) = rust_vtable(&tables, vtable_of(vac), "dyn Vac");
        assert_eq!((methods, vptrs), (2, 0));
        let x = <Owned as Vac>::x as fn(&Owned) -> u32 as usize as u64;
        let z = <Owned as Vac>::z as fn(&Owned) -> u32 as usize as u64;
        assert_eq!(table.slots, vec![x, z]);
        // i32 as Debug: [0, 4, 4, fmt].
        let (table, size, align, methods, _, drop) =
            rust_vtable(&tables, vtable_of(debug), "dyn Debug for i32");
        assert_eq!((size, align, methods, drop), (4, 4, 1, None));
        let fmt = <i32 as std::fmt::Debug>::fmt
            as fn(&i32, &mut std::fmt::Formatter<'_>) -> std::fmt::Result as usize
            as u64;
        assert_eq!(table.slots, vec![fmt]);
        let rust = tables
            .iter()
            .filter(|t| matches!(t.shape, TableShape::RustVTable { .. }))
            .count();
        eprintln!("{rust} Rust vtables; 3 of this binary's fat pointers held to their methods");
        assert!(rust >= 100, "a test binary has hundreds of trait objects");

        // The function slice.
        let guarded = std::hint::black_box(&GUARDED);
        let at = guarded.fns.as_ptr() as u64;
        let slice = tables
            .iter()
            .find(|t| t.va == at)
            .unwrap_or_else(|| panic!("no table at the slice's {at:#x}"));
        assert_eq!(
            slice.shape,
            TableShape::FnSlice {
                len: 3,
                origin: None
            }
        );
        assert_eq!(
            slice.slots,
            guarded
                .fns
                .iter()
                .map(|f| *f as usize as u64)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            slice.ended_by,
            TableEnd::NonPointer {
                at: at + 24,
                value: 0
            }
        );

        // The binary's own switches: LLVM's table-relative shape.
        assert_eq!(dispatch(3), 0x1234);
        let counts = check_jump_tables("this binary", &image, &tables);
        // `dispatch`'s own table, executed by the engine for every index:
        // rustc's lowering, read by rdex, held to what the CPU does with it.
        let entry = dispatch as fn(u32) -> u32 as usize as u64;
        let pdata = read_pe_exception_directory(&image).unwrap();
        let (begin, end) = pdata
            .iter()
            .find(|f| image.base() + u64::from(f.begin) == entry)
            .map(|f| {
                (
                    image.base() + u64::from(f.begin),
                    image.base() + u64::from(f.end),
                )
            })
            .expect("dispatch has a RUNTIME_FUNCTION (it calls)");
        let own: Vec<(&PtrTable, &JumpSite)> = jump_tables(&tables)
            .flat_map(|t| {
                let TableShape::JumpTable { sites, .. } = &t.shape else {
                    unreachable!()
                };
                sites
                    .iter()
                    .filter(|s| s.index.dispatch_site >= begin && s.index.dispatch_site < end)
                    .map(move |s| (t, s))
            })
            .collect();
        assert_eq!(own.len(), 1, "dispatch's switch: {own:#x?}");
        assert!(matches!(
            own[0].0.shape,
            TableShape::JumpTable {
                kind: JumpTableKind::RelativeToTable,
                ..
            }
        ));
        let reached = execute_table("this binary's dispatch", &image, entry, own[0].0, own[0].1);
        eprintln!("this binary's dispatch: {reached} indices executed to their target");
        assert!(reached >= 7, "cases 0..=6 reach the table");
        eprintln!("this binary's jump tables: {counts:?}");
        assert!(
            counts.get("RelativeToTable").copied().unwrap_or(0) >= RUST_RELATIVE_FLOOR,
            "rustc lowers switches to LLVM's table-relative tables: {counts:?}"
        );
    }

    /// Measured 2026-09-21 on this test binary (rustc 1.98.1, debug): 177
    /// `RelativeToTable` tables, every one inside its function — most of
    /// them bounded by a `sub eax, N; ja` on the register the index was
    /// spilled from before being reloaded; the rest of its indexed
    /// dispatches are exhaustive `match`es on an enum, which carry no bound
    /// in the code (their length is the type's) and are named under
    /// `PE0061` instead. Set below the measurement: the binary is this
    /// crate's own and changes with it.
    const RUST_RELATIVE_FLOOR: usize = 120;
}

// ===========================================================================
// The engine: "this table means these targets"
// ===========================================================================

/// Records the instruction executed right after the dispatch jump.
struct Reach {
    dispatch: u64,
    previous: Option<u64>,
    reached: Option<u64>,
}

impl HookManager<OwnedMemory> for Reach {
    fn on_code(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        address: u64,
        _size: usize,
    ) -> remu64::Result<HookAction> {
        if self.previous == Some(self.dispatch) {
            self.reached = Some(address);
            return Ok(HookAction::Stop);
        }
        self.previous = Some(address);
        Ok(HookAction::Continue)
    }
}

/// Call `entry` with `args` under the engine (Win64: `rcx`, `rdx`; x86
/// `cdecl`: on the stack) and report the address reached through the
/// jump at `dispatch`, or `None` when it never ran (the bound check sent the
/// index to the default arm, which returned).
fn run_to_dispatch(image: &PeImage, entry: u64, args: [u64; 2], dispatch: u64) -> Option<u64> {
    let is_64 = image.is_64_bit();
    let mut engine = Engine::new(if is_64 {
        EngineMode::Mode64
    } else {
        EngineMode::Mode32
    });
    image.map_into(&mut engine.memory).expect("maps");
    let (stack, sentinel) = if is_64 {
        (0x7000_0000u64, 0x7fff_ffff_0000u64)
    } else {
        (0x0030_0000u64, 0x0040_0000u64)
    };
    engine
        .memory
        .map(stack, 0x10000, Permission::READ | Permission::WRITE)
        .unwrap();
    let top = stack + 0x8000;
    if is_64 {
        engine.memory.write(top, &sentinel.to_le_bytes()).unwrap();
        engine.reg_write(Register::RSP, top);
        engine.reg_write(Register::RCX, args[0]);
        engine.reg_write(Register::RDX, args[1]);
    } else {
        let frame: Vec<u8> = [sentinel as u32, args[0] as u32, args[1] as u32]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        engine.memory.write(top, &frame).unwrap();
        engine.reg_write(Register::ESP, top);
    }
    let mut reach = Reach {
        dispatch,
        previous: None,
        reached: None,
    };
    engine
        .emu_start_with_hooks(entry, sentinel, 0, 100_000, &mut reach)
        .unwrap_or_else(|error| {
            panic!(
                "the engine stopped with {error} at {:#x} running {entry:#x}",
                engine.reg_read(Register::RIP)
            )
        });
    reach.reached
}

/// rdex's own answer for the source-level `index`: the target its table
/// names, or `None` outside the bound.
fn table_target(image: &PeImage, table: &PtrTable, site: &JumpSite, index: i64) -> Option<u64> {
    let TableShape::JumpTable { kind, .. } = &table.shape else {
        unreachable!()
    };
    let rule = &site.index;
    let position = u64::try_from(index.checked_sub(rule.bias)?).ok()?;
    if position > u64::from(rule.bound) {
        return None;
    }
    let entry = match kind {
        JumpTableKind::ByteIndexed { index_table_va, .. } => {
            let at = (index_table_va - image.base()) as usize + position as usize;
            image.image().read_array::<1>(at).expect("inside the image")[0] as usize
        }
        _ => position as usize,
    };
    Some(table.slots[entry])
}

/// Every index from three below the table's first case to three above its
/// last, through the function that dispatches: the engine must reach
/// exactly what the table names, and nothing outside the bound. The table
/// is driven through the first argument when every in-range index reaches
/// its dispatch that way, else — the inner switch of a nested one, reached
/// only when the outer index is 0 — through the second with the first 0.
/// Returns the number of indices that reached a target.
fn execute_table(
    label: &str,
    image: &PeImage,
    entry: u64,
    table: &PtrTable,
    site: &JumpSite,
) -> usize {
    let rule = &site.index;
    let jump = site.through_stub.unwrap_or(rule.dispatch_site);
    let low = rule.bias - 3;
    let high = rule.bias + i64::from(rule.bound) + 3;
    let as_arg = |i: i64| u64::from(i as i32 as u32);
    let first_reaches = (rule.bias..=rule.bias + i64::from(rule.bound)).all(|i| {
        table_target(image, table, site, i) == Some(0)
            || run_to_dispatch(image, entry, [as_arg(i), as_arg(i)], jump).is_some()
    });
    let mut reached_count = 0;
    for i in low..=high {
        let args = if first_reaches {
            [as_arg(i), as_arg(i)]
        } else {
            [0, as_arg(i)]
        };
        let reached = run_to_dispatch(image, entry, args, jump);
        let expected = table_target(image, table, site, i).filter(|&t| t != 0);
        assert_eq!(
            reached, expected,
            "{label}: table {:#x} index {i}: the engine reached {reached:x?}, the table names {expected:x?}",
            table.va
        );
        reached_count += usize::from(reached.is_some());
    }
    reached_count
}

// ===========================================================================
// The compiled fixtures (b), (d): switches.c, hierarchy.cpp, itanium_rtti.cpp
// ===========================================================================

/// `(rva, len, name)` of every procedure the PDB records.
#[cfg(feature = "pdb-symbols")]
fn pdb_procedures(path: &Path) -> Vec<(u32, u32, String)> {
    use pdb::FallibleIterator;
    let mut pdb = pdb::PDB::open(std::fs::File::open(path).unwrap()).unwrap();
    let address_map = pdb.address_map().unwrap();
    let mut out = Vec::new();
    let dbi = pdb.debug_information().unwrap();
    let mut modules = dbi.modules().unwrap();
    while let Some(module) = modules.next().unwrap() {
        let Some(info) = pdb.module_info(&module).unwrap() else {
            continue;
        };
        let mut symbols = info.symbols().unwrap();
        while let Some(symbol) = symbols.next().unwrap() {
            if let Ok(pdb::SymbolData::Procedure(data)) = symbol.parse()
                && let Some(rva) = data.offset.to_rva(&address_map)
            {
                out.push((rva.0, data.len, data.name.to_string().into_owned()));
            }
        }
    }
    out.sort();
    out
}

/// The public symbols of a PDB as sorted `(VA, name)`.
#[cfg(feature = "pdb-symbols")]
fn pdb_publics(path: &Path, base: u64) -> Vec<(u64, String)> {
    use pdb::FallibleIterator;
    let mut pdb = pdb::PDB::open(std::fs::File::open(path).unwrap()).unwrap();
    let address_map = pdb.address_map().unwrap();
    let mut out: BTreeMap<u64, String> = BTreeMap::new();
    let globals = pdb.global_symbols().unwrap();
    let mut symbols = globals.iter();
    while let Ok(Some(symbol)) = symbols.next() {
        if let Ok(pdb::SymbolData::Public(data)) = symbol.parse()
            && let Some(rva) = data.offset.to_rva(&address_map)
        {
            out.insert(base + u64::from(rva.0), data.name.to_string().into_owned());
        }
    }
    out.into_iter().collect()
}

#[cfg(feature = "pdb-symbols")]
fn functions_from_pdb(procedures: &[(u32, u32, String)]) -> Vec<rdex::PeRuntimeFunction> {
    procedures
        .iter()
        .map(|(rva, len, _)| {
            let bytes = [
                rva.to_le_bytes(),
                (rva + len).to_le_bytes(),
                0u32.to_le_bytes(),
            ]
            .concat();
            rdex::PeRuntimeFunction::from_bytes(&bytes.try_into().unwrap())
        })
        .collect()
}

#[cfg(feature = "pdb-symbols")]
mod compiled {
    use super::*;
    use cxx_fixture::Target;
    use rdex::rtti;

    /// `switches.c` built one way: every table decoded is re-read and held
    /// to its function, then executed by the engine for every index.
    /// Returns the tables per kind.
    fn switches(target: Target, label: &str) -> Option<BTreeMap<&'static str, usize>> {
        let built = match cxx_fixture::build("switches.c", target) {
            Ok(built) => built,
            Err(why) => {
                why.require(REQUIRE_POINTER_TABLES_ORACLE);
                return None;
            }
        };
        eprintln!("{label}: built by {}", built.compiler);
        let image = PeImage::load(&built.bytes()).expect("loads");
        let pdb = built.pdb.as_ref().expect("cl.exe writes a PDB");
        let procedures = pdb_procedures(pdb);
        let functions = if image.is_64_bit() {
            Vec::new()
        } else {
            functions_from_pdb(&procedures)
        };
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&image, None, &functions)
                .expect("scans");
        eprintln!("{label}: {}", diagnostics.by_code("PE0064")[0]);
        for entry in diagnostics.by_code("PE0061") {
            eprintln!("  {entry}");
        }
        let counts = check_jump_tables(label, &image, &tables);
        let mut executed = 0;
        for table in jump_tables(&tables) {
            let TableShape::JumpTable { sites, kind, .. } = &table.shape else {
                unreachable!()
            };
            for site in sites {
                let index = &site.index;
                let at = (index.dispatch_site - image.base()) as u32;
                let (rva, _, name) = procedures
                    .iter()
                    .find(|(rva, len, _)| at >= *rva && at < rva + len)
                    .unwrap_or_else(|| panic!("{label}: the dispatch {at:#x} is in no procedure"));
                let reached = execute_table(
                    &format!("{label} {name}"),
                    &image,
                    image.base() + u64::from(*rva),
                    table,
                    site,
                );
                eprintln!(
                    "{label}: {name}: table {:#x} {}, bias {}, bound {} ({:?}), {reached} indices executed to their target",
                    table.va,
                    kind_name(kind),
                    index.bias,
                    index.bound,
                    index.bound_source
                );
                executed += reached;
            }
        }
        eprintln!("{label}: {counts:?}, {executed} dispatches executed by the engine");
        Some(counts)
    }

    /// Floors per kind, measured 2026-09-21 with this host's cl.exe (the
    /// build line prints it). **Both optimisation levels emit tables**: the
    /// source's header says `/Od` emits compare chains and `sw_sparse_binary`
    /// a compare tree, and this host's compiler does neither — at `/Od` the
    /// bound is compared on the stack slot the index is then loaded from,
    /// and `sw_sparse_binary` is a byte-indexed table over 1..=32. All eight
    /// `sw_*` tables per build (seven switches, the nested one two), plus the
    /// CRT's two on x86.
    #[test]
    fn switches_c_tables_are_executed_by_the_engine() {
        if !host_can_run_the_oracle() {
            return;
        }
        for (target, label, floors) in [
            (
                Target::MSVC_X64.optimized(),
                "switches.dll x64 /O2",
                &[("RvaFromImageBase", 6usize), ("ByteIndexed", 2)][..],
            ),
            (
                Target::MSVC_X86.optimized(),
                "switches.dll x86 /O2",
                &[("Absolute32", 7), ("ByteIndexed", 3)][..],
            ),
            (
                Target::MSVC_X64,
                "switches.dll x64 /Od",
                &[("RvaFromImageBase", 6), ("ByteIndexed", 2)][..],
            ),
            (
                Target::MSVC_X86,
                "switches.dll x86 /Od",
                &[("Absolute32", 7), ("ByteIndexed", 3)][..],
            ),
        ] {
            let Some(counts) = switches(target, label) else {
                continue;
            };
            for (kind, floor) in floors {
                let found = counts.get(kind).copied().unwrap_or(0);
                assert!(
                    found >= *floor,
                    "{label}: {found} {kind} tables, the floor is {floor}"
                );
            }
        }
    }

    /// Every vtable type recovery found is a table of the shape naming its
    /// class, and its extent agrees with the PDB: it does not run into the
    /// next public symbol, and a run ended at a header ends at the next
    /// vftable's locator word.
    fn vtables_against_the_pdb(source: &str, target: Target, label: &str) -> usize {
        let built = match cxx_fixture::build(source, target) {
            Ok(built) => built,
            Err(why) => {
                why.require(REQUIRE_POINTER_TABLES_ORACLE);
                return 0;
            }
        };
        let image = PeImage::load(&built.bytes()).expect("loads");
        let pdb = built.pdb.as_ref().expect("a PDB");
        let info = rtti::recover_types(&image, None).expect("recovers");
        let functions = if image.is_64_bit() {
            Vec::new()
        } else {
            functions_from_pdb(&pdb_procedures(pdb))
        };
        let tables = pointer_tables::pointer_tables(&image, Some(&info), &functions).unwrap();
        let publics = pdb_publics(pdb, image.base());
        let w = if image.is_64_bit() { 8 } else { 4 };
        let mut compared = 0;
        for vtable in &info.vtables {
            let table = tables
                .iter()
                .find(|t| t.va == vtable.va)
                .unwrap_or_else(|| panic!("{label}: no table at {:#x}", vtable.va));
            let class = match &table.shape {
                TableShape::MsvcVTable { class, .. } | TableShape::ItaniumVTable { class, .. } => {
                    *class
                }
                other => panic!("{label}: {other:?}"),
            };
            assert_eq!(class, vtable.class, "{label}: {:#x}", vtable.va);
            let end = vtable.va + w * table.slots.len() as u64;
            let next = publics.partition_point(|(va, _)| *va <= vtable.va);
            let Some((next_va, next_name)) = publics.get(next) else {
                continue;
            };
            let limit = if next_name.starts_with("??_7") {
                next_va - w
            } else {
                *next_va
            };
            assert!(
                end <= limit,
                "{label}: the table at {:#x} runs to {end:#x}, into {next_name} at {next_va:#x}",
                vtable.va
            );
            if let TableEnd::NextTable { at } = table.ended_by {
                assert!(
                    (at + w == *next_va && next_name.starts_with("??_7"))
                        || next_name.starts_with("_ZT"),
                    "{label}: the table at {:#x} ended at a header at {at:#x}, but the next symbol is {next_name} at {next_va:#x}",
                    vtable.va
                );
            }
            compared += 1;
        }
        eprintln!("{label}: {compared} vtables held to the PDB's symbols");
        compared
    }

    #[test]
    fn compiled_vtables_have_the_extent_the_pdb_states() {
        if !host_can_run_the_oracle() {
            return;
        }
        let x64 = vtables_against_the_pdb("hierarchy.cpp", Target::MSVC_X64, "hierarchy.dll x64");
        let x86 = vtables_against_the_pdb("hierarchy.cpp", Target::MSVC_X86, "hierarchy.dll x86");
        let itanium = vtables_against_the_pdb(
            "itanium_rtti.cpp",
            Target::CLANG_GNU_X64,
            "itanium_rtti.dll",
        );
        // Measured 2026-09-21 (see the report).
        assert!(
            x64 >= 15 && x86 >= 15 && itanium >= 20,
            "{x64} {x86} {itanium}"
        );
    }
}

// ===========================================================================
// (c) COM: the known-interface table against the SDK; the rule on combase
// ===========================================================================

/// The newest Windows SDK include directory with the COM headers.
fn sdk_include() -> Option<PathBuf> {
    let root = Path::new("C:\\Program Files (x86)\\Windows Kits\\10\\Include");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(root)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("um").join("Unknwnbase.h").exists())
        .collect();
    versions.sort();
    versions.pop()
}

/// `"00000000-0000-0000-C000-000000000046"` as `GUID` bytes.
fn parse_guid(text: &str) -> Option<[u8; 16]> {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let d1 = u32::from_str_radix(parts[0], 16).ok()?;
    let d2 = u16::from_str_radix(parts[1], 16).ok()?;
    let d3 = u16::from_str_radix(parts[2], 16).ok()?;
    let tail = format!("{}{}", parts[3], parts[4]);
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    for i in 0..8 {
        out[8 + i] = u8::from_str_radix(tail.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[test]
fn every_known_interface_is_what_the_sdk_declares() {
    if !host_can_run_the_oracle() {
        return;
    }
    let Some(include) = sdk_include() else {
        skip("no Windows SDK include directory with um\\Unknwnbase.h");
        return;
    };
    let files = [
        "um/Unknwnbase.h",
        "um/objidlbase.h",
        "um/objidl.h",
        "um/oaidl.h",
        "um/ocidl.h",
        "winrt/inspectable.h",
        "winrt/WeakReference.h",
        "winrt/activation.h",
        "um/restrictederrorinfo.h",
    ];
    // A header that cannot be read is kept by name: a GUID it declares
    // would otherwise read as missing from the SDK.
    let mut unread = crate::host_files::HostFiles::new();
    let text: String = files
        .iter()
        .filter_map(|f| unread.read(include.join(f)))
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let lines: Vec<&str> = text.lines().collect();
    let mut held = 0;
    for known in pointer_tables::KNOWN_INTERFACES {
        // `MIDL_INTERFACE("…")` followed by `    Name : …` (or `Name`).
        let guid = lines.windows(2).find_map(|pair| {
            let at = pair[0].find("MIDL_INTERFACE(\"")?;
            let name = pair[1].trim();
            let named = name == known.name
                || name.starts_with(&format!("{} :", known.name))
                || name.starts_with(&format!("{} ", known.name));
            if !named {
                return None;
            }
            let rest = &pair[0][at + "MIDL_INTERFACE(\"".len()..];
            parse_guid(&rest[..rest.find('"')?])
        });
        assert_eq!(
            guid,
            Some(known.iid),
            "{}: the SDK's MIDL_INTERFACE GUID; {}",
            known.name,
            unread.report()
        );
        // The C `Vtbl` struct lists every slot, inherited ones first.
        let start = lines
            .iter()
            .position(|l| l.trim() == format!("typedef struct {}Vtbl", known.name))
            .unwrap_or_else(|| {
                panic!(
                    "{}: no {}Vtbl in the SDK; {}",
                    known.name,
                    known.name,
                    unread.report()
                )
            });
        let methods: Vec<String> = lines[start..]
            .iter()
            .take_while(|l| !l.contains("END_INTERFACE"))
            .filter_map(|l| {
                let at = l.find("STDMETHODCALLTYPE *")?;
                let name: String = l[at + "STDMETHODCALLTYPE *".len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                Some(name)
            })
            .collect();
        assert_eq!(
            methods, known.methods,
            "{}: the SDK's {}Vtbl members",
            known.name, known.name
        );
        held += 1;
    }
    eprintln!(
        "{held} known interfaces held to the SDK headers in {}",
        include.display()
    );
    assert_eq!(held, pointer_tables::KNOWN_INTERFACES.len());
}

/// The PDB `image`'s `RSDS` record names, in the local symbol store
/// (`RDEX_SYMBOL_STORE`, `;`-separated roots, else `D:\remu64-symbols` then
/// `C:\Symbols`, laid out as `symstore` does: `name.pdb\<GUID><age>\name.pdb`)
/// — only a PDB whose GUID and age are the image's, so a stale one is never
/// compared. Task HOS: the roots are `symbol_store`'s, shared with the other
/// two oracles that read the store; until then this file alone read one root
/// and no `;` list.
#[cfg(feature = "pdb-symbols")]
fn store_pdb(image: &PeImage) -> Result<PathBuf, String> {
    symbol_store::store_pdb(image)
}

/// Whether a PDB name is exactly a `QueryInterface` method: the mangled
/// `?QueryInterface@Class@@…` (its adjustor thunks included), the
/// undecorated `Class::QueryInterface` of a procedure record, or a C-style
/// object's `Name_QueryInterface` — never a name that merely contains it
/// (`SerializableQueryInterface`, `QueryInterfaceImpl`: fix round 2,
/// review N-2).
#[cfg(feature = "pdb-symbols")]
fn is_query_interface_name(name: &str) -> bool {
    let method = function_name(name);
    method == "QueryInterface" || method.ends_with("_QueryInterface")
}

/// The function's own name out of a PDB name: the first component of a
/// mangled `?Name@Scope@@…`, or the last of an undecorated
/// `[thunk]:Scope::Name`adjustor{8}'`.
#[cfg(feature = "pdb-symbols")]
fn function_name(name: &str) -> &str {
    if let Some(mangled) = name.strip_prefix('?') {
        return mangled.split('@').next().unwrap_or(mangled);
    }
    let name = name.strip_prefix("[thunk]:").unwrap_or(name);
    let name = name.split('`').next().unwrap_or(name);
    name.rsplit("::").next().unwrap_or(name)
}

#[cfg(feature = "pdb-symbols")]
/// The existing `Name_QueryInterface` convention, or three unscoped free
/// functions with one nonempty prefix and the exact IUnknown suffixes.
/// Unlike a slot-0 substring check, the latter requires all three names;
/// a mangled C++ member (`@@U...`, `@@Q...`, etc.) is not a free function.
fn c_style_iunknown_names(names: [Option<&str>; 3]) -> bool {
    if names[0].is_some_and(|name| function_name(name).ends_with("_QueryInterface")) {
        return true;
    }
    fn prefix<'a>(name: &'a str, method: &str) -> Option<&'a str> {
        let name = if let Some(mangled) = name.strip_prefix('?') {
            let (name, signature) = mangled.split_once("@@")?;
            // `?Name@@Y...` is a global function, not a class method.
            if name.contains('@') || !signature.starts_with('Y') {
                return None;
            }
            name
        } else {
            if name.contains(':') {
                return None;
            }
            name
        };
        name.strip_suffix(method)
            .filter(|prefix| !prefix.is_empty())
    }
    let [Some(qi), Some(add_ref), Some(release)] = names else {
        return false;
    };
    let Some(object) = prefix(qi, "QueryInterface") else {
        return false;
    };
    prefix(add_ref, "AddRef") == Some(object) && prefix(release, "Release") == Some(object)
}

#[cfg(feature = "pdb-symbols")]
#[test]
fn c_style_iunknown_names_recognizes_a_prefix_consistent_free_function_triple() {
    assert!(c_style_iunknown_names([
        Some("?ECFQueryInterface@@YAJPEAUIClassFactory@@AEBU_GUID@@PEAPEAX@Z"),
        Some("?ECFAddRef@@YAKPEAUIClassFactory@@@Z"),
        Some("?ECFRelease@@YAKPEAUIClassFactory@@@Z"),
    ]));
    assert!(c_style_iunknown_names([
        Some("FixtureQueryInterface"),
        Some("FixtureAddRef"),
        Some("FixtureRelease"),
    ]));
}

#[cfg(feature = "pdb-symbols")]
#[test]
fn c_style_iunknown_names_rejects_members_and_mismatched_or_incomplete_triples() {
    for names in [
        [
            Some("ECFQueryInterface"),
            Some("OtherAddRef"),
            Some("ECFRelease"),
        ],
        [
            Some("ECFQueryInterface"),
            Some("ECFAddRef"),
            Some("OtherRelease"),
        ],
        [Some("ECFQueryInterface"), None, Some("ECFRelease")],
        [Some("ECFQueryInterface"), Some("ECFAddRef"), None],
        [
            Some("ECFQueryInterfaceImpl"),
            Some("ECFAddRef"),
            Some("ECFRelease"),
        ],
        [Some("QueryInterface"), Some("AddRef"), Some("Release")],
        [
            Some("Class::ECFQueryInterface"),
            Some("Class::ECFAddRef"),
            Some("Class::ECFRelease"),
        ],
        [
            Some("?ECFQueryInterface@Class@@UEAAJAEBU_GUID@@PEAPEAX@Z"),
            Some("?ECFAddRef@Class@@UEAAKXZ"),
            Some("?ECFRelease@Class@@UEAAKXZ"),
        ],
    ] {
        assert!(!c_style_iunknown_names(names), "{names:?}");
    }
    for name in ["SerializableQueryInterface", "QueryInterfaceImpl"] {
        assert!(!is_query_interface_name(name), "{name}");
    }
}

#[cfg(feature = "pdb-symbols")]
#[test]
fn underscore_c_style_query_interface_names_keep_their_existing_rule() {
    assert!(c_style_iunknown_names([
        Some("Fixture_QueryInterface"),
        None,
        None
    ]));
    assert!(is_query_interface_name(
        "?QueryInterface@Fixture@@UEAAJAEBU_GUID@@PEAPEAX@Z"
    ));
    assert!(is_query_interface_name("Fixture_QueryInterface"));
}

/// The COM rule held to the PDB (fix rounds 1 and 2, review I-4, N-2,
/// N-3). Ground truth: a vftable public (`??_7…`) whose slot 0 the PDB
/// names exactly a `QueryInterface` method is a COM vtable.
///
/// * **Where a claim starts**: at a `??_7` vftable symbol whose slot 0 is a
///   `QueryInterface`; or — a C-style object's static vtable, which has no
///   `??_7` — at a slot 0 named `Name_QueryInterface`, or three unscoped
///   free functions named `PrefixQueryInterface`, `PrefixAddRef` and
///   `PrefixRelease` with the same nonempty prefix; or at an address the
///   PDB names nothing for, whose first three slots it names exactly
///   `QueryInterface`, `AddRef`, `Release` (a template's vftable whose
///   `??_7` the PDB does not carry). Slot 0 is exactly a QueryInterface —
///   or, at an aggregatable object's `IUnkInner` vftable, its first three
///   slots are the non-delegating `…QueryInterface`, `…AddRef`,
///   `…Release`. Nothing else: before
///   round 2, seven combase claims began one slot early, on the previous
///   vtable's `SerializableQueryInterface`, and passed a substring check.
/// * **Where it ends**, scanned with the PDB's symbols
///   (`pointer_tables_with_symbols`): before the next `??_7`, the length
///   `SlotsBound::Symbols`. Scanned without them, every claim says
///   `SlotsBound::UpperBound`, and how many run past the next `??_7` is
///   printed — the measurement behind that word.
/// * **Recall**: the share of the PDB's COM vftables claimed, above a floor
///   per DLL — the rule sees only a `QueryInterface` that compares the IID
///   inline, so a table-driven one (`QISearch`) or a WRL one that calls a
///   helper is not claimed.
///
/// `measured:` 2026-09-22 on this host (Windows 11 10.0.26200), PDB COM
/// vftables claimed — combase 178, ole32 102, WindowsCodecs 381,
/// ExplorerFrame 13, twinapi.appcore 15, msctf 72, user32 1. The floors are
/// the measurement, as the jump-table recall floors are (fix round 3,
/// re-review 2 M-1): a vftable less is a correct claim lost, and a floor
/// set ten per cent below let a rule clause go (`or r, -1` read as a read
/// of a second argument cost ole32 two real vtables) without anything
/// going red.
#[cfg(feature = "pdb-symbols")]
const COM_RECALL_FLOORS: &[(&str, usize)] = &[
    ("C:\\Windows\\System32\\combase.dll", COM_FLOOR_COMBASE),
    ("C:\\Windows\\System32\\ole32.dll", COM_FLOOR_OLE32),
    (
        "C:\\Windows\\System32\\WindowsCodecs.dll",
        COM_FLOOR_WINDOWSCODECS,
    ),
    (
        "C:\\Windows\\System32\\ExplorerFrame.dll",
        COM_FLOOR_EXPLORERFRAME,
    ),
    (
        "C:\\Windows\\System32\\twinapi.appcore.dll",
        COM_FLOOR_TWINAPI,
    ),
    ("C:\\Windows\\System32\\msctf.dll", COM_FLOOR_MSCTF),
    ("C:\\Windows\\System32\\user32.dll", 1),
    ("C:\\Windows\\System32\\ntdll.dll", 0),
    ("C:\\Windows\\System32\\kernelbase.dll", 0),
    ("C:\\Windows\\System32\\ucrtbase.dll", 0),
];

#[cfg(feature = "pdb-symbols")]
const COM_FLOOR_COMBASE: usize = 178;
#[cfg(feature = "pdb-symbols")]
const COM_FLOOR_OLE32: usize = 102;
#[cfg(feature = "pdb-symbols")]
// Re-measured 2026-11-08 after the reachable-block QI fix: 366 / 367.
// All 802 decorated vftable names are stable across three PDB generations;
// the same 579 QI-first names map to 382 -> 381 -> 367 distinct starts.
// Nine original-to-live fold groups remove 15 addresses, not interfaces.
// The helper-based ComWrapper remains outside the inline rule; the four
// CCodecFactory starts lost at return/INT3 are recognized again. Pin the
// measured starts exactly: one correct claim lost must still go red.
const COM_FLOOR_WINDOWSCODECS: usize = 366;
#[cfg(feature = "pdb-symbols")]
const COM_FLOOR_EXPLORERFRAME: usize = 13;
#[cfg(feature = "pdb-symbols")]
const COM_FLOOR_TWINAPI: usize = 15;
#[cfg(feature = "pdb-symbols")]
const COM_FLOOR_MSCTF: usize = 72;

#[cfg(feature = "pdb-symbols")]
#[test]
fn com_vtables_are_what_the_pdb_says_they_are() {
    if !host_can_run_the_oracle() {
        return;
    }
    let mut compared = 0;
    // Task HOS: every DLL not compared, named in the strict failure.
    let mut not_compared: Vec<String> = Vec::new();
    for (path, floor) in COM_RECALL_FLOORS {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) => {
                eprintln!("not compared: {failure}");
                not_compared.push(failure.to_string());
                continue;
            }
        };
        let image = PeImage::load(&bytes).unwrap();
        let pdb = match store_pdb(&image) {
            Ok(pdb) => pdb,
            Err(why) => {
                eprintln!("skipping {path}: {why}");
                not_compared.push(format!("{path} ({why})"));
                continue;
            }
        };
        // Public symbols, and the procedure records for the functions a
        // module keeps static (no public symbol).
        let mut names: std::collections::HashMap<u64, String> =
            pdb_publics(&pdb, image.base()).into_iter().collect();
        for (rva, _, name) in pdb_procedures(&pdb) {
            names.entry(image.base() + u64::from(rva)).or_insert(name);
        }
        let word = |va: u64| {
            let at = (va - image.base()) as usize;
            u64::from_le_bytes(
                image.image().get(at..at + 8).unwrap()[..]
                    .try_into()
                    .unwrap(),
            )
        };
        let named_qi = |va: u64| names.get(&va).is_some_and(|n| is_query_interface_name(n));
        // An aggregatable object's non-delegating IUnknown (`IUnkInner`:
        // `InnerQueryInterface`, `InnerAddRef`, `InnerRelease`) is an
        // IUnknown vtable by the COM aggregation rules — held by all three
        // names, never by slot 0's alone.
        let ends = |va: u64, method: &str| {
            names
                .get(&va)
                .is_some_and(|n| function_name(n).ends_with(method))
        };
        let inner_iunknown = |vtable: u64| {
            ends(word(vtable), "QueryInterface")
                && ends(word(vtable + 8), "AddRef")
                && ends(word(vtable + 16), "Release")
        };
        let vftables: Vec<u64> = {
            let mut v: Vec<u64> = names
                .iter()
                .filter(|(_, n)| n.starts_with("??_7"))
                .map(|(va, _)| *va)
                .collect();
            v.sort_unstable();
            v
        };
        let next_vftable = |va: u64| {
            let at = vftables.partition_point(|&v| v <= va);
            vftables.get(at).copied()
        };
        let truth: std::collections::BTreeSet<u64> = vftables
            .iter()
            .copied()
            .filter(|&va| named_qi(word(va)) || inner_iunknown(va))
            .collect();
        // Where a claim may start, the same with symbols and without: at a
        // `??_7` vftable, a C-style static vtable, or a template's vftable
        // the PDB names no symbol for — slot 0 exactly a QueryInterface, or
        // an `IUnkInner` vftable's non-delegating triple. `None` when it
        // does; else why not. Returns the kind for the counts.
        let place = |table: &PtrTable| -> (Option<String>, &'static str) {
            let TableShape::ComVTable {
                query_interface,
                subobject_offset,
                ..
            } = &table.shape
            else {
                unreachable!()
            };
            let slot0 = names.get(&table.slots[0]);
            let at_vftable = vftables.binary_search(&table.va).is_ok();
            let c_object = !at_vftable
                && c_style_iunknown_names([
                    slot0.map(String::as_str),
                    names.get(&table.slots[1]).map(String::as_str),
                    names.get(&table.slots[2]).map(String::as_str),
                ]);
            // A C++ vtable whose `??_7` public the PDB does not carry (a
            // template's): no symbol at all where it starts, and its first
            // three slots named exactly QueryInterface, AddRef, Release.
            let named = |k: usize, method: &str| {
                names
                    .get(&table.slots[k])
                    .is_some_and(|n| function_name(n) == method)
            };
            let unnamed = !at_vftable
                && !names.contains_key(&table.va)
                && named(0, "QueryInterface")
                && named(1, "AddRef")
                && named(2, "Release");
            let inner = at_vftable && inner_iunknown(table.va) && !named_qi(table.slots[0]);
            let kind = if c_object {
                "c-style"
            } else if unnamed {
                "unnamed"
            } else if inner {
                "inner"
            } else {
                "vftable"
            };
            if (named_qi(table.slots[0]) || inner || c_object)
                && (at_vftable || c_object || unnamed)
            {
                return (None, kind);
            }
            (
                Some(format!(
                    "{:#x} ({}): slot 0 {:#x} is {:?}, offset {subobject_offset}, body {query_interface:#x} ({:?}); slots 1, 2: {:?}, {:?}; next vftable {:?}",
                    table.va,
                    names.get(&table.va).map_or("no symbol", String::as_str),
                    table.slots[0],
                    slot0,
                    names.get(query_interface),
                    names.get(&table.slots[1]),
                    names.get(&table.slots[2]),
                    next_vftable(table.va).map(|n| (n, &names[&n])),
                )),
                kind,
            )
        };
        let (tables, _) =
            pointer_tables::pointer_tables_with_symbols(&image, None, &[], &names).unwrap();
        let mut unexplained = Vec::new();
        let mut overruns = Vec::new();
        let mut claimed = 0;
        let mut c_style = 0;
        let mut unnamed_vftables = 0;
        let mut inner_count = 0;
        let mut hit = 0;
        for table in &tables {
            let TableShape::ComVTable {
                iids, slots_bound, ..
            } = &table.shape
            else {
                continue;
            };
            claimed += 1;
            assert!(!iids.is_empty(), "{path}: {:#x} names no IID", table.va);
            assert_eq!(*slots_bound, SlotsBound::Symbols, "{path}: {:#x}", table.va);
            let (why, kind) = place(table);
            c_style += usize::from(kind == "c-style");
            unnamed_vftables += usize::from(kind == "unnamed");
            inner_count += usize::from(kind == "inner");
            unexplained.extend(why);
            let end = table.va + 8 * table.slots.len() as u64;
            if let Some(next) = next_vftable(table.va)
                && end > next
            {
                overruns.push(format!(
                    "{:#x}: {} slots run past {} at {next:#x}",
                    table.va,
                    table.slots.len(),
                    names[&next]
                ));
            }
            hit += usize::from(truth.contains(&table.va));
        }
        // Without the symbols: the claims start by the same rule (a
        // consumer with no PDB gets the same starts), and the lists are
        // upper bounds — how far they overrun is what that word means.
        let bare = pointer_tables::pointer_tables(&image, None, &[]).unwrap();
        let mut bare_claims = 0;
        let mut bare_overruns = 0;
        for table in &bare {
            if let TableShape::ComVTable { slots_bound, .. } = &table.shape {
                bare_claims += 1;
                assert_eq!(
                    *slots_bound,
                    SlotsBound::UpperBound,
                    "{path}: {:#x}",
                    table.va
                );
                if let (Some(why), _) = place(table) {
                    unexplained.push(format!("without symbols: {why}"));
                }
                let end = table.va + 8 * table.slots.len() as u64;
                bare_overruns += usize::from(next_vftable(table.va).is_some_and(|n| end > n));
            }
        }
        eprintln!(
            "{path}: {claimed} ComVTable(s) claimed ({c_style} C-style, {unnamed_vftables} at a vftable the PDB names no symbol for, {inner_count} non-delegating IUnknown), {} unexplained, {} overrunning a vftable; {hit} of the PDB's {} COM vftables (recall {:.1}%); without symbols {bare_claims} claimed, {bare_overruns} running past the next vftable (an upper bound, said so)",
            unexplained.len(),
            overruns.len(),
            truth.len(),
            100.0 * hit as f64 / truth.len().max(1) as f64
        );
        assert!(
            unexplained.is_empty(),
            "{path}: {} ComVTable(s) not at a QueryInterface-first vftable:\n{}",
            unexplained.len(),
            unexplained.join("\n")
        );
        assert!(
            overruns.is_empty(),
            "{path}: {} ComVTable(s) run past the next vftable symbol:\n{}",
            overruns.len(),
            overruns.join("\n")
        );
        assert!(
            hit >= *floor,
            "{path}: {hit} of the PDB's COM vftables claimed, the floor is {floor}"
        );
        compared += 1;
    }
    // Task HOS: the floor is every DLL, as the recall leg's is. With "at
    // least one" a store missing all but one PDB passed the strict run with
    // the other floors unread.
    if compared < COM_RECALL_FLOORS.len() {
        skip(&format!(
            "the COM leg compared {compared} of {} DLLs with a PDB; not compared: {}",
            COM_RECALL_FLOORS.len(),
            not_compared.join("; ")
        ));
    }
}

/// C and C++ images with no Rust in them (fix round 1, review I-6): no
/// `RustVTable`, whatever their data holds. The System32 two are always
/// here; the rest are named when absent.
#[test]
fn a_binary_with_no_rust_in_it_has_no_rust_vtable() {
    if !host_can_run_the_oracle() {
        return;
    }
    let mut images: Vec<PathBuf> = vec![
        PathBuf::from("C:\\Windows\\System32\\mshtml.dll"),
        PathBuf::from("C:\\Windows\\System32\\esent.dll"),
        PathBuf::from("C:\\Program Files\\Git\\mingw64\\bin\\libcrypto-3-x64.dll"),
        PathBuf::from("C:\\Program Files\\Git\\mingw64\\bin\\libssl-3-x64.dll"),
    ];
    // coreclr.dll of whichever runtime is installed.
    if let Ok(versions) =
        std::fs::read_dir("C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App")
    {
        let mut found: Vec<PathBuf> = versions
            .filter_map(|e| e.ok().map(|e| e.path().join("coreclr.dll")))
            .filter(|p| p.is_file())
            .collect();
        found.sort();
        images.extend(found.pop());
    }
    let mut read = 0;
    for path in &images {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) if failure.is_absent() => {
                eprintln!("skipping: {failure}");
                continue;
            }
            Err(failure) => panic!("this host cannot read {failure}"),
        };
        let image = PeImage::load(&bytes).unwrap();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
        let rust: Vec<u64> = tables
            .iter()
            .filter(|t| matches!(t.shape, TableShape::RustVTable { .. }))
            .map(|t| t.va)
            .collect();
        let refused = diagnostics
            .by_code("PE0040")
            .iter()
            .find(|d| d.message.contains("Rust-shaped header(s) refused"))
            .map(|d| d.message.clone());
        eprintln!(
            "{}: {} Rust vtable(s); {}",
            path.display(),
            rust.len(),
            refused.as_deref().unwrap_or("no provenance note")
        );
        assert!(
            rust.is_empty(),
            "{}: {} Rust vtable(s) in an image with no Rust in it: {rust:#x?}",
            path.display(),
            rust.len()
        );
        read += 1;
    }
    assert!(
        read >= 2,
        "only {read} non-Rust image(s) read; mshtml.dll and esent.dll are System32's"
    );
}

/// GCC's switch tables (fix round 1, review I-2): on MinGW's
/// `libstdc++-6.dll`, every target of every table is the first byte of an
/// instruction of its function (held by `check_jump_tables`), and no two
/// tables overlap. Before the fix a GCC table bounded by a mask ran on into
/// the next table and through the middle of instructions. Named when the
/// DLL is absent (it ships with Git for Windows, not with Windows).
#[test]
fn gcc_tables_end_where_their_function_s_next_table_begins() {
    if !host_can_run_the_oracle() {
        return;
    }
    let path = "C:\\Program Files\\Git\\mingw64\\bin\\libstdc++-6.dll";
    let bytes = match crate::host_files::read(path) {
        Ok(bytes) => bytes,
        Err(failure) if failure.is_absent() => {
            eprintln!("skipping: {path} is not on this host (Git for Windows ships it): {failure}");
            return;
        }
        Err(failure) => panic!("this host cannot read {failure}"),
    };
    let image = PeImage::load(&bytes).unwrap();
    let (tables, diagnostics) =
        pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
    let counts = check_jump_tables(path, &image, &tables);
    let mut spans: Vec<(u64, u64)> = jump_tables(&tables)
        .map(|t| {
            let TableShape::JumpTable { sites, .. } = &t.shape else {
                unreachable!()
            };
            (
                t.va,
                t.va + u64::from(sites[0].index.entry_width) * t.slots.len() as u64,
            )
        })
        .collect();
    spans.sort_unstable();
    let overlaps: Vec<_> = spans.windows(2).filter(|p| p[1].0 < p[0].1).collect();
    eprintln!("{path}: {counts:?}, {} overlap(s)", overlaps.len());
    eprintln!("  {}", diagnostics.by_code("PE0064")[0]);
    assert!(
        overlaps.is_empty(),
        "{path}: overlapping tables {overlaps:x?}"
    );
    assert!(
        counts.get("RelativeToTable").copied().unwrap_or(0) >= GCC_RELATIVE_FLOOR,
        "{path}: {counts:?}"
    );
}

/// Measured 2026-09-22: 83 `RelativeToTable` tables on this host's
/// `libstdc++-6.dll`; the floor sits below it.
const GCC_RELATIVE_FLOOR: usize = 70;

/// Recall held to the PDB (fix round 2, review N-1). On these four DLLs
/// every decoded dispatch site's targets lie inside the PDB public symbol's
/// span that holds the dispatch, or in a `.pdata` fragment chained to the
/// same function (its PGO-separated code) — the re-review's 103
/// PDB-checked sites — and no site may be lost: a precision
/// rule that drops a correct table goes red here. `measured:` 2026-09-22
/// on this host (Windows 11 10.0.26200) — ntdll 20, kernelbase 28, ole32
/// 1, ucrtbase 54, **103**; the floors are the measurement, since a site
/// less is a table lost.
#[cfg(feature = "pdb-symbols")]
const RECALL_FLOORS: &[(&str, usize)] = &[
    ("C:\\Windows\\System32\\ntdll.dll", 20),
    ("C:\\Windows\\System32\\kernelbase.dll", 28),
    ("C:\\Windows\\System32\\ole32.dll", 1),
    ("C:\\Windows\\System32\\ucrtbase.dll", 54),
];

#[cfg(feature = "pdb-symbols")]
#[test]
fn every_pdb_checked_jump_table_is_still_found() {
    if !host_can_run_the_oracle() {
        return;
    }
    let mut total = 0;
    let mut compared = 0;
    let mut not_compared: Vec<String> = Vec::new();
    for (path, floor) in RECALL_FLOORS {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) => {
                skip(&format!("this host cannot read {failure}"));
                continue;
            }
        };
        let image = PeImage::load(&bytes).unwrap();
        let pdb = match store_pdb(&image) {
            Ok(pdb) => pdb,
            Err(why) => {
                eprintln!("skipping {path}: {why}");
                not_compared.push(format!("{path} ({why})"));
                continue;
            }
        };
        // The PDB's public symbols as spans (a symbol-server PDB is public
        // symbols and little else), and this file's own reading of the
        // `.pdata` chains for PGO-separated code.
        let publics = pdb_publics(&pdb, image.base());
        let span = |va: u64| publics.partition_point(|(p, _)| *p <= va).checked_sub(1);
        let base = image.base();
        let pdata = read_pe_exception_directory(&image).unwrap_or_default();
        let memory = image.as_memory();
        let roots = roots_of(&pdata, &memory, base);
        let root = |va: u64| {
            let rva = (va - base) as u32;
            pdata
                .iter()
                .position(|f| f.begin <= rva && rva < f.end)
                .map(|i| roots[i])
        };
        let tables = pointer_tables::pointer_tables(&image, None, &[]).unwrap();
        let mut sites = 0;
        for table in jump_tables(&tables) {
            let TableShape::JumpTable { sites: read_by, .. } = &table.shape else {
                unreachable!()
            };
            for site in read_by {
                let dispatch = site.index.dispatch_site;
                let own = span(dispatch).expect("a public symbol precedes the dispatch");
                for &target in table.slots.iter().filter(|&&t| t != 0) {
                    let inside = span(target) == Some(own)
                        || root(target).is_some_and(|r| Some(r) == root(dispatch));
                    assert!(
                        inside,
                        "{path}: table {:#x} read at {dispatch:#x} (in `{}`): target {target:#x} is in `{}`, not the dispatch's function or its separated code",
                        table.va,
                        publics[own].1,
                        span(target).map_or("nothing", |i| publics[i].1.as_str())
                    );
                }
                sites += 1;
            }
        }
        eprintln!(
            "{path}: {sites} dispatch site(s), every one inside its PDB symbol's function (floor {floor})"
        );
        assert!(
            sites >= *floor,
            "{path}: {sites} dispatch sites, the floor is {floor}: a correct table was lost"
        );
        total += sites;
        compared += 1;
    }
    if compared < RECALL_FLOORS.len() {
        skip(&format!(
            "the recall leg compared {compared} of {} DLLs with a PDB; not compared: {}",
            RECALL_FLOORS.len(),
            not_compared.join("; ")
        ));
    }
    eprintln!("recall: {total} PDB-checked dispatch sites");
}

/// Task HOS: the images the COM and recall legs compare are exactly
/// `symbol_store::POINTER_TABLES_MODULES`, both ways (fix round 1) — the
/// list `function_map_host_oracle.rs` folds into `GATE_IMAGES`, which `cargo
/// xtask gate`'s pre-flight checks the store against. A DLL added to a leg
/// here without it would be found missing twenty minutes in instead of at
/// `[1/6]`; one left there after a leg drops it would make the pre-flight
/// demand a PDB nothing measures.
#[cfg(feature = "pdb-symbols")]
#[test]
fn the_pointer_table_legs_compare_exactly_the_images_the_preflight_checks() {
    use std::collections::BTreeSet;
    let read: BTreeSet<&str> = COM_RECALL_FLOORS
        .iter()
        .chain(RECALL_FLOORS)
        .map(|(path, _)| *path)
        .collect();
    let listed: BTreeSet<&str> = symbol_store::POINTER_TABLES_MODULES
        .iter()
        .copied()
        .collect();
    assert_eq!(
        read, listed,
        "the COM and recall legs' images and symbol_store::POINTER_TABLES_MODULES differ"
    );
}

// ===========================================================================
// (d) Jump tables on the shipped DLLs
// ===========================================================================

/// Floors per kind, measured 2026-09-21 on this host (Windows 11
/// 10.0.26200), set at the measurement's kinds and below its counts.
const DLL_FLOORS: &[(&str, &[(&str, usize)])] = &[
    (
        "C:\\Windows\\System32\\wintrust.dll",
        &[("RvaFromImageBase", 1)],
    ),
    ("C:\\Windows\\System32\\netapi32.dll", &[]),
    (
        "C:\\Windows\\System32\\winhttp.dll",
        // HOST-26300, 2026-11-09, build 26300.9818: old RVA floor 8 -> 7.
        // Unmodified 7b5485bb and batch both find 7 on identical bytes;
        // historical attribution: two removed diagnostic switches. The
        // byte-indexed floor stays 4, and no missing eighth is invented.
        &[("RvaFromImageBase", 7), ("ByteIndexed", 4)],
    ),
    (
        "C:\\Windows\\System32\\esent.dll",
        &[("RvaFromImageBase", 11), ("ByteIndexed", 7)],
    ),
];

#[test]
fn shipped_dlls_jump_tables_lie_inside_their_functions() {
    if !host_can_run_the_oracle() {
        return;
    }
    for (path, floors) in DLL_FLOORS {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) => {
                skip(&format!("this host cannot read {failure}"));
                continue;
            }
        };
        let image = PeImage::load(&bytes).unwrap();
        let started = std::time::Instant::now();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
        let elapsed = started.elapsed();
        let counts = check_jump_tables(path, &image, &tables);
        eprintln!("{path}: {counts:?} in {elapsed:?}");
        eprintln!("  {}", diagnostics.by_code("PE0064")[0]);
        for (kind, floor) in *floors {
            let found = counts.get(kind).copied().unwrap_or(0);
            assert!(
                found >= *floor,
                "{path}: {found} {kind}, the floor is {floor}"
            );
        }
        // The memory door over the same image agrees with the file door.
        let from_memory =
            pointer_tables::pointer_tables_from_memory(&image.as_memory(), image.base(), None, &[])
                .unwrap();
        assert_eq!(
            from_memory, tables,
            "{path}: the memory door equals the file door"
        );
    }
}
