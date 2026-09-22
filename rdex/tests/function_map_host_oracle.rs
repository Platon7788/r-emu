//! The symbol map without a PDB, **measured by the PDBs it does not need**
//! (wave 6 task 11).
//!
//! # The reference
//!
//! On every sample DLL for which this host has a PDB in its local symbol
//! store (`RDEX_SYMBOL_STORE`, else `C:\Symbols`, laid out as `symstore`
//! does, the GUID and age checked), the map is built **with the PDB
//! withheld** — [`FunctionMap::of`] over the file, type recovery with no
//! symbols — and then the PDB is read and the two compared. The PDB is the
//! reference the way the host loader is the reference elsewhere: it is not
//! shipped with the answer, it measures it.
//!
//! What the PDB says a function is: every procedure record
//! (`S_GPROC32`/`S_LPROC32`, with its length), and every public symbol in an
//! executable section the PDB flags as code or function. A public PDB from
//! Microsoft's server carries publics for everything external and procedure
//! records only for a module's statics, so a function's **end** is the
//! procedure's length where there is one and, where there is not, the size
//! of the section contribution (the linker's COMDAT) that begins at its
//! start.
//!
//! # What is measured, and what is ratcheted
//!
//! * **Coverage** — of the PDB's functions, how many the map has at the
//!   right start, and how many it has at all (at the start, or inside one of
//!   its extents). Floors: [`COVERAGE_AT_START_FLOOR`],
//!   printed (fix round 1, M4: "at all" has never exceeded "at start" on
//!   the reference modules, so it carries no floor of its own).
//! * **What the tables do not know** (Step 5b) — a PDB function the map
//!   missed is either one **no table names** (a leaf with no `.pdata` entry,
//!   no Guard CF entry, no export: the compiler owes it nothing) or one a
//!   table names and the map lost — a reader bug. The first is counted and
//!   recorded ([`MISSED_NO_TABLE_MEASURED`]); the second has a cap of zero
//!   ([`MISSED_READER_BUG_CAP`]).
//! * **Extents** — of the functions both know, how many agree on `Begin`
//!   and `End` exactly (floor [`EXACT_EXTENT_FLOOR`]), and the histogram of
//!   the disagreements by class, each class with examples. Every chained
//!   fragment the map joined is held to this file's own reading of the chain
//!   through `chain_parent`: a fragment joined to the wrong primary is a
//!   named failure, not only a lower percentage.
//! * **Names** — how many functions the map names non-synthetically; of
//!   the comparable ones, how many have the PDB's name as the **primary**
//!   ([`NAMES_PRIMARY_AGREE_FLOOR`]) and how many have it **among** the
//!   map's names ([`NAMES_ANY_AGREE_FLOOR`]); a same identifier the PDB
//!   spells mangled is an agreement; every disagreement listed by name and
//!   capped per class ([`NAME_CONTAINS_CAP`], [`NAME_OTHER_CAP`], a vtable
//!   slot scoped to another class 0).
//! * **False starts** — addresses the map calls a function and the PDB
//!   does not, each classified and **capped per class**
//!   ([`FALSE_START_CAPS`]: the `__tailMerge_*` stubs, exported labels; a
//!   funclet only where this file's own read of the scope tables and
//!   FuncInfos puts one, cap 0; import thunk, jump-table block, separated
//!   code, cap 0) or **unexplained**, cap zero
//!   ([`UNEXPLAINED_FALSE_START_CAP`]).
//!
//! The x86 leg (`SysWOW64`, where the store has the PDB) measures coverage
//! only: a PE32 image has no `.pdata`, and the leg asserts that **every**
//! extent is `None` — Step 3's "absent, never guessed" pinned on a real
//! 32-bit sample.
//!
//! The data-symbol leg (Step 5c) holds every `??_7` vtable the map names to
//! the PDB's public of the same name at the same address.
//!
//! # Host requirements
//!
//! Windows on x86-64, the `pdb-symbols` feature, and the PDBs of the
//! reference modules in the local store. `RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1`
//! turns every skip into a failure naming this variable; `cargo xtask gate`
//! sets it. The oracle reads PDB **symbols, the address map and the DBI
//! stream** only — never type information, whose `LF_FIELDLIST` recursion the
//! `pdb` crate does not bound.

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
mod cxx_fixture;

use std::sync::atomic::{AtomicUsize, Ordering};

/// The strict-mode variable this file answers to.
const REQUIRE_FUNCTION_MAP_ORACLE: &str = "RDEX_REQUIRE_FUNCTION_MAP_ORACLE";

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

fn strict() -> bool {
    std::env::var(REQUIRE_FUNCTION_MAP_ORACLE).as_deref() == Ok("1")
}

fn oracle_check(host_can_run: bool, strict: bool) -> bool {
    if host_can_run {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE_FUNCTION_MAP_ORACLE}=1 but this host is not Windows on x86-64 built with the pdb-symbols feature: the PDBs of this host's own DLLs are the reference here, so the comparisons did not run and this test verified nothing"
        );
    }
    eprintln!(
        "skipping: the function-map oracle needs Windows on x86-64 and the pdb-symbols feature"
    );
    false
}

#[allow(dead_code)]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(
            windows,
            target_arch = "x86_64",
            feature = "pdb-symbols"
        )),
        strict(),
    )
}

/// A skip of one leg: named in lenient mode, a failure under the strict
/// variable.
#[allow(dead_code)]
fn skip(reason: &str) {
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict() {
        panic!(
            "{REQUIRE_FUNCTION_MAP_ORACLE}=1 but {reason}; the comparisons that need it did not run, so this test verified nothing"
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

/// The x64 reference modules: `System32` DLLs the census already samples,
/// plus `kernelbase.dll` and `user32.dll` (which joined the sample with
/// this oracle) — each compared only when the store holds its PDB.
#[allow(dead_code)]
const REFERENCE_MODULES: &[&str] = &[
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\kernelbase.dll",
    "C:\\Windows\\System32\\kernel32.dll",
    "C:\\Windows\\System32\\combase.dll",
    "C:\\Windows\\System32\\ucrtbase.dll",
    "C:\\Windows\\System32\\wintrust.dll",
    "C:\\Windows\\System32\\advapi32.dll",
    "C:\\Windows\\System32\\user32.dll",
];

/// The x86 leg: `SysWOW64` twins, compared where the store holds the PDB
/// (`wntdll.pdb` for `ntdll.dll`). Not in the census sample, which samples
/// `System32`.
#[allow(dead_code)]
const WOW64_MODULES: &[&str] = &[
    "C:\\Windows\\SysWOW64\\ntdll.dll",
    "C:\\Windows\\SysWOW64\\kernelbase.dll",
    "C:\\Windows\\SysWOW64\\kernel32.dll",
    "C:\\Windows\\SysWOW64\\combase.dll",
    "C:\\Windows\\SysWOW64\\ucrtbase.dll",
    "C:\\Windows\\SysWOW64\\user32.dll",
];

// ===========================================================================
// The ratchets
// ===========================================================================

/// Of the PDBs' functions on the x64 reference modules, how many the map has
/// at the right start, per mille.
///
/// measured: 925 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const COVERAGE_AT_START_FLOOR: usize = 925;

/// Of the functions both know an extent of, how many agree on `Begin` and
/// `End` exactly, per mille. The rest are classified; the largest class is
/// the PDB counting the chained fragments that follow a primary as its own
/// range, which `.pdata` states as separate entries.
///
/// measured: 969 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const EXACT_EXTENT_FLOOR: usize = 969;

/// PDB functions the map missed because **no table names them** — leaves
/// with no `.pdata` entry, not address-taken, not exported (Step 5b). A
/// cap: more is coverage lost.
///
/// measured: 3034 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const MISSED_NO_TABLE_CAP: usize = 3034;

/// PDB functions a table names that are not starts in the map — a reader
/// bug, never a property of the image.
///
/// measured: 0 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const MISSED_READER_BUG_CAP: usize = 0;

/// False starts no class explains.
///
/// measured: 0 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const UNEXPLAINED_FALSE_START_CAP: usize = 0;

/// Fragments the map joins differently from `chain_parent`.
///
/// measured: 0 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const JOIN_MISMATCH_CAP: usize = 0;

/// Of the PDBs' functions on the `SysWOW64` modules, how many the map has at
/// the right start, per mille — from SafeSEH, Guard CF, the exports and the
/// header alone.
///
/// measured: 512 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const X86_COVERAGE_AT_START_FLOOR: usize = 512;

/// `??_7` vtables held to the PDB's public of the same name at the same
/// address: 17 on each of the compiled `hierarchy.dll`s, 11 on `ucrtbase`,
/// 1 on `combase` (a public PDB keeps only the external ones).
///
/// measured: 46 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const VTABLE_DATA_SYMBOLS_FLOOR: usize = 46;

/// Every RTTI data symbol (`??_7`, `??_R0`..`??_R4`) held to the PDB's
/// public of that name at that address: 115 on each `hierarchy.dll`, 71 on
/// `ucrtbase`, 9 on `combase`, 6 on `wintrust`.
///
/// measured: 316 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const RTTI_DATA_SYMBOLS_FLOOR: usize = 316;

/// Functions the map names after a vtable slot on the compiled
/// `hierarchy.dll`s (x64 and x86), every one held to the full PDB's name
/// for it — the class the slot names is the class the PDB's member name is
/// scoped to.
///
/// measured: 72 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const VTABLE_SLOT_NAMES_FLOOR: usize = 72;

/// The false-start classes, each with its cap (`FALSE_START_CAPS`); a
/// class not listed there has a cap of zero.
#[allow(dead_code)]
const FALSE_START_FUNCLET: &str =
    "a funclet the scope table or FuncInfo states, with no PDB symbol";
#[allow(dead_code)]
const FALSE_START_TAILMERGE: &str = "a .pdata primary outside every PDB function whose PDB public is not flagged a function (__tailMerge_*: the delay-load stubs)";
#[allow(dead_code)]
const FALSE_START_LABEL: &str =
    "an exported label with no .pdata of its own and a PDB public not flagged a function";
#[allow(dead_code)]
const FALSE_START_THUNK: &str = "an import thunk the PDB names but not as a function";
#[allow(dead_code)]
const FALSE_START_JUMP_BLOCK: &str = "a jump-table block inside a PDB function";
#[allow(dead_code)]
const FALSE_START_SEPARATED: &str =
    "separated code: a .pdata primary inside a PDB function's extent";

/// The caps per false-start class, at the measurement (fix round 1, I6:
/// one bucket with no cap let 1,049 bogus funclet starts through).
///
/// measured: 137 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const FALSE_START_TAILMERGE_CAP: usize = 137;
/// The five `ntdll` labels: `ExpInterlockedPopEntrySList{Resume,Fault,End}`,
/// `RtlEnclaveCallDispatchReturn`, `RtlCallEnclaveReturn`.
///
/// measured: 5 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const FALSE_START_LABEL_CAP: usize = 5;
#[allow(dead_code)]
const FALSE_START_CAPS: &[(&str, usize)] = &[
    (FALSE_START_TAILMERGE, FALSE_START_TAILMERGE_CAP),
    (FALSE_START_LABEL, FALSE_START_LABEL_CAP),
];

/// The name-disagreement classes (a PDB name matching none of the map's
/// names at the address), each capped.
#[allow(dead_code)]
const NAME_CLASS_CONTAINS: &str =
    "the PDB's name contains the export's (…Stub, …Implementation, K32…, …$thunk$…)";
#[allow(dead_code)]
const NAME_CLASS_OTHER: &str =
    "another name (identical-code folding with an internal name, a renamed implementation)";

/// Names whose PDB name contains the export's (the file has only the
/// export name; with a PDB the symbolizer shows the PDB's).
///
/// measured: 980 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAME_CONTAINS_CAP: usize = 980;

/// Names that disagree otherwise.
///
/// measured: 24 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAME_OTHER_CAP: usize = 24;

/// The aliases the map keeps per reference module, held exactly (fix round
/// 2: every alias must also be a name a table gives that start — cap 0 —
/// and the count says none was added or lost beside that).
///
/// measured: 2433 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const ALIAS_COUNTS: &[(&str, usize)] = &[
    ("ntdll.dll", 589),
    ("kernelbase.dll", 63),
    ("kernel32.dll", 856),
    ("combase.dll", 87),
    ("ucrtbase.dll", 113),
    ("wintrust.dll", 6),
    ("advapi32.dll", 243),
    ("user32.dll", 476),
];

/// Compared names whose **primary** is the PDB's. The rule that picks the
/// primary among several exports (highest ordinal) was **chosen on these
/// same eight DLLs** (module doc of `function_map`): the floor holds the
/// rule against a regression, it is not an independent measurement of
/// how well the rule generalises.
///
/// measured: 8639 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAMES_PRIMARY_AGREE_FLOOR: usize = 8639;

/// Compared names where the PDB's is **among** the map's names.
///
/// measured: 8927 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAMES_ANY_AGREE_FLOOR: usize = 8927;

/// The fewest x64 reference modules the strict run must compare: all of
/// them (fix round 1, M5 — with fewer, the absolute caps pass on a host
/// whose store lacks PDBs).
#[allow(dead_code)]
const MIN_COMPARED: usize = REFERENCE_MODULES.len();

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
mod oracle {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use pdb::FallibleIterator;
    use rdex::function_map::{Evidence, Name};
    use rdex::pe_exception::{PeRuntimeFunction, lookup_runtime_function};
    use rdex::pe_image::PeImage;
    use rdex::pe_seeds::EntryKind;
    use rdex::pointer_tables::jump_tables_in;
    use rdex::{FunctionMap, chain_parent, read_pe_exception_directory};

    /// The PDB `image`'s `RSDS` record names, in the local symbol store —
    /// only one whose GUID and age are the image's.
    pub(super) fn store_pdb(image: &PeImage) -> Result<PathBuf, String> {
        use rdex::pe_debug::{DebugPayload, read_pe_debug_directory};
        let entries = read_pe_debug_directory(image).map_err(|e| format!("{e:#}"))?;
        let info = entries
            .iter()
            .find_map(|e| match &e.payload {
                DebugPayload::CodeView(info) => Some(info.clone()),
                _ => None,
            })
            .ok_or("the image has no RSDS record")?;
        let name = info
            .filename
            .rsplit(['\\', '/'])
            .next()
            .filter(|n| !n.is_empty())
            .ok_or("the RSDS record names no file")?
            .to_string();
        let g = info.guid;
        let word = |at: usize| u32::from_le_bytes([g[at], g[at + 1], g[at + 2], g[at + 3]]);
        let half = |at: usize| u16::from_le_bytes([g[at], g[at + 1]]);
        let key = format!(
            "{:08X}{:04X}{:04X}{}{:X}",
            word(0),
            half(4),
            half(6),
            g[8..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>(),
            info.age
        );
        let root = std::env::var_os("RDEX_SYMBOL_STORE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\Symbols"));
        let path = root.join(&name).join(&key).join(&name);
        if path.is_file() {
            Ok(path)
        } else {
            Err(format!("{} is not in the symbol store", path.display()))
        }
    }

    /// What a PDB says about functions: publics (with their code/function
    /// flags), procedure records with their lengths, and the section
    /// contributions by start.
    pub(super) struct Pdb {
        pub publics: BTreeMap<u32, Vec<(String, bool)>>,
        pub procs: BTreeMap<u32, (u32, String)>,
        pub contributions: BTreeMap<u32, u32>,
    }

    pub(super) fn read_pdb(path: &PathBuf) -> Pdb {
        let mut pdb = pdb::PDB::open(std::fs::File::open(path).unwrap()).unwrap();
        let address_map = pdb.address_map().unwrap();
        let mut publics: BTreeMap<u32, Vec<(String, bool)>> = BTreeMap::new();
        let globals = pdb.global_symbols().unwrap();
        let mut iter = globals.iter();
        while let Some(symbol) = iter.next().unwrap() {
            if let Ok(pdb::SymbolData::Public(data)) = symbol.parse()
                && let Some(rva) = data.offset.to_rva(&address_map)
            {
                publics.entry(rva.0).or_default().push((
                    data.name.to_string().into_owned(),
                    data.code || data.function,
                ));
            }
        }
        let dbi = pdb.debug_information().unwrap();
        let mut modules = dbi.modules().unwrap();
        let mut procs = BTreeMap::new();
        while let Some(module) = modules.next().unwrap() {
            let Some(info) = pdb.module_info(&module).unwrap() else {
                continue;
            };
            let mut symbols = info.symbols().unwrap();
            while let Some(symbol) = symbols.next().unwrap() {
                if let Ok(pdb::SymbolData::Procedure(data)) = symbol.parse()
                    && let Some(rva) = data.offset.to_rva(&address_map)
                {
                    procs
                        .entry(rva.0)
                        .or_insert((data.len, data.name.to_string().into_owned()));
                }
            }
        }
        let mut contributions = BTreeMap::new();
        let mut list = dbi.section_contributions().unwrap();
        while let Some(contribution) = list.next().unwrap() {
            if let Some(rva) = contribution.offset.to_rva(&address_map) {
                contributions.entry(rva.0).or_insert(contribution.size);
            }
        }
        Pdb {
            publics,
            procs,
            contributions,
        }
    }

    impl Pdb {
        /// Every PDB function in `image`'s executable sections: start → the
        /// end the PDB states (a procedure's length, else the contribution
        /// that begins there), `None` when it states none.
        pub(super) fn functions(&self, image: &PeImage) -> BTreeMap<u32, Option<u32>> {
            let mut out = BTreeMap::new();
            for (&rva, (len, _)) in &self.procs {
                if image.is_code_rva(rva) {
                    out.insert(rva, rva.checked_add(*len));
                }
            }
            for (&rva, names) in &self.publics {
                if image.is_code_rva(rva) && names.iter().any(|(_, code)| *code) {
                    out.entry(rva).or_insert_with(|| {
                        self.contributions
                            .get(&rva)
                            .and_then(|size| rva.checked_add(*size))
                    });
                }
            }
            out
        }

        /// Every name the PDB gives `rva`: publics, then the procedure.
        pub(super) fn names_at(&self, rva: u32) -> Vec<&str> {
            let mut names: Vec<&str> = self
                .publics
                .get(&rva)
                .map(|v| v.iter().map(|(n, _)| n.as_str()).collect())
                .unwrap_or_default();
            if let Some((_, name)) = self.procs.get(&rva) {
                names.push(name);
            }
            names
        }
    }

    /// `.pdata` read and joined by this file: every primary's begin → end,
    /// and every fragment's begin → its primary's begin, through the
    /// unwinder's own `chain_parent` (and a `RUNTIME_FUNCTION_INDIRECT`
    /// entry resolved to the entry it names, as `RtlLookupFunctionEntry`
    /// does).
    pub(super) struct Pdata {
        pub table: Vec<PeRuntimeFunction>,
        pub primaries: BTreeMap<u32, u32>,
        pub fragments: BTreeMap<u32, u32>,
    }

    pub(super) fn pdata(image: &PeImage) -> Pdata {
        let table = read_pe_exception_directory(image).unwrap_or_default();
        let memory = image.as_memory();
        let mut primaries = BTreeMap::new();
        let mut fragments = BTreeMap::new();
        for (index, entry) in table.iter().enumerate() {
            let from = if entry.unwind_info & 1 != 0 {
                let target = entry.unwind_info & !1;
                let at = target as usize;
                let bytes: [u8; 12] = image.image()[at..at + 12].try_into().unwrap();
                let named = PeRuntimeFunction::from_bytes(&bytes);
                table
                    .binary_search_by_key(&named.begin, |e| e.begin)
                    .unwrap_or(index)
            } else {
                index
            };
            match chain_parent(&table, &memory, image.base(), from) {
                Ok(parent) => {
                    let primary = parent.unwrap_or(from);
                    if primary == index {
                        primaries.insert(entry.begin, entry.end);
                    } else {
                        fragments.insert(entry.begin, table[primary].begin);
                    }
                }
                Err(_) => {
                    primaries.insert(entry.begin, entry.end);
                }
            }
        }
        Pdata {
            table,
            primaries,
            fragments,
        }
    }

    /// Every start a table names, read here from the same readers the map
    /// uses — the set a missed PDB function is looked up in to tell "no
    /// table names it" from "a table names it and the map lost it".
    pub(super) fn table_starts(image: &PeImage, pdata: &Pdata) -> BTreeSet<u32> {
        use rdex::pe_exports::{PeExportTarget, read_pe_exports};
        use rdex::pe_load_config::{GuardTable, read_guard_table, read_se_handler_table};
        let mut starts: BTreeSet<u32> = pdata.primaries.keys().copied().collect();
        for entry in read_guard_table(image, GuardTable::CfFunction).unwrap_or_default() {
            starts.insert(entry.rva);
        }
        for rva in read_se_handler_table(image).unwrap_or_default() {
            starts.insert(rva);
        }
        for export in read_pe_exports(image).unwrap_or_default() {
            if let PeExportTarget::Address { rva } = export.target
                && image.is_code_rva(rva)
            {
                starts.insert(rva);
            }
        }
        if let Some(entry) = image.entry_point_rva() {
            starts.insert(entry);
        }
        for callback in image.tls_callbacks().unwrap_or_default() {
            if let Some(rva) = callback
                .checked_sub(image.base())
                .and_then(|r| u32::try_from(r).ok())
            {
                starts.insert(rva);
            }
        }
        starts.retain(|&rva| image.is_code_rva(rva) && !pdata.fragments.contains_key(&rva));
        starts
    }

    /// One module's measurement.
    #[derive(Default, Debug)]
    pub(super) struct Measure {
        pub pdb_functions: usize,
        pub at_start: usize,
        pub at_all: usize,
        pub missed_no_table: usize,
        pub missed_at_fragment: usize,
        pub missed_reader_bug: Vec<String>,
        pub extents_both: usize,
        pub extents_exact: usize,
        pub extent_classes: BTreeMap<&'static str, (usize, Vec<String>)>,
        pub join_mismatches: Vec<String>,
        pub named: usize,
        pub named_by: BTreeMap<String, usize>,
        pub names_compared: usize,
        pub names_agree: usize,
        /// Of the compared, how many agree through any of the map's names
        /// at the address (the primary or an alias).
        pub names_any_agree: usize,
        /// Of the agreements, how many only through the mangling (the PDB
        /// spells the same identifier mangled).
        pub names_mangled_agree: usize,
        pub name_classes: BTreeMap<&'static str, (usize, Vec<String>)>,
        pub false_starts: BTreeMap<&'static str, (usize, Vec<String>)>,
        pub unexplained: Vec<String>,
        pub map_functions: usize,
        pub with_extent: usize,
        /// Every alias the map keeps (fix round 2).
        pub aliases: usize,
        /// Names (primary or alias) that no table gives that start, read
        /// here independently.
        pub invalid_names: Vec<String>,
    }

    fn tally(
        map: &mut BTreeMap<&'static str, (usize, Vec<String>)>,
        class: &'static str,
        example: String,
    ) {
        let slot = map.entry(class).or_default();
        slot.0 += 1;
        if slot.1.len() < 6 {
            slot.1.push(example);
        }
    }

    /// The class scope of an MSVC-mangled member name, read off the mangling
    /// itself: `?f@Displaced@ns@@…` and `??_EDiamond@ns@@$4…` (a vtordisp
    /// thunk the demangler does not render) are both `ns::…` members. `None`
    /// for a name that is not a mangled member or uses a back-reference.
    fn msvc_scope(name: &str) -> Option<String> {
        let rest = name.strip_prefix('?')?;
        let rest = if let Some(special) = rest.strip_prefix("?_") {
            special.get(1..)?
        } else if let Some(special) = rest.strip_prefix('?') {
            special.get(1..)?
        } else {
            rest.split_once('@')?.1
        };
        let (scopes, _) = rest.split_once("@@")?;
        let parts: Vec<&str> = scopes.split('@').collect();
        if parts
            .iter()
            .any(|p| p.is_empty() || p.starts_with(|c: char| c.is_ascii_digit() || c == '?'))
        {
            return None;
        }
        Some(parts.into_iter().rev().collect::<Vec<_>>().join("::"))
    }

    /// `name` without an x86 `__stdcall`/`__fastcall` decoration.
    fn undecorated(name: &str) -> &str {
        let name = name
            .strip_prefix('_')
            .or_else(|| name.strip_prefix('@'))
            .unwrap_or(name);
        match name.rsplit_once('@') {
            Some((stem, digits))
                if !stem.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) =>
            {
                stem
            }
            _ => name,
        }
    }

    /// Measure `image`'s map against `pdb`.
    pub(super) fn measure(label: &str, image: &PeImage, map: &FunctionMap, pdb: &Pdb) -> Measure {
        let mut m = Measure::default();
        let reference = pdb.functions(image);
        let pdata = pdata(image);
        let tables = table_starts(image, &pdata);
        let starts: BTreeSet<u32> = map.functions().iter().map(|f| f.start).collect();
        m.pdb_functions = reference.len();
        m.map_functions = map.functions().len();
        m.with_extent = map
            .functions()
            .iter()
            .filter(|f| f.extent.is_some())
            .count();

        // Coverage, and the misses split.
        for &rva in reference.keys() {
            if starts.contains(&rva) {
                m.at_start += 1;
                m.at_all += 1;
                continue;
            }
            if map.function_containing(rva).is_some() {
                m.at_all += 1;
            }
            if pdata.fragments.contains_key(&rva) {
                m.missed_at_fragment += 1;
            } else if tables.contains(&rva) {
                m.missed_reader_bug.push(format!(
                    "{label}: RVA {rva:#x} ({:?}) is named by a table this oracle reads and is not a start in the map",
                    pdb.names_at(rva)
                ));
            } else {
                m.missed_no_table += 1;
            }
        }

        // Fragments joined to the primary this file's own chain reading names.
        for function in map.functions() {
            for fragment in &function.fragments {
                match pdata.fragments.get(&fragment.start) {
                    Some(&primary) if primary == function.start => {}
                    other => m.join_mismatches.push(format!(
                        "{label}: the map joins the fragment at {:#x} to the function at {:#x}; chain_parent says {other:?}",
                        fragment.start, function.start
                    )),
                }
            }
        }
        for (&fragment, &primary) in &pdata.fragments {
            let joined = map
                .function_starting_at(primary)
                .is_some_and(|f| f.fragments.iter().any(|r| r.start == fragment));
            if !joined {
                m.join_mismatches.push(format!(
                    "{label}: chain_parent joins the fragment at {fragment:#x} to {primary:#x}, and the map does not"
                ));
            }
        }

        // Extents, where both know one.
        for function in map.functions() {
            let (Some(extent), Some(Some(pdb_end))) =
                (&function.extent, reference.get(&function.start))
            else {
                continue;
            };
            m.extents_both += 1;
            let names = pdb.names_at(function.start).join(" | ");
            if extent.end == *pdb_end {
                m.extents_exact += 1;
                continue;
            }
            let class = if *pdb_end > extent.end {
                // What lies between the `.pdata` end and the PDB's.
                let gap = extent.end..*pdb_end;
                let mut covered = extent.end;
                let mut fragments: Vec<&std::ops::Range<u32>> = function
                    .fragments
                    .iter()
                    .filter(|f| f.start >= extent.end)
                    .collect();
                fragments.sort_by_key(|f| f.start);
                for fragment in fragments {
                    // Alignment padding between two pieces is the linker's.
                    if fragment.start >= covered && fragment.start - covered < 16 {
                        covered = fragment.end;
                    }
                }
                let other_primary = pdata
                    .primaries
                    .range(gap.clone())
                    .next()
                    .map(|(&begin, _)| begin);
                if covered >= *pdb_end && covered - *pdb_end < 16 {
                    "the PDB counts the chained fragments that follow the primary as the same range"
                } else if function.fragments.iter().any(|f| f.end == *pdb_end) {
                    "the PDB range ends where a joined fragment ends"
                } else if other_primary.is_some() {
                    "the PDB range covers other .pdata functions (one COMDAT or assembler object holding several)"
                } else {
                    "the PDB range runs past .pdata into code no entry covers"
                }
            } else {
                "the PDB range ends inside the .pdata entry"
            };
            tally(
                &mut m.extent_classes,
                class,
                format!(
                    "{label} {names} at {:#x}: .pdata ends {:#x}, the PDB {:#x}",
                    function.start, extent.end, pdb_end
                ),
            );
        }

        // Every name the map gives a start — the primary and each alias —
        // is one a table gives that exact start, checked here by position
        // through this file's own reads (fix round 2: the any-name floor can
        // only rise with wrong aliases, so validity is its own cap of 0).
        let proofs = NameProofs::read(image);
        for function in map.functions() {
            m.aliases += function.aliases.len();
            let names =
                std::iter::once(&function.name).chain(function.aliases.iter().map(|(n, _)| n));
            for name in names {
                if !proofs.proves(image, function.start, name) {
                    m.invalid_names.push(format!(
                        "{label} {:#x}: {name:?} is not a name any table gives this start",
                        function.start
                    ));
                }
            }
            if function.name == Name::Synthetic && !function.aliases.is_empty() {
                m.invalid_names.push(format!(
                    "{label} {:#x}: `sub_` primary with aliases {:?}",
                    function.start, function.aliases
                ));
            }
        }

        // Names: the primary and every alias the map keeps.
        for function in map.functions() {
            if function.name != Name::Synthetic {
                m.named += 1;
                *m.named_by
                    .entry(format!("{:?}", function.source))
                    .or_default() += 1;
            }
            let names = pdb.names_at(function.start);
            if names.is_empty() || function.name == Name::Synthetic {
                continue;
            }
            let ours = map.name_of(function);
            let all_ours = function.names_at(image.base());
            let example = format!("{label} {:#x}: {all_ours:?} vs {names:?}", function.start);
            match &function.name {
                Name::Exported(_) | Name::ImportThunk { .. } => {}
                Name::ExportedOrdinal(_) => {
                    tally(
                        &mut m.name_classes,
                        "not compared: an ordinal-only export (no name in the file to compare)",
                        example,
                    );
                    continue;
                }
                Name::HeaderDerived(_) | Name::TlsCallback { .. } => {
                    tally(
                        &mut m.name_classes,
                        "not compared: named by the header (DllEntryPoint, TlsCallback_n); the PDB's is the CRT's",
                        example,
                    );
                    continue;
                }
                Name::VtableSlot { class, .. } => {
                    m.names_compared += 1;
                    let owner = class
                        .trim_start_matches("class ")
                        .trim_start_matches("struct ")
                        .to_string();
                    let agree = names.iter().any(|n| {
                        let demangled = rdex::demangle::any(n)
                            .map(|d| d.name)
                            .unwrap_or_else(|_| n.to_string());
                        demangled.contains(&format!("{owner}::"))
                            || msvc_scope(n).is_some_and(|scope| scope == owner)
                    });
                    if agree {
                        m.names_agree += 1;
                        m.names_any_agree += 1;
                    } else {
                        tally(
                            &mut m.name_classes,
                            "a vtable slot the PDB names as another class's method",
                            format!("{label} {:#x}: {ours} vs {names:?}", function.start),
                        );
                    }
                    continue;
                }
                _ => continue,
            }
            m.names_compared += 1;
            let plain = |ours: &str| {
                names.iter().any(|n| {
                    *n == ours || undecorated(n) == ours || n.strip_prefix("__imp_") == Some(ours)
                })
            };
            let mangled = |ours: &str| names.iter().any(|n| mangled_identifier(n) == Some(ours));
            if plain(&ours) || mangled(&ours) {
                m.names_agree += 1;
                if !plain(&ours) {
                    m.names_mangled_agree += 1;
                }
            }
            if all_ours.iter().any(|o| plain(o) || mangled(o)) {
                m.names_any_agree += 1;
                continue;
            }
            let class = if names
                .iter()
                .any(|n| all_ours.iter().any(|o| n.contains(o.as_str())))
            {
                NAME_CLASS_CONTAINS
            } else {
                NAME_CLASS_OTHER
            };
            tally(&mut m.name_classes, class, example);
        }

        // False starts. The funclets the scope tables and FuncInfos state,
        // read here through the same readers — a start is a funclet only
        // where one of them puts it (fix round 1, I6: the class keyed on
        // the evidence kind, so a start one byte off a funclet passed).
        let funclets: BTreeSet<u32> = {
            use rdex::pe_exception::HandlerNames;
            let imports = rdex::read_pe_imports(image).unwrap_or_default();
            let exports = rdex::read_pe_exports(image).unwrap_or_default();
            let names = HandlerNames::new(image, &imports, &exports);
            let resolve = |va: u64| names.resolve(va);
            let mut set = BTreeSet::new();
            for seeds in [
                rdex::pe_seeds::scope_seeds(image, &resolve),
                rdex::pe_seeds::cxx_seeds(image, &resolve),
            ] {
                for seed in seeds.map(|(s, _)| s).unwrap_or_default() {
                    if let Some(rva) = seed
                        .va
                        .checked_sub(image.base())
                        .and_then(|r| u32::try_from(r).ok())
                    {
                        set.insert(rva);
                    }
                }
            }
            set
        };
        let pdb_starts: Vec<(u32, u32)> = reference
            .iter()
            .filter_map(|(&start, &end)| end.map(|end| (start, end)))
            .collect();
        let inside_pdb = |rva: u32| {
            let at = pdb_starts.partition_point(|&(s, _)| s <= rva);
            at.checked_sub(1)
                .map(|i| pdb_starts[i])
                .filter(|&(s, e)| s < rva && rva < e)
        };
        for function in map.functions() {
            let start = function.start;
            if reference.contains_key(&start) {
                continue;
            }
            let has = |f: &dyn Fn(&Evidence) -> bool| function.evidence.iter().any(f);
            let example = format!(
                "{label} {:#x} {} ({:?})",
                start,
                map.name_of(function),
                function
                    .evidence
                    .iter()
                    .map(|e| format!("{e:?}"))
                    .collect::<Vec<_>>()
            );
            let class = if funclets.contains(&start) {
                // Proven by position: the funclet address the scope table or
                // the FuncInfo states, read here — not the evidence kind.
                Some(FALSE_START_FUNCLET)
            } else if pdb.publics.contains_key(&start)
                && pdata.primaries.contains_key(&start)
                && inside_pdb(start).is_none()
            {
                Some(FALSE_START_TAILMERGE)
            } else if pdb.publics.contains_key(&start)
                && !pdata.primaries.contains_key(&start)
                && has(&|e| matches!(e, Evidence::Seed(EntryKind::Export { .. })))
            {
                Some(FALSE_START_LABEL)
            } else if has(&|e| matches!(e, Evidence::ImportThunk { .. }))
                && pdb.publics.contains_key(&start)
            {
                Some(FALSE_START_THUNK)
            } else if let Some((pdb_start, _)) = inside_pdb(start) {
                let entry = lookup_runtime_function(&pdata.table, pdb_start);
                let va = image.base() + u64::from(start);
                let jump_target = entry.is_some_and(|entry| {
                    jump_tables_in(image, entry)
                        .map(|tables| tables.iter().any(|t| t.slots.contains(&va)))
                        .unwrap_or(false)
                });
                if jump_target {
                    Some(FALSE_START_JUMP_BLOCK)
                } else if pdata.primaries.contains_key(&start) {
                    Some(FALSE_START_SEPARATED)
                } else {
                    None
                }
            } else {
                None
            };
            match class {
                Some(class) => tally(&mut m.false_starts, class, example),
                None => m.unexplained.push(example),
            }
        }
        m
    }

    /// The map of `image` with the PDB withheld: the file's own tables and
    /// type recovery with no symbols.
    pub(super) fn map_without_pdb(image: &PeImage) -> FunctionMap {
        let map = FunctionMap::of_with_type_recovery(image);
        for refused in map.diagnostics().by_code("PE0091") {
            eprintln!("  map: {refused}");
        }
        map
    }

    /// What the tables say about names, read here independently of the map.
    pub(super) struct NameProofs {
        exports: std::collections::HashMap<u32, Vec<(Option<String>, u16)>>,
        imports_by_slot: std::collections::HashMap<u32, (String, rdex::pe_imports::ImportName)>,
        tls: Vec<u64>,
        vtable_slots: std::collections::HashSet<(String, u16, u64)>,
    }

    impl NameProofs {
        pub(super) fn read(image: &PeImage) -> Self {
            let mut exports: std::collections::HashMap<u32, Vec<(Option<String>, u16)>> =
                std::collections::HashMap::new();
            for export in rdex::read_pe_exports(image).unwrap_or_default() {
                if let rdex::pe_exports::PeExportTarget::Address { rva } = export.target {
                    exports
                        .entry(rva)
                        .or_default()
                        .push((export.name.clone(), export.ordinal));
                }
            }
            let imports_by_slot = rdex::read_pe_imports(image)
                .unwrap_or_default()
                .into_iter()
                .map(|i| (i.iat_rva, (i.library, i.name)))
                .collect();
            let mut vtable_slots = std::collections::HashSet::new();
            if let Ok(types) = rdex::recover_types(image, None) {
                for vtable in &types.vtables {
                    let Some(class) = vtable.class.and_then(|id| types.try_class(id)) else {
                        continue;
                    };
                    for (index, slot) in vtable.slots.iter().enumerate() {
                        if let Ok(index) = u16::try_from(index) {
                            vtable_slots.insert((class.name.clone(), index, slot.va));
                        }
                    }
                }
            }
            NameProofs {
                exports,
                imports_by_slot,
                tls: image.tls_callbacks().unwrap_or_default(),
                vtable_slots,
            }
        }

        /// Whether a table gives `start` the name `name`, by position.
        pub(super) fn proves(&self, image: &PeImage, start: u32, name: &Name) -> bool {
            let va = image.base() + u64::from(start);
            match name {
                Name::Exported(exported) => self
                    .exports
                    .get(&start)
                    .is_some_and(|list| list.iter().any(|(n, _)| n.as_deref() == Some(exported))),
                Name::ExportedOrdinal(ordinal) => self
                    .exports
                    .get(&start)
                    .is_some_and(|list| list.iter().any(|(n, o)| n.is_none() && o == ordinal)),
                Name::HeaderDerived(_) => image.entry_point_rva() == Some(start),
                Name::TlsCallback { index } => self.tls.get(*index as usize) == Some(&va),
                Name::ImportThunk { library, name } => {
                    thunk_slot_here(image, start).is_some_and(|slot| {
                        self.imports_by_slot.get(&slot) == Some(&(library.clone(), name.clone()))
                    })
                }
                Name::VtableSlot { class, slot, .. } => {
                    self.vtable_slots.contains(&(class.clone(), *slot, va))
                }
                Name::Synthetic => true,
                _ => false,
            }
        }
    }

    /// `jmp [rip+disp32]` (x64, an optional REX prefix) or `jmp [abs32]`
    /// (x86) at `start`: the slot's RVA — decoded here, not by the map.
    fn thunk_slot_here(image: &PeImage, start: u32) -> Option<u32> {
        let bytes = image.image();
        let mut at = start as usize;
        if image.is_64_bit() && bytes.get(at).is_some_and(|b| (0x48..=0x4f).contains(b)) {
            at += 1;
        }
        let op = bytes.get(at..at + 6)?;
        if op[..2] != [0xFF, 0x25] {
            return None;
        }
        let disp = i32::from_le_bytes([op[2], op[3], op[4], op[5]]);
        if image.is_64_bit() {
            u32::try_from(i64::try_from(at + 6).ok()? + i64::from(disp)).ok()
        } else {
            u32::try_from(u64::from(disp as u32).checked_sub(image.base())?).ok()
        }
    }

    /// The identifier an MSVC-mangled name spells: `?Name@@YA…` is `Name`
    /// (a free function or a global; a special `??` name is `None`).
    fn mangled_identifier(name: &str) -> Option<&str> {
        let rest = name.strip_prefix('?')?;
        if rest.starts_with('?') {
            return None;
        }
        let (identifier, tail) = rest.split_once('@')?;
        tail.starts_with('@').then_some(identifier)
    }
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn the_map_is_measured_against_the_pdbs_it_does_not_need() {
    use oracle::*;
    if !host_can_run_the_oracle() {
        return;
    }
    let mut total = Measure::default();
    let mut compared = 0usize;
    let mut compared_names: Vec<String> = Vec::new();
    let mut alias_counts: Vec<(String, usize)> = Vec::new();
    for path in REFERENCE_MODULES {
        let Ok(bytes) = std::fs::read(path) else {
            skip(&format!("{path} is not on this host"));
            continue;
        };
        let image = rdex::PeImage::load(&bytes).unwrap();
        let pdb_path = match store_pdb(&image) {
            Ok(pdb) => pdb,
            Err(why) => {
                skip(&format!("{path} is not compared: {why}"));
                continue;
            }
        };
        let started = std::time::Instant::now();
        let map = map_without_pdb(&image);
        let built = started.elapsed();
        let pdb = read_pdb(&pdb_path);
        let label = path.rsplit('\\').next().unwrap_or(path);
        let m = measure(label, &image, &map, &pdb);
        compared += 1;
        eprintln!(
            "{label}: map {} functions ({} with an extent) in {built:?}; PDB {} functions; at start {} ({:.1}%), at all {} ({:.1}%); missed: no table {}, at a fragment {}, reader bug {}; extents exact {}/{} ({:.1}%); named {} {:?}; names agree {}/{}; false starts {:?}; unexplained {}",
            m.map_functions,
            m.with_extent,
            m.pdb_functions,
            m.at_start,
            100.0 * m.at_start as f64 / m.pdb_functions.max(1) as f64,
            m.at_all,
            100.0 * m.at_all as f64 / m.pdb_functions.max(1) as f64,
            m.missed_no_table,
            m.missed_at_fragment,
            m.missed_reader_bug.len(),
            m.extents_exact,
            m.extents_both,
            100.0 * m.extents_exact as f64 / m.extents_both.max(1) as f64,
            m.named,
            m.named_by,
            m.names_agree,
            m.names_compared,
            m.false_starts
                .iter()
                .map(|(k, v)| (k, v.0))
                .collect::<Vec<_>>(),
            m.unexplained.len()
        );
        for (class, (count, examples)) in &m.extent_classes {
            eprintln!("  extent: {class}: {count}");
            for e in examples {
                eprintln!("    {e}");
            }
        }
        for (class, (count, examples)) in &m.name_classes {
            eprintln!("  name: {class}: {count}");
            for e in examples {
                eprintln!("    {e}");
            }
        }
        for (class, (count, examples)) in &m.false_starts {
            eprintln!("  false start: {class}: {count}");
            for e in examples {
                eprintln!("    {e}");
            }
        }
        for e in m.unexplained.iter().take(20) {
            eprintln!("  UNEXPLAINED {e}");
        }
        for e in m.missed_reader_bug.iter().take(20) {
            eprintln!("  READER BUG {e}");
        }
        for e in m.join_mismatches.iter().take(20) {
            eprintln!("  JOIN {e}");
        }
        total.pdb_functions += m.pdb_functions;
        total.at_start += m.at_start;
        total.at_all += m.at_all;
        total.missed_no_table += m.missed_no_table;
        total.missed_at_fragment += m.missed_at_fragment;
        total.missed_reader_bug.extend(m.missed_reader_bug);
        total.extents_both += m.extents_both;
        total.extents_exact += m.extents_exact;
        total.join_mismatches.extend(m.join_mismatches);
        total.named += m.named;
        total.map_functions += m.map_functions;
        total.names_compared += m.names_compared;
        total.names_agree += m.names_agree;
        total.names_any_agree += m.names_any_agree;
        total.names_mangled_agree += m.names_mangled_agree;
        for (class, (count, examples)) in m.name_classes {
            let slot = total.name_classes.entry(class).or_default();
            slot.0 += count;
            slot.1.extend(examples);
        }
        for (class, (count, examples)) in m.false_starts {
            let slot = total.false_starts.entry(class).or_default();
            slot.0 += count;
            slot.1.extend(examples);
        }
        total.unexplained.extend(m.unexplained);
        total.invalid_names.extend(m.invalid_names);
        total.aliases += m.aliases;
        alias_counts.push((label.to_string(), m.aliases));
        compared_names.push(label.to_string());
    }
    eprintln!(
        "TOTAL over {compared} DLLs: PDB {} functions; at start {} ({} per mille), at all {} ({} per mille); missed no table {}, at a fragment {}, reader bug {}; extents exact {}/{} ({} per mille); named {}/{}; names agree {}/{}; unexplained false starts {}; join mismatches {}",
        total.pdb_functions,
        total.at_start,
        1000 * total.at_start / total.pdb_functions.max(1),
        total.at_all,
        1000 * total.at_all / total.pdb_functions.max(1),
        total.missed_no_table,
        total.missed_at_fragment,
        total.missed_reader_bug.len(),
        total.extents_exact,
        total.extents_both,
        1000 * total.extents_exact / total.extents_both.max(1),
        total.named,
        total.map_functions,
        total.names_agree,
        total.names_compared,
        total.unexplained.len(),
        total.join_mismatches.len()
    );
    eprintln!(
        "TOTAL names: {} compared; the primary agrees {} ({} per mille), any of the map's names agrees {} ({} per mille), {} of them only through the PDB's mangling; disagreements by class {:?}; compared on {compared_names:?}",
        total.names_compared,
        total.names_agree,
        1000 * total.names_agree / total.names_compared.max(1),
        total.names_any_agree,
        1000 * total.names_any_agree / total.names_compared.max(1),
        total.names_mangled_agree,
        total
            .name_classes
            .iter()
            .map(|(k, v)| (k, v.0))
            .collect::<Vec<_>>()
    );
    eprintln!(
        "TOTAL aliases {} by module {alias_counts:?}; names no table gives their start: {}",
        total.aliases,
        total.invalid_names.len()
    );
    eprintln!(
        "TOTAL false starts by class: {:?}",
        total
            .false_starts
            .iter()
            .map(|(k, v)| (k, v.0))
            .collect::<Vec<_>>()
    );
    if compared < MIN_COMPARED {
        skip(&format!(
            "only {compared} of the x64 reference modules have their PDB in the symbol store (MIN_COMPARED is {MIN_COMPARED})"
        ));
        return;
    }
    let at_start = 1000 * total.at_start / total.pdb_functions.max(1);
    let exact = 1000 * total.extents_exact / total.extents_both.max(1);
    let mut red = Vec::new();
    if at_start < COVERAGE_AT_START_FLOOR {
        red.push(format!("coverage at the right start is {at_start} per mille, below COVERAGE_AT_START_FLOOR ({COVERAGE_AT_START_FLOOR})"));
    }
    if exact < EXACT_EXTENT_FLOOR {
        red.push(format!(
            "exact extents are {exact} per mille, below EXACT_EXTENT_FLOOR ({EXACT_EXTENT_FLOOR})"
        ));
    }
    if total.missed_no_table > MISSED_NO_TABLE_CAP {
        red.push(format!("{} PDB functions no table names were missed, above MISSED_NO_TABLE_CAP ({MISSED_NO_TABLE_CAP})", total.missed_no_table));
    }
    if total.missed_reader_bug.len() > MISSED_READER_BUG_CAP {
        red.push(format!("{} PDB functions a table names are not starts in the map (MISSED_READER_BUG_CAP {MISSED_READER_BUG_CAP}): {:?}", total.missed_reader_bug.len(), &total.missed_reader_bug[..total.missed_reader_bug.len().min(5)]));
    }
    if total.unexplained.len() > UNEXPLAINED_FALSE_START_CAP {
        red.push(format!("{} false starts are unexplained (UNEXPLAINED_FALSE_START_CAP {UNEXPLAINED_FALSE_START_CAP}): {:?}", total.unexplained.len(), &total.unexplained[..total.unexplained.len().min(5)]));
    }
    if total.join_mismatches.len() > JOIN_MISMATCH_CAP {
        red.push(format!("{} fragments are joined otherwise than chain_parent joins them (JOIN_MISMATCH_CAP {JOIN_MISMATCH_CAP}): {:?}", total.join_mismatches.len(), &total.join_mismatches[..total.join_mismatches.len().min(5)]));
    }
    for (class, (count, examples)) in &total.false_starts {
        let cap = FALSE_START_CAPS
            .iter()
            .find(|(c, _)| c == class)
            .map_or(0, |(_, cap)| *cap);
        if *count > cap {
            red.push(format!(
                "{count} false starts of the class \"{class}\", above its cap {cap}: {:?}",
                &examples[..examples.len().min(5)]
            ));
        }
    }
    for (class, cap) in [
        (NAME_CLASS_CONTAINS, NAME_CONTAINS_CAP),
        (NAME_CLASS_OTHER, NAME_OTHER_CAP),
        (
            "a vtable slot the PDB names as another class's method",
            0usize,
        ),
    ] {
        let count = total.name_classes.get(class).map_or(0, |(count, _)| *count);
        if count > cap {
            red.push(format!(
                "{count} names of the class \"{class}\" disagree with the PDB, above the cap {cap}: {:?}",
                total.name_classes[class].1.iter().take(5).collect::<Vec<_>>()
            ));
        }
    }
    if !total.invalid_names.is_empty() {
        red.push(format!(
            "{} names the map gives a start that no table gives it (cap 0): {:?}",
            total.invalid_names.len(),
            &total.invalid_names[..total.invalid_names.len().min(5)]
        ));
    }
    for (module, expected) in ALIAS_COUNTS {
        let measured = alias_counts
            .iter()
            .find(|(label, _)| label == module)
            .map(|(_, count)| *count);
        if measured != Some(*expected) {
            red.push(format!(
                "{module}: {measured:?} aliases, the measurement is {expected} — a name gained or lost; re-measure only with the reason"
            ));
        }
    }
    if total.names_agree < NAMES_PRIMARY_AGREE_FLOOR {
        red.push(format!(
            "the primary name agrees with the PDB {} times, below NAMES_PRIMARY_AGREE_FLOOR ({NAMES_PRIMARY_AGREE_FLOOR})",
            total.names_agree
        ));
    }
    if total.names_any_agree < NAMES_ANY_AGREE_FLOOR {
        red.push(format!(
            "some name of the map's agrees with the PDB {} times, below NAMES_ANY_AGREE_FLOOR ({NAMES_ANY_AGREE_FLOOR})",
            total.names_any_agree
        ));
    }
    assert!(red.is_empty(), "{}", red.join("\n"));
}

// ===========================================================================
// The x86 leg: coverage, and no extent anywhere
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn the_x86_map_is_measured_against_the_pdb_and_states_no_extent() {
    use oracle::*;
    if !host_can_run_the_oracle() {
        return;
    }
    let (mut compared, mut pdb_functions, mut at_start, mut unexplained) = (0usize, 0, 0, 0);
    for path in WOW64_MODULES {
        let Ok(bytes) = std::fs::read(path) else {
            eprintln!("not compared: {path} is not on this host");
            continue;
        };
        let image = rdex::PeImage::load(&bytes).unwrap();
        assert!(!image.is_64_bit(), "{path} is a PE32 image");
        let map = map_without_pdb(&image);
        // Step 3 on a real 32-bit sample, PDB or not: no `.pdata`, so no
        // extent is measured and none is stated.
        assert!(
            map.functions()
                .iter()
                .all(|f| f.extent.is_none() && f.fragments.is_empty()),
            "{path}: a PE32 image has no .pdata, and the map states an extent for {:?}",
            map.functions().iter().find(|f| f.extent.is_some())
        );
        let pdb_path = match store_pdb(&image) {
            Ok(pdb) => pdb,
            Err(why) => {
                eprintln!(
                    "{path}: {} functions, none with an extent; not compared: {why}",
                    map.functions().len()
                );
                continue;
            }
        };
        let pdb = read_pdb(&pdb_path);
        let label = path.rsplit('\\').next().unwrap_or(path);
        let m = measure(&format!("wow64 {label}"), &image, &map, &pdb);
        compared += 1;
        pdb_functions += m.pdb_functions;
        at_start += m.at_start;
        unexplained += m.unexplained.len();
        eprintln!(
            "wow64 {label}: map {} functions (0 with an extent); PDB {} functions; at start {} ({:.1}%); missed: no table {}, reader bug {}; named {} {:?}; names agree {}/{}; false starts {:?}; unexplained {}",
            m.map_functions,
            m.pdb_functions,
            m.at_start,
            100.0 * m.at_start as f64 / m.pdb_functions.max(1) as f64,
            m.missed_no_table,
            m.missed_reader_bug.len(),
            m.named,
            m.named_by,
            m.names_agree,
            m.names_compared,
            m.false_starts
                .iter()
                .map(|(k, v)| (k, v.0))
                .collect::<Vec<_>>(),
            m.unexplained.len()
        );
        for e in m.unexplained.iter().chain(&m.missed_reader_bug) {
            eprintln!("  {e}");
        }
        assert!(
            m.missed_reader_bug.is_empty(),
            "wow64 {label}: {} PDB functions a table names are not starts in the map",
            m.missed_reader_bug.len()
        );
    }
    if compared == 0 {
        skip("no SysWOW64 reference module has its PDB in the symbol store");
        return;
    }
    let per_mille = 1000 * at_start / pdb_functions.max(1);
    eprintln!(
        "x86 TOTAL over {compared} DLLs: PDB {pdb_functions} functions, {at_start} at the right start ({per_mille} per mille) from SafeSEH, Guard CF, exports and the header alone; unexplained false starts {unexplained}"
    );
    assert!(
        per_mille >= X86_COVERAGE_AT_START_FLOOR,
        "x86 coverage at the right start is {per_mille} per mille, below X86_COVERAGE_AT_START_FLOOR ({X86_COVERAGE_AT_START_FLOOR})"
    );
    assert!(
        unexplained.saturating_sub(UNEXPLAINED_FALSE_START_CAP) == 0,
        "x86: {unexplained} false starts are unexplained"
    );
}

// ===========================================================================
// Step 5c: data symbols where they sit
// ===========================================================================

/// Every RTTI data symbol the map names (`??_7` vtables, `??_R0`..`??_R4`)
/// is held to the PDB's public of that exact name at that exact address —
/// the vtable at its **address point**, the first slot, where the linker's
/// `??_7` symbol is (not at the locator word before it).
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn rtti_data_symbols_sit_where_the_pdb_puts_them() {
    use oracle::*;
    use rdex::function_map::DataKind;
    if !host_can_run_the_oracle() {
        return;
    }
    let (mut held, mut vtables, mut slot_names) = (0usize, 0usize, 0usize);
    let mut wrong = Vec::new();
    let mut slot_disagreements: Vec<String> = Vec::new();
    // The compiled fixtures (full PDBs: every `??_7` and `??_R*` is a
    // public), then the System32 modules (public PDBs: the external ones).
    let mut subjects: Vec<(String, rdex::PeImage, std::path::PathBuf)> = Vec::new();
    for (target, label) in [
        (cxx_fixture::Target::MSVC_X64, "hierarchy.dll x64"),
        (cxx_fixture::Target::MSVC_X86, "hierarchy.dll x86"),
    ] {
        match cxx_fixture::build("hierarchy.cpp", target) {
            Ok(built) => {
                let image = rdex::PeImage::load(&built.bytes()).unwrap();
                let pdb = built.pdb.clone().expect("cl.exe writes a PDB");
                subjects.push((label.to_string(), image, pdb));
            }
            Err(why) => why.require(REQUIRE_FUNCTION_MAP_ORACLE),
        }
    }
    for path in REFERENCE_MODULES {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let image = rdex::PeImage::load(&bytes).unwrap();
        let Ok(pdb_path) = store_pdb(&image) else {
            continue;
        };
        subjects.push((path.to_string(), image, pdb_path));
    }
    for (path, image, pdb_path) in &subjects {
        let image = image.clone();
        let map = map_without_pdb(&image);
        let pdb = read_pdb(pdb_path);
        let by_name: std::collections::HashMap<&str, u32> = pdb
            .publics
            .iter()
            .flat_map(|(rva, names)| names.iter().map(move |(n, _)| (n.as_str(), *rva)))
            .collect();
        let (mut module_held, mut module_vtables) = (0usize, 0usize);
        for symbol in map.data() {
            if !matches!(symbol.kind, DataKind::VTable | DataKind::Rtti) {
                continue;
            }
            // Compared only where the PDB names the object at all: a public
            // PDB keeps the symbols of external objects.
            let Some(&rva) = by_name.get(symbol.name.as_str()) else {
                continue;
            };
            if symbol.kind == DataKind::VTable {
                module_vtables += 1;
            }
            if rva == symbol.start {
                module_held += 1;
            } else {
                wrong.push(format!(
                    "{path}: {} is at RVA {:#x} in the map and at {rva:#x} in the PDB",
                    symbol.name, symbol.start
                ));
            }
        }
        eprintln!(
            "{path}: {module_held} RTTI data symbols at the PDB's address, {module_vtables} of them vtables"
        );
        if path.starts_with("hierarchy") {
            // The full PDB also names every method: the vtable-slot names
            // the map derived, held to it.
            let m = measure(path, &image, &map, &pdb);
            let slot_named = map
                .functions()
                .iter()
                .filter(|f| matches!(f.name, rdex::function_map::Name::VtableSlot { .. }))
                .count();
            slot_names += slot_named;
            slot_disagreements.extend(
                m.name_classes
                    .iter()
                    .filter(|(class, _)| class.starts_with("a vtable slot"))
                    .flat_map(|(_, (_, examples))| examples.clone()),
            );
            eprintln!(
                "{path}: named {} {:?}; names agree {}/{}",
                m.named, m.named_by, m.names_agree, m.names_compared
            );
            for (class, (count, examples)) in &m.name_classes {
                eprintln!("  name: {class}: {count}");
                for e in examples {
                    eprintln!("    {e}");
                }
            }
        }
        held += module_held;
        vtables += module_vtables;
    }
    for line in wrong.iter().take(20) {
        eprintln!("  {line}");
    }
    assert!(
        wrong.is_empty(),
        "{} RTTI data symbols are not where the PDB puts the same name",
        wrong.len()
    );
    eprintln!(
        "TOTAL: {held} RTTI data symbols at the PDB's address, {vtables} of them vtables; {slot_names} functions named after a vtable slot on the compiled fixtures, {} of them disagreeing with the PDB",
        slot_disagreements.len()
    );
    assert!(
        vtables >= VTABLE_DATA_SYMBOLS_FLOOR,
        "only {vtables} vtables were held to the PDB, below VTABLE_DATA_SYMBOLS_FLOOR ({VTABLE_DATA_SYMBOLS_FLOOR}); {held} RTTI objects in all"
    );
    assert!(
        held >= RTTI_DATA_SYMBOLS_FLOOR,
        "only {held} RTTI data symbols were held to the PDB, below RTTI_DATA_SYMBOLS_FLOOR ({RTTI_DATA_SYMBOLS_FLOOR})"
    );
    assert!(
        slot_disagreements.is_empty(),
        "vtable-slot names the full PDB scopes to another class: {slot_disagreements:#?}"
    );
    if !subjects
        .iter()
        .any(|(label, _, _)| label.starts_with("hierarchy"))
    {
        return;
    }
    assert!(
        slot_names >= VTABLE_SLOT_NAMES_FLOOR,
        "only {slot_names} functions were named after a vtable slot on the compiled fixtures, below VTABLE_SLOT_NAMES_FLOOR ({VTABLE_SLOT_NAMES_FLOOR})"
    );
}

/// A function as the equivalence leg compares it: start, extent,
/// fragments, name, source.
#[allow(dead_code)]
type FunctionKey = (
    u32,
    Option<std::ops::Range<u32>>,
    Vec<std::ops::Range<u32>>,
    String,
    String,
);

// ===========================================================================
// The module out of memory is the module out of the file
// ===========================================================================

/// The map of this process's own loaded copy of a
/// module (copied page by page to another base, as a dump would hold it,
/// then read back through `PeImage::from_mapped_memory_moved`, which is
/// told the base the bytes were relocated for — fix round 1, I3) equals
/// `FunctionMap::of` over the file on disk loaded at that base: the same
/// starts, extents, fragments, names and sources — so the symbolizer's
/// answers for a dump's module are the file's.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn a_module_read_out_of_memory_maps_as_its_file_does() {
    use remu64::Permission;
    use remu64::memory::{MemoryTrait as _, OwnedMemory};
    if !host_can_run_the_oracle() {
        return;
    }
    #[allow(non_snake_case)]
    mod win32 {
        #[repr(C)]
        #[derive(Default)]
        pub struct MemoryBasicInformation {
            pub base_address: u64,
            pub allocation_base: u64,
            pub allocation_protect: u32,
            pub partition_id: u16,
            pub _pad: u16,
            pub region_size: usize,
            pub state: u32,
            pub protect: u32,
            pub kind: u32,
            pub _pad2: u32,
        }
        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
            pub fn VirtualQuery(
                address: *const u8,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
        }
    }
    const GUEST_BASE: u64 = 0x0000_0003_0000_0000;
    let mut compared = 0usize;
    for name in ["kernel32.dll", "ntdll.dll", "combase.dll"] {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: a NUL-terminated name; a module handle needs no release.
        let host_base = unsafe { win32::LoadLibraryW(wide.as_ptr()) } as u64;
        assert_ne!(host_base, 0, "this host cannot load {name}");
        let file = std::fs::read(format!("C:\\Windows\\System32\\{name}")).unwrap();
        let from_file = rdex::PeImage::load_at(&file, GUEST_BASE).unwrap();
        let size = from_file.size_of_image();
        let mut memory = OwnedMemory::new();
        let mut address = host_base;
        while address < host_base + size {
            let mut info = win32::MemoryBasicInformation::default();
            // SAFETY: `VirtualQuery` reads page tables, never the address.
            let written = unsafe {
                win32::VirtualQuery(
                    address as *const u8,
                    &mut info,
                    core::mem::size_of::<win32::MemoryBasicInformation>(),
                )
            };
            assert!(written > 0, "VirtualQuery refused {address:#x}");
            let end = (address + info.region_size as u64).min(host_base + size);
            if info.state == 0x1000 && info.protect & 0x101 == 0 {
                // SAFETY: committed, readable, and inside the region.
                let bytes = unsafe {
                    core::slice::from_raw_parts(address as *const u8, (end - address) as usize)
                };
                let guest = GUEST_BASE + (address - host_base);
                memory
                    .map(
                        guest,
                        bytes.len().next_multiple_of(0x1000),
                        Permission::READ,
                    )
                    .unwrap();
                memory.write_code(guest, bytes).unwrap();
            }
            address = end;
        }
        let moved =
            rdex::PeImage::from_mapped_memory_moved(&memory, GUEST_BASE, host_base).unwrap();
        let mapped = rdex::FunctionMap::of(&moved, None);
        let filed = rdex::FunctionMap::of(&from_file, None);
        let key = |map: &rdex::FunctionMap| -> Vec<FunctionKey> {
            map.functions()
                .iter()
                .map(|f| {
                    (
                        f.start,
                        f.extent.clone(),
                        f.fragments.clone(),
                        map.name_of(f),
                        format!("{:?}", f.source),
                    )
                })
                .collect()
        };
        let (a, b) = (key(&mapped), key(&filed));
        let first_difference = a.iter().zip(&b).find(|(x, y)| x != y);
        assert!(
            a.len() == b.len() && first_difference.is_none(),
            "{name}: the map of the module read out of memory has {} functions and the file's {}; first difference {first_difference:?}",
            a.len(),
            b.len()
        );
        eprintln!(
            "{name}: {} functions, identical from this process's loaded copy and from the file",
            a.len()
        );
        compared += 1;
    }
    assert_eq!(compared, 3);
}

// ===========================================================================
// The owner's case: a packed sample with no exports and no PDB
// ===========================================================================

/// `clmods.dll` (`RDEX_PE_CORPUS`): x86, no exports, no PDB, `.text` virtual
/// only (the protector fills it). Its entry point resolves to a name with the
/// source that gave it, through the symbolizer over the loaded process — the
/// owner's case in one line. PE32, so no function has an extent (Step 3);
/// the brief's "every `.pdata` function with an extent" is empty here by the
/// format, which the test says rather than skips.
#[test]
fn clmods_resolves_its_entry_point_to_a_name_without_a_pdb() {
    use rdex::pe_symbolizer::PeSymbolizer;
    use rdex::process_trait::ProcessTrait;
    use rdex::symbolizer::{SymbolSource, Symbolizer};
    let Ok(value) = std::env::var("RDEX_PE_CORPUS") else {
        eprintln!("skipping the corpus leg: RDEX_PE_CORPUS is not set");
        return;
    };
    let Some(path) = value
        .split(';')
        .map(|d| std::path::Path::new(d.trim()).join("clmods.dll"))
        .find(|p| p.is_file())
    else {
        skip(&format!("no clmods.dll under RDEX_PE_CORPUS ({value})"));
        return;
    };
    let bytes = std::fs::read(&path).unwrap();
    let image = rdex::PeImage::load(&bytes).unwrap();
    let map = rdex::FunctionMap::of(&image, None);
    let entry = image
        .entry_point_rva()
        .expect("clmods.dll has an entry point");
    let function = map
        .function_starting_at(entry)
        .expect("the entry point is a function start");
    assert_eq!(map.name_of(function), "DllEntryPoint");
    assert!(map.functions().iter().all(|f| f.extent.is_none()));
    assert!(
        read_exception_directory_is_empty(&image),
        "clmods.dll is PE32: no .pdata"
    );

    let process = rdex::PeProcess::open(&path).unwrap();
    let base = process.base();
    let memory = process.create_memory().unwrap();
    let mut symbolizer = PeSymbolizer::new(process);
    let resolved = symbolizer
        .resolve_address(&*memory, base + u64::from(entry))
        .map(|r| (r.symbol.name.clone(), r.offset, r.symbol.source));
    eprintln!(
        "clmods.dll: {} functions from its own tables ({}), none with an extent (PE32); entry point RVA {entry:#x} resolves to {resolved:?}",
        map.functions().len(),
        map.diagnostics().by_code("PE0093")[0]
    );
    assert_eq!(
        resolved,
        Some((
            Some("DllEntryPoint".to_string()),
            0,
            SymbolSource::Image(rdex::NameSource::EntryPoint)
        ))
    );
}

fn read_exception_directory_is_empty(image: &rdex::PeImage) -> bool {
    rdex::read_pe_exception_directory(image)
        .map(|t| t.is_empty())
        .unwrap_or(false)
}

// ===========================================================================
// Fix round 1, I3: a module the loader relocated in user mode
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
#[allow(non_snake_case)]
mod host {
    #[repr(C)]
    #[derive(Default)]
    pub struct MemoryBasicInformation {
        pub base_address: u64,
        pub allocation_base: u64,
        pub allocation_protect: u32,
        pub partition_id: u16,
        pub _pad: u16,
        pub region_size: usize,
        pub state: u32,
        pub protect: u32,
        pub kind: u32,
        pub _pad2: u32,
    }
    unsafe extern "system" {
        pub fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
        pub fn LoadLibraryExW(
            name: *const u16,
            file: *mut core::ffi::c_void,
            flags: u32,
        ) -> *mut core::ffi::c_void;
        pub fn FreeLibrary(module: *mut core::ffi::c_void) -> i32;
        pub fn GetLastError() -> u32;
        pub fn VirtualQuery(
            address: *const u8,
            info: *mut MemoryBasicInformation,
            len: usize,
        ) -> usize;
    }

    pub fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// Every committed, readable page of `[base, base + size)` of this
    /// process, copied into an `OwnedMemory` at `at`.
    pub fn copy_pages(base: u64, size: u64, at: u64) -> remu64::memory::OwnedMemory {
        use remu64::Permission;
        use remu64::memory::MemoryTrait as _;
        let mut memory = remu64::memory::OwnedMemory::new();
        let mut address = base;
        while address < base + size {
            let mut info = MemoryBasicInformation::default();
            // SAFETY: `VirtualQuery` reads page tables, never the address.
            let written = unsafe {
                VirtualQuery(
                    address as *const u8,
                    &mut info,
                    core::mem::size_of::<MemoryBasicInformation>(),
                )
            };
            assert!(written > 0, "VirtualQuery refused {address:#x}");
            let end = (address + info.region_size as u64).min(base + size);
            if info.state == 0x1000 && info.protect & 0x101 == 0 {
                // SAFETY: committed, readable, and inside the region.
                let bytes = unsafe {
                    core::slice::from_raw_parts(address as *const u8, (end - address) as usize)
                };
                let guest = at + (address - base);
                memory
                    .map(
                        guest,
                        bytes.len().next_multiple_of(0x1000),
                        Permission::READ,
                    )
                    .unwrap();
                memory.write_code(guest, bytes).unwrap();
            }
            address = end;
        }
        memory
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod pe_fixture;

/// A DLL **without** `DYNAMIC_BASE` whose preferred base is taken (this
/// process's `kernel32.dll`'s) is relocated by the loader in user mode, and
/// its mapped header keeps the preferred base. Read in place, its bytes are
/// already relocated for where it sits; `from_mapped_memory` took the
/// header at its word and relocated every pointer a second time (the
/// reviewer's probe E: `0x1266c421000` came back as `0xffff825231141000`).
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn a_non_aslr_dll_relocated_by_the_loader_is_read_as_the_process_holds_it() {
    use pe_fixture::*;
    if !host_can_run_the_oracle_without_pdb() {
        return;
    }
    // SAFETY: a NUL-terminated name; the handle needs no release.
    let taken = unsafe { host::GetModuleHandleW(host::wide("kernel32.dll").as_ptr()) } as u64;
    assert_ne!(taken, 0);
    let mut data = vec![0u8; 0x100];
    data[..8].copy_from_slice(&(taken + u64::from(TEXT_RVA)).to_le_bytes());
    let file = Fixture::x64()
        .host_loadable()
        .image_base(taken)
        .section(Section::text(vec![0xC3; 0x10]))
        // The kernel maps an image whose sections are contiguous.
        .section(Section::rdata(vec![0; 0x10]))
        .section(Section::data(data))
        .reloc_block(DATA_RVA, &[(IMAGE_REL_BASED_DIR64, 0)])
        .build();
    let path = std::env::temp_dir().join(format!("rdex_nonaslr_{}.dll", std::process::id()));
    std::fs::write(&path, &file).unwrap();
    // DONT_RESOLVE_DLL_REFERENCES: map and relocate, run nothing.
    // SAFETY: a NUL-terminated path.
    let module = unsafe {
        host::LoadLibraryExW(
            host::wide(&path.to_string_lossy()).as_ptr(),
            core::ptr::null_mut(),
            0x1,
        )
    };
    assert!(
        !module.is_null(),
        "this host did not load the fixture: error {}",
        unsafe { host::GetLastError() }
    );
    let actual = module as u64;
    assert_ne!(actual, taken, "the preferred base was free after all");
    // SAFETY: inside the module the loader mapped.
    let header_base = unsafe {
        let e_lfanew = core::ptr::read_unaligned((actual + 0x3c) as *const u32);
        core::ptr::read_unaligned((actual + u64::from(e_lfanew) + 0x18 + 0x18) as *const u64)
    };
    // SAFETY: the relocated slot, inside the module.
    let held = unsafe { core::ptr::read_unaligned((actual + u64::from(DATA_RVA)) as *const u64) };
    eprintln!(
        "non-ASLR fixture: preferred {taken:#x}, loaded at {actual:#x}, mapped header says {header_base:#x}, the slot holds {held:#x}"
    );
    assert_eq!(
        held,
        actual + u64::from(TEXT_RVA),
        "the loader relocated it"
    );
    let memory = host::copy_pages(actual, u64::from(SIZE_OF_IMAGE), actual);
    let image = rdex::PeImage::from_mapped_memory(&memory, actual).unwrap();
    let at = DATA_RVA as usize;
    let read = u64::from_le_bytes(image.image()[at..at + 8].try_into().unwrap());
    // SAFETY: the handle came from LoadLibraryExW.
    unsafe { host::FreeLibrary(module) };
    let _ = std::fs::remove_file(&path);
    assert_eq!(
        read, held,
        "the module read in place holds {read:#x} where the process holds {held:#x}: relocated a second time (its header says {header_base:#x})"
    );
}

#[allow(dead_code)]
fn host_can_run_the_oracle_without_pdb() -> bool {
    oracle_check(cfg!(all(windows, target_arch = "x86_64")), strict())
}

// ===========================================================================
// Fix round 1, I7: the symbolizer seam — a PDB name always wins
// ===========================================================================

/// `PeSymbolizer` over a copy of `ntdll.dll` with its public PDB beside it
/// (from the symbol store). A public PDB has a public, and no procedure
/// record, for most functions: an address one byte into such a function is
/// answered from the **map's** `.pdata` extent with the **PDB's** name
/// (`SymbolSource::Pdb`), and the map's own name for the function (an
/// export alias, `sub_…`) never overrides it.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn a_pdb_name_wins_over_the_map_at_a_start_the_map_knows() {
    use oracle::*;
    use rdex::process_trait::ProcessTrait;
    use rdex::symbolizer::{SymbolSource, Symbolizer};
    if !host_can_run_the_oracle() {
        return;
    }
    let source = r"C:\Windows\System32\ntdll.dll";
    let bytes = std::fs::read(source).unwrap();
    let image = rdex::PeImage::load(&bytes).unwrap();
    let pdb_path = match store_pdb(&image) {
        Ok(pdb) => pdb,
        Err(why) => {
            skip(&format!("ntdll.dll's PDB: {why}"));
            return;
        }
    };
    let directory = std::env::temp_dir().join(format!("rdex_seam_{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let dll = directory.join("ntdll.dll");
    std::fs::copy(source, &dll).unwrap();
    std::fs::copy(&pdb_path, directory.join("ntdll.pdb")).unwrap();
    let pdb = read_pdb(&pdb_path);
    let process = rdex::PeProcess::open(&dll).unwrap();
    let base = process.base();
    let memory = process.create_memory().unwrap();
    let mut symbolizer = rdex::pe_symbolizer::PeSymbolizer::new(process);
    let _ = symbolizer.resolve_address(&*memory, base + 0x1000);
    let map = symbolizer
        .function_map(base)
        .expect("the symbolizer built ntdll's map")
        .clone();
    let (mut interiors, mut starts_overridden) = (0usize, 0usize);
    for function in map.functions() {
        let Some(extent) = &function.extent else {
            continue;
        };
        let Some(public) = pdb
            .publics
            .get(&function.start)
            .and_then(|names| names.first())
            .map(|(name, _)| name.clone())
        else {
            continue;
        };
        if pdb.procs.contains_key(&function.start) || extent.end - extent.start < 2 {
            continue;
        }
        let interior = function.start + 1;
        if pdb.publics.contains_key(&interior) || pdb.procs.contains_key(&interior) {
            continue;
        }
        let resolved = symbolizer
            .resolve_address(&*memory, base + u64::from(interior))
            .map(|r| (r.symbol.name.clone(), r.offset, r.symbol.source));
        let names_at_start: Vec<String> = pdb
            .names_at(function.start)
            .iter()
            .map(|n| n.to_string())
            .collect();
        let (name, offset, source) = resolved.expect("an address in a module resolves");
        assert!(
            source == SymbolSource::Pdb
                && offset == 1
                && name.as_ref().is_some_and(|n| names_at_start.contains(n)),
            "one byte into the function at {:#x} (PDB public `{public}`, map name `{}`): answered {name:?}+{offset:#x} from {source:?}; the PDB's name must win, measured from the map's extent",
            function.start,
            map.name_of(function)
        );
        interiors += 1;
        if map.name_of(function) != public {
            starts_overridden += 1;
        }
    }
    let _ = std::fs::remove_dir_all(&directory);
    eprintln!(
        "ntdll with its public PDB: {interiors} interiors answered with the PDB's name over the map's extent, {starts_overridden} of them where the map's own name differs"
    );
    assert!(
        interiors > 1000 && starts_overridden > 0,
        "{interiors} interiors, {starts_overridden} with a map name the PDB overrides: too few to hold the seam"
    );
}
