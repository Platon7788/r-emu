//! The symbol map without a PDB, **measured by the PDBs it does not need**
//! (wave 6 task 11).
//!
//! # The reference
//!
//! On every sample DLL for which this host has a PDB in its local symbol
//! store (`RDEX_SYMBOL_STORE`, else `D:\remu64-symbols` then `C:\Symbols`,
//! laid out as `symstore` does, the GUID and age checked; `symbol_store`
//! says where each root came from and how to fetch it again), the map is built **with the PDB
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
//! The x86 leg (`SysWOW64`, all six modules with their PDBs under the
//! strict variable since task HOS: `X86_MIN_COMPARED`) measures coverage
//! only: a PE32 image has no `.pdata`, and the leg asserts that **every**
//! extent is `None` — Step 3's "absent, never guessed" pinned on a real
//! 32-bit sample. Since X86-FINALLY it also judges x86 discovery's starts
//! (decision 2a-2c): `X86_START_PR_FLOORS`, `X86_MATH_LABEL_CAPS` and
//! `X86_DISCOVERY_FALSE_START_CAP`, with FACTS 29's map printed beside.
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

mod host_files;

/// The Rust fixture's build, published whole (task FLAKE-ROOT-2).
#[allow(dead_code)]
mod shared_tmp;

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
mod cxx_fixture;
mod symbol_store;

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

/// The x64 reference modules: `symbol_store::X64_REFERENCE_MODULES`, the
/// one list this file and `pe_seh_host_oracle.rs` read (task HOS, fix
/// round 1) — each compared only when the store holds its PDB, and under
/// the strict variable every one must be.
#[allow(dead_code)]
const REFERENCE_MODULES: &[&str] = symbol_store::X64_REFERENCE_MODULES;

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
/// at the right start, per mille. 925 from the tables alone (wave 6 task
/// 11); 989 with the call walk and the relocated pointers (task 11b: 37,724
/// → 40,326 of 40,758).
///
/// measured: 989 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const COVERAGE_AT_START_FLOOR: usize = 989;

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
/// Task 11b: 3,034 → 432 — what is left is the grok study's unreferenced
/// class (TraceLogging annotations, `dtor$` state stubs no `FuncInfo`
/// calls, `Feature_*` predicates) and the tail-jump targets no zero-false
/// rule reaches (`grok-map-misses.md`).
///
/// Fix round 1: 432 → 434 — the two kernelbase functions only a relocated
/// pointer names are not in its Guard CF table, so they are candidates now,
/// not starts (review C2).
///
/// measured: 434 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
// HOST-26300, 2026-11-09, build 26300.9818: old cap 434 -> 442.
// Unmodified 7b5485bb and the batch both miss 442 on the same live images:
// the input's changed no-table function set, not a batch regression. The
// authenticated seven-image historical join explains 418 -> 422; the old
// eighth image is absent, so no per-name claim is made for that remainder.
// KB5132061, 2026-11-16, build 26300.9974: 442 -> 444. Per image against the
// 26300.9818 run: advapi32.dll 23 -> 25, the other seven unchanged (combase
// 109, kernel32 62, kernelbase 31, ntdll 20, ucrtbase 30, user32 6, wintrust
// 161). Unmodified 361562ca misses the same 444 on this host, so the input
// moved, not rdex.
const MISSED_NO_TABLE_CAP: usize = 444;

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
/// header alone. `ntdll.dll`'s figure, which the leg requires among its
/// modules; the per-module floors are [`X86_COVERAGE_RATCHETS`], and the
/// six-module aggregate (507 on 2026-09-24: 21,014 of 41,373) is printed.
///
/// measured: 512 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
/// measured: 512 on 2026-09-24 by RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle -- --nocapture (2,257 of 4,401; unchanged)
#[allow(dead_code)]
const X86_COVERAGE_AT_START_FLOOR: usize = 512;

/// Per module, because the aggregate depends on which PDBs a host's store
/// holds (fix round 1: with the held-out SysWOW64 PDBs in a scratch store
/// the six-module aggregate is 507, not `ntdll`'s 512 — a floor that moves
/// with the store measures the store). Until task HOS only `ntdll.dll`'s
/// floor was read on the gate's store, which held `wntdll.pdb` alone; the
/// other five were fitted in task 11b's scratch store and printed nowhere
/// once it was deleted. Since task HOS the leg compares all six
/// ([`X86_MIN_COMPARED`]) and every floor here is read. Re-measured
/// 2026-09-24 with the store restored, and every figure is what task 11b
/// fitted: ntdll 2,257 of 4,401; kernelbase 3,450 of 7,254; kernel32 1,526
/// of 2,699; combase 9,662 of 16,595; ucrtbase 2,536 of 4,814; user32 1,583
/// of 5,610.
///
/// measured: 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
/// measured: 2026-09-24 by RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle -- --nocapture (unchanged)
#[allow(dead_code)]
const X86_COVERAGE_RATCHETS: &[(&str, usize)] = &[
    ("ntdll.dll", 512),
    ("kernelbase.dll", 475),
    ("kernel32.dll", 565),
    ("combase.dll", 582),
    ("ucrtbase.dll", 526),
    ("user32.dll", 282),
];

/// The x86 candidate tier's ratchet, per SysWOW64 module where the store
/// has the PDB: `(module, cap on candidates the PDB calls functions, cap on
/// candidates it does not)`. A candidate is never a start.
///
/// **Re-blessed by X86-FINALLY-PORT (2026-10-30), with a new meaning.**
/// Wave 6 task 11b set `(module, floor on true candidates, cap on false
/// ones)` when a candidate was a call target waiting for proof: more true
/// candidates was more recall within reach. Since X86-RECALL the decision
/// rules promote such a target to a start, and a candidate is a refusal
/// record (`InsideBody`, `ScopeFunclet`, `JumpThunkTarget`, ...). A true
/// candidate is now a PDB function the rules refused, recall lost, so both
/// numbers are caps: refusals of real functions must not grow, and nor may
/// the refusals a consumer is handed. The values are the port's, which
/// equals the laboratory revision's fin-tail on these images; the old
/// floors (774, 1501, 367, 3321, 931, 722) and caps (72, 39, 24, 8, 493,
/// 16) described the superseded tier.
///
/// **Re-blessed by X86-NOCF-D2 (2026-11-01):** the revision
/// `x86_recall_nocf.rs` (`nocf-abdl`) refuses 2 more non-functions on ntdll
/// and 14 more on ucrtbase, every one `NotInGuardTable` (1,375 to 1,377 and
/// 988 to 1,002); no start and no true candidate moves on any image, and the
/// library equals the revision on all six (funcpeval `--mode nocf`).
///
/// measured: 2026-11-01 by the X86-NOCF-D2 strict workspace suite (the gate's test step); first 2026-10-30 by RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle the_x86_map -- --nocapture (X86-FINALLY-PORT)
#[allow(dead_code)]
// HOST-26300: the three replayed TRUE-refusal caps are refreshed.
// Each increase is a named conditional-tail refusal under the unchanged
// policy, or a newly named import/jump thunk; all retained/removed named
// refusals are joined independently.
// 2026-11-09, build 26300.9818: false caps ntdll 1556 -> 1564,
// kernelbase 3948 -> 4058, combase 4835 -> 4845, user32 561 -> 598.
// Each live figure is identical at unmodified 7b5485bb and the batch:
// changed-input unnamed refusals, not changed discovery policy. The named
// user32 recall losses include lost export seeds of private NtUser stubs
// and lost direct-call reachability; unnamed refusals are not named recall.
// HOST-26300.10248 (2026-12-09, KB5135565/6). The rdex code these rows judge
// is byte for byte the code that passed against the old files at 2411c097;
// only the heap layout table moved in rdex/src since, which this oracle does
// not read. The map is a deterministic function of code and file, so every
// move below is the new files'. Unlike HOST-26300 the lost starts were not
// joined by name to the old PDBs.
// False caps: combase 4845 -> 4851, user32 598 -> 600.
const X86_CANDIDATE_RATCHETS: &[(&str, usize, usize)] = &[
    ("ntdll.dll", 2, 1564),
    ("kernelbase.dll", 38, 4058),
    ("kernel32.dll", 38, 281),
    ("combase.dll", 96, 4851),
    ("ucrtbase.dll", 5, 1578),
    ("user32.dll", 16, 600),
];

/// X86-FINALLY decision 2b: per SysWOW64 image, the cap on x86 discovery's
/// starts in the named class "x87/SSE2 math dispatch internal label reached
/// by call" (`oracle::math_label`: inside a PDB function of the family
/// `_CI*`, `*_default`, `*_pentium4`, `__ctrandisp*`, or after one with no
/// stated end; or a shared body they enter, every call of it from the family
/// or the `__fF*` x87 helpers: ucrtbase's three after `__rtfortnhinf`). A call
/// into the shared body after such a dispatch call is
/// taken for a function because nothing yet says the call returns there
/// (follow-up X86-MATH-LABELS, after X86-NORETURN-BEHAVIOUR). The caps are
/// the counts at the ruling and may only go down; an image not listed has 0.
/// Task X86-REVIEWFIX (adversarial review Low 1): each cap is the set of
/// the class's starts by RVA, not only its size, so a label fixed and
/// another false start of the class added at once is red (a start outside
/// the set), and a start that leaves the class is named for removal. The
/// RVAs are those of the image the PDB floors below were measured on (a
/// Windows update re-measures both).
///
/// measured: ntdll 7, ucrtbase 23 on 2026-10-30 by RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle the_x86_map -- --nocapture (X86-FINALLY-PORT; the laboratory revision's fin-tail gives the same); the RVAs from X86-H9's run of the same command, 2026-10-31
#[allow(dead_code)]
// HOST-26300: the same seven/23 accepted labels, re-keyed by unique full
// old/current PDB alias components and unchanged symbol-relative offsets.
// Every predicted RVA equals the independently measured current native
// math-class set. No member/class/count is added, and no missing old PE's
// map state is inferred. A different label is still red even at equal count.
// 26300.10248: wow64 ntdll's seven labels re-keyed. Every one moved by
// exactly +0x100 and is the same symbol at the same offset (__CIcos_default
// +0x1d, __CIlog_default+0x1d, __CIpow_default+0x22 and +0x1e7,
// __CIsin_default+0x1d, __CIsqrt+0x1d, __ctrandisp2+0x3a). None is added,
// and ucrtbase did not change.
const X86_MATH_LABEL_CAPS: &[(&str, &[u32])] = &[
    (
        "ntdll.dll",
        &[
            0x7b44f, 0x7b51f, 0x7b614, 0x7b7d9, 0x7b83f, 0x7b8fd, 0x8388e,
        ],
    ),
    (
        "ucrtbase.dll",
        &[
            0x8d72a, 0x8e027, 0x8e058, 0x8e06a, 0x8e138, 0x8e20e, 0x8ed28, 0x8edfe, 0x8f978,
            0x8fa1e, 0x90378, 0x9042e, 0x907fe, 0x91058, 0x9113e, 0x916d8, 0x917be, 0x91ebd,
            0x92081, 0x937f8, 0x938ae, 0x93ed8, 0x93f8e,
        ],
    ),
];

/// Low 1 (task X86-REVIEWFIX): the math-label class judged by RVA against
/// an image's [`X86_MATH_LABEL_CAPS`] set: `(starts outside the set, set
/// members that are no longer starts)`. The first is red whatever the
/// count; the second only shrinks the set.
#[allow(dead_code)]
fn math_label_set_check(starts: &[u32], set: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let outside = starts
        .iter()
        .copied()
        .filter(|at| !set.contains(at))
        .collect();
    let gone = set
        .iter()
        .copied()
        .filter(|at| !starts.contains(at))
        .collect();
    (outside, gone)
}

/// Low 1: a class member fixed while another false start of the class is
/// added keeps the count (the old cap passed it) and is red by address.
#[test]
fn the_math_label_class_is_judged_by_address_not_count() {
    let set = [0x10, 0x20];
    assert_eq!(
        math_label_set_check(&[0x10, 0x30], &set),
        (vec![0x30], vec![0x20])
    );
    assert_eq!(math_label_set_check(&[0x20, 0x10], &set), (vec![], vec![]));
    assert_eq!(math_label_set_check(&[0x10], &set), (vec![], vec![0x20]));
    assert_eq!(math_label_set_check(&[0x40], &[]), (vec![0x40], vec![]));
}

/// X86-FINALLY decision 2b: every other x86 discovery start that is no
/// function of decision 2a's reference (`oracle::x86_reference`).
#[allow(dead_code)]
const X86_DISCOVERY_FALSE_START_CAP: usize = 0;

/// X86-FINALLY decision 2c: per SysWOW64 image, `(module, precision floor,
/// recall floor)` at start, in parts per million (rounded down). Precision
/// counts a start true when decision 2a's reference holds it (a PDB
/// function, or a PDB public at the exact start, flagged or not); recall is
/// of the PDB functions. Both maps are measured alike, and the leg prints
/// FACTS 29's map (no x86 discovery) beside this one. The floors are the
/// port's values, which equal the laboratory revision's fin-tail. Precision
/// is below FACTS 29's on two images, by the math labels of
/// [`X86_MATH_LABEL_CAPS`] (declared in CLAIMS): ntdll 998,393 against
/// 1,000,000, ucrtbase 990,353 against 991,412. Recall rose on every image
/// (ntdll 512,837 to 986,821; user32 282,174 to 560,606).
///
/// measured: 2026-10-30 by RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle the_x86_map -- --nocapture (X86-FINALLY-PORT)
#[allow(dead_code)]
// HOST-26300 re-measurement 2026-11-08, only three independently replayed
// x86 rows refreshed. Original/live PDB joins account for every lost start:
// user32 loses export seeds on 14 private stubs, direct-call support on 19
// entries and one conditional-tail target; kernelbase/combase lose one/two
// conditional-tail targets under the UNCHANGED conservative ownership rule.
// The target names/alias groups, gains and new reference functions are audited
// before these floors move. Missing old x64 ntdll and unnamed candidate deltas
// are NOT covered by that proof, so their caps are deliberately not refreshed.
// HOST-26300.10248 (2026-12-09, KB5135565/6). The rdex code these rows judge
// is byte for byte the code that passed against the old files at 2411c097;
// only the heap layout table moved in rdex/src since, which this oracle does
// not read. The map is a deterministic function of code and file, so every
// move below is the new files'. Unlike HOST-26300 the lost starts were not
// joined by name to the old PDBs.
// Recall floors: kernelbase 952,496 -> 952,458, user32 502,439 -> 493,177.
// Precision stays 1,000,000 on both.
const X86_START_PR_FLOORS: &[(&str, u64, u64)] = &[
    ("ntdll.dll", 998_393, 986_821),
    ("kernelbase.dll", 1_000_000, 952_458),
    ("kernel32.dll", 1_000_000, 967_765),
    ("combase.dll", 999_326, 975_605),
    ("ucrtbase.dll", 990_353, 957_831),
    ("user32.dll", 1_000_000, 493_177),
];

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
/// Wave 6 task 11b: a start in code a **full** PDB has no procedure record
/// for at all — the module that contributed it carries none (Rust's
/// precompiled `std` in `vectre.exe`). The reference cannot say whether it
/// is a function; counted and printed, never a public PDB's class.
#[allow(dead_code)]
const FALSE_START_UNJUDGED: &str =
    "a start in code whose PDB module carries no procedure record (the reference cannot judge it)";
/// Wave 6 task 11b fix round 1 (review I3): a SafeSEH entry that is an
/// `__ehhandler$` thunk — `mov eax, <FuncInfo>; jmp <__CxxFrameHandler*>`,
/// with a `/GS` cookie check in front (`mov edx, [esp+8]; lea eax,
/// [edx+0xC]; mov ecx, [edx+N]; xor ecx, eax; call __security_check_cookie`)
/// or with nothing in front (task PAD, D2). The OS dispatcher calls it, so
/// it is a real entry point; the public PDBs do not flag it a function, as
/// they do not flag `__tailMerge_*`. Recognised by its **bytes**, never by a
/// name: [`oracle::eh_handler_thunk_target`].
#[allow(dead_code)]
const FALSE_START_EH_THUNK: &str = "a SafeSEH entry that is an __ehhandler$ thunk by its code shape, with no PDB symbol flagged a function";
#[allow(dead_code)]
const FALSE_START_SEPARATED: &str =
    "separated code: a .pdata primary inside a PDB function's extent";

/// The caps per false-start class, at the measurement (fix round 1, I6:
/// one bucket with no cap let 1,049 bogus funclet starts through).
///
/// measured: 137 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
// Two new delay-import descriptors add exactly their two __tailMerge stubs;
// every other replayed stub name is unchanged. This does not waive an
// unexplained false start or any table-reader/fragment error.
const FALSE_START_TAILMERGE_CAP: usize = 139;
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

/// Task PAD, D2: there is no count cap on [`FALSE_START_EH_THUNK`] any more,
/// and the one there was could not fail. `FALSE_START_EH_THUNK_CAP = 33` was
/// fitted to two SysWOW64 images (`combase` 11, `ucrtbase` 22) but read only
/// by the x64 leg, over `System32` images — PE32+ has no SafeSEH table, so the
/// class is 0 there by construction, and the x86 leg, where the class lives,
/// compared no class count at all. The class is now absent from
/// [`FALSE_START_CAPS`], so the x64 leg holds it at 0 (the bound a PE32+
/// image actually has), and the x86 leg holds each image to
/// [`EH_THUNK_HANDLERS_CAP`]. A count is not
/// capped: every member satisfies the rule on its own bytes, and how many
/// thunks an image has is how many functions with C++ EH it compiled.
///
/// How many distinct handlers one image's `__ehhandler$` false starts may
/// jump to (task PAD, D2). The expectation behind it: every member of the
/// class jumps to the image's C++ frame handler, and an x86 image links one
/// (`__CxxFrameHandler3`; FH4 is x64 only), so a second target would be a
/// `mov eax, <FuncInfo>; jmp` the recogniser should not have accepted. That
/// is a hypothesis — with **one** data point when PAD wrote it, three since
/// task HOS (below) — not a derivation.
///
/// **What holds it, plainly (task HOS, 2026-09-24):** the x86 leg now
/// compares all six SysWOW64 modules with their PDBs ([`X86_MIN_COMPARED`]),
/// and it reads **1 on each image that has the class**: `combase` 11 thunks,
/// one handler (`0x13bfa0`); `ucrtbase` 22 thunks, one handler (`0x94800`);
/// the other four have no member (0 handlers). With Chromium x86 (283
/// thunks, one handler, `0x07d5bc70`, off-line, not a gate step) that is
/// three images and 316 thunks, each image's thunks jumping to one handler —
/// still an observation over three images, not a derivation, but no longer a
/// check the gate runs over an empty set. The crafted fixture
/// (`an_image_whose_eh_thunks_jump_to_two_handlers_is_red`) holds the red
/// side. Until task HOS it was vacuous on the gate's store (only
/// `wntdll.pdb` was there, and `ntdll` has no member), and an image with
/// thunks and no PDB went unmeasured in silence; that bucket now has
/// [`EH_THUNK_UNMEASURED_CAP`] = 0.
///
/// measured: 1 on 2026-09-24 by RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle -- --nocapture (SysWOW64 combase 11 thunks -> 0x13bfa0, ucrtbase 22 -> 0x94800)
/// measured: 1 on 2026-09-23 by cargo run --release -p rdex --example funcpeval_triage -- --binary <FuncPEval chromium x86 chrome.dll> --truth <its ground truth> (283 thunks, one handler, 0x07d5bc70)
#[allow(dead_code)]
const EH_THUNK_HANDLERS_CAP: usize = 1;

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
/// Task 11b: 980 → 977, three import-thunk names moved to their own class.
///
/// measured: 977 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAME_CONTAINS_CAP: usize = 977;

/// Names that disagree otherwise.
///
/// Task 11b: 24 → 15, nine import-thunk names moved to their own class.
///
/// measured: 15 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAME_OTHER_CAP: usize = 15;

/// Wave 6 task 11b: an import thunk the map names by the import it jumps
/// through, where the PDB names the local stub after the function it stands
/// for (`kernelbase!SetLastError` is a `jmp [__imp_RtlSetLastWin32Error]`).
/// A class of its own because the call walk reaches thunks no table named:
/// twelve were already compared under the two classes above (3 "contains",
/// 9 "other", whose caps drop by as much) and two are new (`kernelbase`'s
/// `SetLastError`, `ucrtbase`'s `__acrt_FlsGetValue`).
#[allow(dead_code)]
const NAME_CLASS_THUNK: &str =
    "an import thunk the map names by its import and the PDB by the stub's own name";

/// measured: 14 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAME_THUNK_CAP: usize = 14;

/// Wave 6 task 11b: the discovery sources, as the oracle charges a start to
/// one (a start with any table's evidence is the table's).
#[allow(dead_code)]
const SOURCE_CALL: &str = "a call rel32 target reached by the walk of a .pdata extent";
#[allow(dead_code)]
const SOURCE_RELOCATION: &str = "a DIR64 pointer outside code, under the structural rules";
#[allow(dead_code)]
const SOURCE_DELAY_STUB: &str = "a delay-load stub whose lea names a delay-load IAT slot";

/// PDB functions only the call walk names, on the x64 reference modules
/// (ntdll 262, kernelbase 276, kernel32 105, combase 587, ucrtbase 220,
/// wintrust 63, advapi32 63, user32 139). The grok study counted 1,856
/// misses a direct call reaches, walking inside the PDB's ranges as well as
/// the map's; this walk uses only what the file states.
///
/// measured: 1715 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const CALL_RECOVERED_FLOOR: usize = 1715;

/// PDB functions only a relocated pointer names, on the x64 reference
/// modules.
///
/// None, by construction since fix round 1 (review C2): a relocated
/// pointer is a start only when the image's Guard CF table lists its target
/// — and a listed target is already a start by that table — so the source
/// adds evidence to starts and **candidates** elsewhere (the two kernelbase
/// functions and VectRE's seven among them), never a start of its own. The
/// constant stays so the source keeps a named line in the checks; its
/// candidates are held by [`RELOCATED_MISSED_CAP`] (a start or a candidate)
/// and printed with their precision.
///
/// measured: 0 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const RELOCATION_RECOVERED_FLOOR: usize = 0;

/// PDB functions only a delay-load stub's `lea` names (the `__imp_load_*`
/// thunks), on the x64 reference modules.
///
/// (kernelbase 226, combase 167, wintrust 178, advapi32 128, user32 26,
/// kernel32 18.)
///
/// measured: 743 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const DELAY_STUB_RECOVERED_FLOOR: usize = 743;

/// Starts only discovery names that the PDB does not call functions, per
/// source — every image the oracle measures, x64.
///
/// measured: 0 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const DISCOVERED_FALSE_START_CAP: usize = 0;

/// PDB functions a relocated pointer in read-only data names (read by the
/// oracle from the relocation blocks, loader-written slots excluded) that
/// are neither map starts nor candidates.
///
/// measured: 0 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const RELOCATED_MISSED_CAP: usize = 0;

/// The same question asked of the **pre-site-rules** reading — a `DIR64`
/// pointer in any non-code section, writable or loader-written included — so
/// that what the site rules give up is measured rather than defined away
/// (re-review N5: the oracle's own reader was narrowed in the same commit as
/// the rule). Per image, and **only for the images this repository controls**
/// (fix round 3): `vectre.exe` measured 2 and would otherwise have set this
/// number, which would let a rebuild in another repository redden a gate it
/// never agreed to. Its figure is printed by its own leg instead.
///
/// Measured on the images that do set it: 0 on each of the eight fitted
/// DLLs and on ntoskrnl, tpm, win32kbase_rs and wow64cpu; 1 on tcblaunch
/// (`BlTpm12GetProperties`), 1 on mscories (`_fptrap`), 1 on the Rust
/// fixture (`_guard_check_icall_nop`, named only by the Load Config's check
/// slot — exactly the C3 class); 0 on the clang fixtures. That is the whole
/// price of the site rules, and it buys the file-equals-dump property C3/I1
/// are about.
///
/// measured: 1 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const BROAD_RELOCATED_MISSED_CAP: usize = 1;

/// The aliases the map keeps per reference module, held exactly (fix round
/// 2: every alias must also be a name a table gives that start — cap 0 —
/// and the count says none was added or lost beside that).
///
/// measured: 2433 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const ALIAS_COUNTS: &[(&str, usize)] = &[
    // HOST-26300, 2026-11-09, build 26300.9818: old 589 -> 590.
    // Unmodified 7b5485bb and batch both retain 590 on this input; the
    // changed table-name set adds an alias, not a new discovery start.
    ("ntdll.dll", 590),
    ("kernelbase.dll", 64), // adds the measured LogFeatureProcessUsage alias
    ("kernel32.dll", 856),
    ("combase.dll", 87),
    ("ucrtbase.dll", 113),
    ("wintrust.dll", 6),
    ("advapi32.dll", 243),
    ("user32.dll", 461), // 18 removed import aliases, three added spellings
];

/// Compared names whose **primary** is the PDB's. The rule that picks the
/// primary among several exports (highest ordinal) was **chosen on these
/// same eight DLLs** (module doc of `function_map`): the floor holds the
/// rule against a regression, it is not an independent measurement of
/// how well the rule generalises.
///
/// Task 11b: 8,639 → 8,779 (import thunks and exports the call walk and the
/// relocations reached, now compared).
///
/// measured: 8779 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAMES_PRIMARY_AGREE_FLOOR: usize = 8779;

/// Compared names where the PDB's is **among** the map's names.
///
/// Task 11b: 8,927 → 9,067.
///
/// measured: 9067 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const NAMES_ANY_AGREE_FLOOR: usize = 9067;

/// The fewest `SysWOW64` modules the strict run must compare with a PDB:
/// all of them (task HOS). Before it the leg's only floor was "at least
/// one", and on a store holding `wntdll.pdb` alone it compared one module of
/// six, read zero for the rest and stayed green — which is how the store
/// task 11b fetched into a scratch directory could be deleted without
/// anything noticing.
///
/// measured: 6 on 2026-09-24 by RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const X86_MIN_COMPARED: usize = WOW64_MODULES.len();

/// SysWOW64 images with `__ehhandler$` thunks by their bytes and **no** PDB
/// to judge them against: a zero-cap on what [`FALSE_START_EH_THUNK`] and
/// [`EH_THUNK_HANDLERS_CAP`] could not measure (task HOS; PAD's deferred
/// item). The floor on what was measured is [`X86_MIN_COMPARED`].
///
/// measured: 0 on 2026-09-24 by RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle -- --nocapture (33 thunks measured, on combase 11 and ucrtbase 22)
#[allow(dead_code)]
const EH_THUNK_UNMEASURED_CAP: usize = 0;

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
    /// only one whose GUID and age are the image's. The roots, their
    /// defaults and the layout are `symbol_store`'s (task HOS).
    pub(super) fn store_pdb(image: &PeImage) -> Result<PathBuf, String> {
        crate::symbol_store::store_pdb(image)
    }

    /// What a PDB says about functions: publics (with their code/function
    /// flags), procedure records with their lengths, and the section
    /// contributions by start.
    pub(super) struct Pdb {
        pub publics: BTreeMap<u32, Vec<(String, bool)>>,
        pub procs: BTreeMap<u32, (u32, String)>,
        pub contributions: BTreeMap<u32, u32>,
        /// Wave 6 task 11b: the code contributions of modules that carry
        /// **no** procedure record, sorted `(begin, end)` — code this PDB
        /// cannot judge (a precompiled library built without debug records,
        /// Rust's `std` in `vectre.exe`). Used only when [`full`](Self::full).
        pub procless: Vec<(u32, u32)>,
        /// Whether this is a full (private) PDB — the compiled fixtures', a
        /// Rust build's — rather than a public one, whose modules carry
        /// procedure records only for statics.
        pub full: bool,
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
        let mut module_procs: Vec<usize> = Vec::new();
        while let Some(module) = modules.next().unwrap() {
            let mut count = 0usize;
            if let Some(info) = pdb.module_info(&module).unwrap() {
                let mut symbols = info.symbols().unwrap();
                while let Some(symbol) = symbols.next().unwrap() {
                    if let Ok(pdb::SymbolData::Procedure(data)) = symbol.parse()
                        && let Some(rva) = data.offset.to_rva(&address_map)
                    {
                        count += 1;
                        procs
                            .entry(rva.0)
                            .or_insert((data.len, data.name.to_string().into_owned()));
                    }
                }
            }
            module_procs.push(count);
        }
        let mut contributions = BTreeMap::new();
        let mut procless = Vec::new();
        let mut list = dbi.section_contributions().unwrap();
        while let Some(contribution) = list.next().unwrap() {
            if let Some(rva) = contribution.offset.to_rva(&address_map) {
                contributions.entry(rva.0).or_insert(contribution.size);
                if module_procs.get(contribution.module) == Some(&0)
                    && contribution.characteristics.execute()
                {
                    procless.push((rva.0, rva.0.saturating_add(contribution.size)));
                }
            }
        }
        procless.sort_unstable();
        Pdb {
            publics,
            procs,
            contributions,
            procless,
            full: false,
        }
    }

    /// A full PDB (the compiled fixtures', a Rust build's): every function
    /// of a module with debug records is a procedure record.
    pub(super) fn read_full_pdb(path: &PathBuf) -> Pdb {
        Pdb {
            full: true,
            ..read_pdb(path)
        }
    }

    impl Pdb {
        /// Whether `rva` is code a full PDB cannot judge: inside a code
        /// contribution of a module with no procedure record. Always `false`
        /// for a public PDB.
        pub(super) fn cannot_judge(&self, rva: u32) -> bool {
            if !self.full {
                return false;
            }
            let at = self.procless.partition_point(|&(begin, _)| begin <= rva);
            at.checked_sub(1).is_some_and(|i| rva < self.procless[i].1)
        }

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
                let bytes: [u8; 12] = image.image().get(at..at + 12).unwrap()[..]
                    .try_into()
                    .unwrap();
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

    /// Every RVA a `DIR64` base relocation outside an executable section
    /// points at, when it is code — read here from the relocation blocks and
    /// the image's bytes, with none of the map's structural rules (wave 6
    /// task 11b: what the map took or rejected is then held to the PDB).
    pub(super) fn relocated_code_targets(image: &PeImage) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        if !image.is_64_bit() {
            return out;
        }
        let Ok((blocks, _)) = rdex::relocation_blocks(image) else {
            return out;
        };
        let bytes = image.image().to_flat();
        // A site in a read-only data section, outside the slots the loader
        // writes (the IAT directory, the delay-load IATs, the Load Config's
        // function-pointer slots) — read here independently of the map.
        let read_only_data = |rva: u32| {
            image
                .sections()
                .iter()
                .any(|s| s.rva <= rva && rva < s.end_rva() && s.characteristics & 0xA000_0000 == 0)
        };
        let mut loader_written: Vec<(u32, u32)> = load_config_slots(image)
            .into_iter()
            .map(|slot| (slot, slot + 8))
            .collect();
        if let Some((rva, size)) = image.data_directory(12) {
            loader_written.push((rva, rva + size));
        }
        for import in rdex::read_pe_delay_imports(image).unwrap_or_default() {
            loader_written.push((import.iat_rva, import.iat_rva + 8));
        }
        for block in &blocks {
            for &(kind, offset) in &block.entries {
                if kind != 10 {
                    continue;
                }
                let site = block.page_rva + u32::from(offset);
                if !read_only_data(site)
                    || loader_written.iter().any(|&(b, e)| b <= site && site < e)
                {
                    continue;
                }
                let at = site as usize;
                let Some(raw) = bytes.get(at..at + 8) else {
                    continue;
                };
                let value = u64::from_le_bytes(raw.try_into().unwrap());
                if let Some(rva) = value
                    .checked_sub(image.base())
                    .and_then(|r| u32::try_from(r).ok())
                    && image.is_code_rva(rva)
                {
                    out.insert(rva);
                }
            }
        }
        out
    }

    /// The Load Config's function-pointer slots of a PE32+ image, read here
    /// from the structure's bytes: the RVAs `GuardCFCheckFunctionPointer`,
    /// `GuardCFDispatchFunctionPointer`, the two RF pointers, the three XFG
    /// pointers and `GuardMemcpyFunctionPointer` name — each covered by the
    /// structure's `Size`.
    pub(super) fn load_config_slots(image: &PeImage) -> Vec<u32> {
        let Some((rva, _)) = image.data_directory(10) else {
            return Vec::new();
        };
        if !image.is_64_bit() {
            return Vec::new();
        }
        let bytes = image.image().to_flat();
        let at = rva as usize;
        let Some(size) = bytes.get(at..at + 4) else {
            return Vec::new();
        };
        let size = u32::from_le_bytes(size.try_into().unwrap()) as usize;
        [0x70usize, 0x78, 0xD8, 0xE8, 0x118, 0x120, 0x128, 0x138]
            .iter()
            .filter(|&&field| field + 8 <= size)
            .filter_map(|&field| {
                let word = bytes.get(at + field..at + field + 8)?;
                let va = u64::from_le_bytes(word.try_into().ok()?);
                va.checked_sub(image.base())
                    .filter(|r| *r < image.size_of_image() && *r > 0)
                    .and_then(|r| u32::try_from(r).ok())
            })
            .collect()
    }

    /// Every RVA a `DIR64` relocation outside an executable section points
    /// at when it is code — the reading this oracle had before the site
    /// rules existed (`d75a4cb`), kept so the rules' **own cost** stays
    /// visible: the narrow reader above moves with the rule it measures, so
    /// a cap of zero on it could not see what the rules give up (re-review
    /// N5).
    pub(super) fn relocated_code_targets_broad(image: &PeImage) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        if !image.is_64_bit() {
            return out;
        }
        let Ok((blocks, _)) = rdex::relocation_blocks(image) else {
            return out;
        };
        let bytes = image.image().to_flat();
        let in_a_section = |rva: u32| {
            image
                .sections()
                .iter()
                .any(|s| s.rva <= rva && rva < s.end_rva())
        };
        for block in &blocks {
            for &(kind, offset) in &block.entries {
                if kind != 10 {
                    continue;
                }
                let site = block.page_rva + u32::from(offset);
                if !in_a_section(site) || image.is_code_rva(site) {
                    continue;
                }
                let at = site as usize;
                let Some(raw) = bytes.get(at..at + 8) else {
                    continue;
                };
                let value = u64::from_le_bytes(raw.try_into().unwrap());
                if let Some(rva) = value
                    .checked_sub(image.base())
                    .and_then(|r| u32::try_from(r).ok())
                    && image.is_code_rva(rva)
                {
                    out.insert(rva);
                }
            }
        }
        out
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
        /// The start of each [`unexplained`](Self::unexplained) entry, in
        /// its order (X86-FINALLY: the x86 leg judges discovery's own).
        pub unexplained_at: Vec<u32>,
        pub map_functions: usize,
        pub with_extent: usize,
        /// Every alias the map keeps (fix round 2).
        pub aliases: usize,
        /// Names (primary or alias) that no table gives that start, read
        /// here independently.
        pub invalid_names: Vec<String>,
        /// Wave 6 task 11b: functions only discovery names (no table
        /// evidence), by source, that the PDB calls functions.
        pub discovered_true: BTreeMap<&'static str, usize>,
        /// The same, that the PDB does not call functions.
        pub discovered_false: BTreeMap<&'static str, Vec<String>>,
        /// The start of each [`discovered_false`](Self::discovered_false)
        /// entry, per source, in its order.
        pub discovered_false_at: BTreeMap<&'static str, Vec<u32>>,
        /// The same, in code a full PDB cannot judge ([`Pdb::cannot_judge`]).
        pub discovered_unjudged: BTreeMap<&'static str, usize>,
        /// PDB functions a relocated pointer outside code names (read here
        /// independently) that are not map starts.
        pub relocated_missed: Vec<String>,
        /// PDB functions a relocated pointer outside code names.
        pub relocated_pdb_functions: usize,
        /// PDB functions a `DIR64` pointer in **any** non-code section names
        /// — the pre-site-rules reading — that are neither a start nor a
        /// candidate: what the site rules (writable, loader-written) cost
        /// (re-review N5).
        pub relocated_broad_missed: Vec<String>,
        /// Candidates whose start is **also** a start of the map — the
        /// invariant `FunctionMap::candidates`'s doc states (re-review N1:
        /// 1,303 of `vectre.exe`'s 2,111 candidates were starts, which
        /// inflated the tier's published precision).
        pub candidates_that_are_starts: Vec<String>,
        /// Candidates (never starts) the PDB calls functions, by source.
        pub candidates_true: BTreeMap<&'static str, usize>,
        /// Candidates the PDB does not call functions, by source.
        pub candidates_false: BTreeMap<&'static str, usize>,
        /// Every PDB function start, for the printouts.
        pub reference_starts: BTreeSet<u32>,
        /// The distinct handlers the image's `__ehhandler$` false starts
        /// jump to ([`EH_THUNK_HANDLERS_CAP`]; task PAD, D2).
        pub eh_thunk_handlers: BTreeSet<u32>,
    }

    /// Opt-in evidence for comparing input generations. No bytes, floors or
    /// discovery rules change: the ordinary oracle still builds and judges
    /// the map. An unset variable performs no extra reads or writes.
    pub(super) fn audit_image(
        label: &str,
        image: &PeImage,
        file_bytes: &[u8],
        map: &FunctionMap,
        main: Option<&FunctionMap>,
        pdb: &Pdb,
        measured: &Measure,
    ) {
        use sha2::{Digest, Sha256};

        let Some(root) = std::env::var_os("RDEX_FUNCTIONMAP_AUDIT") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        assert!(
            root.is_absolute(),
            "RDEX_FUNCTIONMAP_AUDIT must name an absolute output directory"
        );
        let functions = pdb.functions(image);
        let reference: BTreeSet<u32> = if image.is_64_bit() {
            functions.keys().copied().collect()
        } else {
            x86_reference(pdb, image)
        };
        let pdata = pdata(image);
        let tables = table_starts(image, &pdata);
        let starts: BTreeSet<u32> = map.functions().iter().map(|f| f.start).collect();
        let candidates: BTreeMap<u32, _> = map.candidates().iter().map(|c| (c.start, c)).collect();
        let refs: Vec<_> = reference
            .iter()
            .map(|&rva| {
                let in_start = starts.contains(&rva);
                let containing = map.function_containing(rva).map(|f| f.start);
                let missing_class = if in_start {
                    "found_start"
                } else if pdata.fragments.contains_key(&rva) {
                    "at_fragment"
                } else if tables.contains(&rva) {
                    "reader_bug"
                } else {
                    "no_table"
                };
                serde_json::json!({
                    "rva": rva,
                    "pdb_names": pdb.names_at(rva),
                    "oracle_function": functions.contains_key(&rva),
                    "decision2a_function": true,
                    "pdb_end": functions.get(&rva).copied().flatten(),
                    "in_map_start": in_start,
                    "in_map_all": in_start || containing.is_some(),
                    "map_containing_start": containing,
                    "named_by_table": tables.contains(&rva),
                    "fragment_parent": pdata.fragments.get(&rva),
                    "classification": missing_class,
                    "refusal": candidates.get(&rva).map(|candidate| serde_json::json!({
                        "reason": format!("{:?}", candidate.reason),
                        "evidence": candidate.evidence.iter().map(|e| format!("{e:?}")).collect::<Vec<_>>(),
                    })),
                })
            })
            .collect();
        let map_functions = |map: &FunctionMap| -> Vec<serde_json::Value> {
            map.functions()
                .iter()
                .map(|function| serde_json::json!({
                    "rva": function.start,
                    "names": function.names_at(image.base()),
                    "source": format!("{:?}", function.source),
                    "evidence": function.evidence.iter().map(|e| format!("{e:?}")).collect::<Vec<_>>(),
                    "extent": function.extent.as_ref().map(|extent| [extent.start, extent.end]),
                    "fragments": function.fragments.iter().map(|extent| [extent.start, extent.end]).collect::<Vec<_>>(),
                }))
                .collect()
        };
        let map_candidates = |map: &FunctionMap| -> Vec<serde_json::Value> {
            map.candidates()
                .iter()
                .map(|candidate| serde_json::json!({
                    "rva": candidate.start,
                    "pdb_names": pdb.names_at(candidate.start),
                    "oracle_function": functions.contains_key(&candidate.start),
                    "decision2a_function": reference.contains(&candidate.start),
                    "reason": format!("{:?}", candidate.reason),
                    "evidence": candidate.evidence.iter().map(|e| format!("{e:?}")).collect::<Vec<_>>(),
                }))
                .collect()
        };
        let publics: Vec<_> = pdb.publics.iter().map(|(&rva, names)| serde_json::json!({
            "rva": rva,
            "names": names.iter().map(|(name, code)| serde_json::json!({"name": name, "code_or_function": code})).collect::<Vec<_>>(),
            "in_code": image.is_code_rva(rva),
        })).collect();
        let procs: Vec<_> = pdb
            .procs
            .iter()
            .map(|(&rva, (len, name))| {
                serde_json::json!({
                    "rva": rva, "name": name, "length": len, "in_code": image.is_code_rva(rva),
                })
            })
            .collect();
        let record = serde_json::json!({
            "schema": 1,
            "label": label,
            "bitness": if image.is_64_bit() { 64 } else { 32 },
            "image_sha256": Sha256::digest(file_bytes).iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "time_date_stamp": image.time_date_stamp(),
            "size_of_image": image.size_of_image(),
            "pdb_key": super::pdb_key(image),
            "summary": {
                "oracle_pdb_functions": measured.pdb_functions,
                "at_start": measured.at_start,
                "at_all": measured.at_all,
                "missed_no_table": measured.missed_no_table,
                "missed_at_fragment": measured.missed_at_fragment,
                "missed_reader_bug": measured.missed_reader_bug,
                "decision2a_functions": reference.len(),
                "decision2a_at_start": reference.intersection(&starts).count(),
                "map_functions": map.functions().len(),
                "candidates": map.candidates().len(),
            },
            "references": refs,
            "pdb_publics": publics,
            "pdb_procedures": procs,
            "table_starts": tables,
            "map_functions": map_functions(map),
            "map_candidates": map_candidates(map),
            "map_diagnostics": map.diagnostics().to_string(),
            "without_x86_discovery": main.map(|main| serde_json::json!({
                "functions": map_functions(main),
                "candidates": map_candidates(main),
                "diagnostics": main.diagnostics().to_string(),
            })),
        });
        // Width prefixes prevent x64 and x86 tests, which may run in
        // parallel, from sharing a filename. The label cannot escape root.
        let safe: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let target = root.join(format!(
            "{}-{safe}.json",
            if image.is_64_bit() { "x64" } else { "x86" }
        ));
        std::fs::create_dir_all(&root).expect("create RDEX_FUNCTIONMAP_AUDIT directory");
        let temporary = target.with_extension("json.part");
        let file = std::fs::File::create(&temporary).expect("create function-map audit record");
        serde_json::to_writer_pretty(file, &record).expect("write function-map audit record");
        std::fs::rename(&temporary, &target).expect("publish function-map audit record");
        eprintln!("function-map audit: {}", target.display());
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
        m.reference_starts = reference.keys().copied().collect();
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

        // Wave 6 task 11b: what discovery alone names, by source. A start
        // with any table's evidence is the table's; one with only a call or
        // a relocated pointer behind it is discovery's, charged to the call
        // when both (the walk runs first).
        for function in map.functions() {
            let only_discovery = function.evidence.iter().all(|e| {
                matches!(
                    e,
                    Evidence::DirectCall { .. }
                        | Evidence::RelocatedPointer { .. }
                        | Evidence::DelayLoadStub { .. }
                )
            });
            if !only_discovery {
                continue;
            }
            let has = |f: &dyn Fn(&Evidence) -> bool| function.evidence.iter().any(f);
            let source = if has(&|e| matches!(e, Evidence::DelayLoadStub { .. })) {
                SOURCE_DELAY_STUB
            } else if has(&|e| matches!(e, Evidence::DirectCall { .. })) {
                SOURCE_CALL
            } else {
                SOURCE_RELOCATION
            };
            if reference.contains_key(&function.start) {
                *m.discovered_true.entry(source).or_default() += 1;
            } else if pdb.cannot_judge(function.start) {
                *m.discovered_unjudged.entry(source).or_default() += 1;
            } else {
                m.discovered_false.entry(source).or_default().push(format!(
                    "{label} {:#x} ({:?})",
                    function.start, function.evidence
                ));
                m.discovered_false_at
                    .entry(source)
                    .or_default()
                    .push(function.start);
            }
        }
        // Every PDB function a DIR64 pointer outside code names — read here
        // from the relocation blocks, not through the map — is a start.
        let candidates: BTreeSet<u32> = map.candidates().iter().map(|c| c.start).collect();
        for rva in relocated_code_targets(image) {
            if !reference.contains_key(&rva) {
                continue;
            }
            m.relocated_pdb_functions += 1;
            if !starts.contains(&rva) && !candidates.contains(&rva) {
                m.relocated_missed.push(format!(
                    "{label}: RVA {rva:#x} ({:?}) is named by a relocated pointer in read-only data and is neither a start nor a candidate",
                    pdb.names_at(rva)
                ));
            }
        }
        for rva in relocated_code_targets_broad(image) {
            if reference.contains_key(&rva) && !starts.contains(&rva) && !candidates.contains(&rva)
            {
                m.relocated_broad_missed.push(format!(
                    "{label}: RVA {rva:#x} ({:?}) is named by a DIR64 pointer in a non-code section the site rules exclude",
                    pdb.names_at(rva)
                ));
            }
        }

        // The candidate tier's precision, by source. A candidate is an
        // address the map could **not** prove, so one that is already a
        // start is a contradiction, not a duplicate (re-review N1).
        for candidate in map.candidates() {
            if map.function_starting_at(candidate.start).is_some() {
                m.candidates_that_are_starts.push(format!(
                    "{label} {:#x} {:?}",
                    candidate.start, candidate.evidence
                ));
            }
        }
        for candidate in map.candidates() {
            let source = if candidate
                .evidence
                .iter()
                .any(|e| matches!(e, Evidence::RelocatedPointer { .. }))
            {
                SOURCE_RELOCATION
            } else {
                SOURCE_CALL
            };
            if reference.contains_key(&candidate.start) {
                *m.candidates_true.entry(source).or_default() += 1;
            } else if !pdb.cannot_judge(candidate.start) {
                *m.candidates_false.entry(source).or_default() += 1;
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
            let class = if matches!(function.name, Name::ImportThunk { .. }) {
                NAME_CLASS_THUNK
            } else if names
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
            // The scope funclets as `pe_seh` reads them (name, shape or
            // structure — wave 6 task 11b), held by `pe_seh_host_oracle.rs`
            // to `dumpbin /unwindinfo`; the C++ funclets as before.
            let seh = rdex::read_pe_seh_targets(image)
                .map(|t| t.seeds(image).0)
                .map_err(|e| anyhow::anyhow!("{e:#}"));
            for seeds in [
                seh.map(|s| (s, rdex::Diagnostics::new())),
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
            } else if has(&|e| matches!(e, Evidence::Seed(EntryKind::SeHandler)))
                && let Some(handler) = eh_handler_thunk_target(image, start)
            {
                m.eh_thunk_handlers.insert(handler);
                Some(FALSE_START_EH_THUNK)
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
            } else if pdb.cannot_judge(start) {
                Some(FALSE_START_UNJUDGED)
            } else {
                None
            };
            match class {
                Some(class) => tally(&mut m.false_starts, class, example),
                None => {
                    m.unexplained.push(example);
                    m.unexplained_at.push(start);
                }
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
        let bytes = image.image().to_flat();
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

    /// The handler an x86 `__ehhandler$` thunk at `rva` jumps to, or `None`
    /// when the bytes there are not one (review I3; task PAD, D2). Read here
    /// from the bytes; no name is consulted.
    ///
    /// The thunk is `mov eax, <FuncInfo>` (`B8 imm32`) immediately followed
    /// by `jmp rel32` (`E9`) to the image's C++ frame handler, within the
    /// first 0x40 bytes of the entry — with a `/GS` cookie check in front of
    /// it or with nothing in front of it. Task 11b's recogniser required the
    /// `/GS` preamble (`8B 54 24 08 8D 42 0C`), which 258 of Chromium x86's
    /// 283 thunks do not have (task 11d, D2); what every one of the 283 does
    /// have is the pair itself, so the pair is what is read. It is held
    /// tight by what makes it an `__ehhandler$` thunk rather than any
    /// `mov eax; jmp`: the immediate is an address in the image whose first
    /// dword is a C++ `FuncInfo` magic (`0x19930520..=0x19930522`; all 283
    /// on Chromium x86), and the jump lands on a code RVA (all 283). The
    /// guard task 11d proposed besides — that the target resolve to a C++
    /// frame handler through `resolve_handler_kind` — does **not** hold on
    /// Chromium x86: its one target, `0x07d5bc70`, is x86 `__CxxFrameHandler3`
    /// (`55 8b ec 83 ec 08 53 56 57 fc 89 45 fc`), and the shape table is
    /// x64's, so it resolves to nothing. What stands in for it is
    /// [`EH_THUNK_HANDLERS_CAP`]: one handler per image.
    pub(super) fn eh_handler_thunk_target(image: &PeImage, rva: u32) -> Option<u32> {
        let bytes = image.image().to_flat();
        let at = rva as usize;
        let word = |va: u32| {
            let rva = u64::from(va).checked_sub(image.base())?;
            let rva = usize::try_from(rva).ok()?;
            bytes
                .get(rva..rva + 4)
                .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        };
        for probe in at..at + 0x40 {
            let window = bytes.get(probe..probe + 10)?;
            if window[0] != 0xB8 || window[5] != 0xE9 {
                continue;
            }
            let func_info = u32::from_le_bytes(window[1..5].try_into().unwrap());
            let jump = i32::from_le_bytes(window[6..10].try_into().unwrap());
            let Ok(handler) = u32::try_from(probe as i64 + 10 + i64::from(jump)) else {
                continue;
            };
            // The magic is the low 29 bits; `bbtFlags` are the top three
            // (fix round 1, m7 — `pe_cxx_eh` reads it so).
            let is_func_info = word(func_info).is_some_and(|first| {
                (rdex::pe_cxx_eh::EH_MAGIC_NUMBER1..=rdex::pe_cxx_eh::EH_MAGIC_NUMBER3)
                    .contains(&(first & 0x1FFF_FFFF))
            });
            // A pair that fails the checks is not the thunk's tail; the scan
            // goes on (fix round 1, m7).
            if is_func_info && image.is_code_rva(handler) {
                return Some(handler);
            }
        }
        None
    }

    /// How many of the map's SafeSEH starts are `__ehhandler$` thunks by
    /// their bytes alone ([`eh_handler_thunk_target`]) — the members of
    /// [`FALSE_START_EH_THUNK`] before a PDB says which of them it flags a
    /// function. Task HOS: what an image with no PDB leaves unmeasured.
    pub(super) fn eh_thunks_by_bytes(image: &PeImage, map: &FunctionMap) -> usize {
        map.functions()
            .iter()
            .filter(|f| {
                f.evidence
                    .iter()
                    .any(|e| matches!(e, Evidence::Seed(EntryKind::SeHandler)))
                    && eh_handler_thunk_target(image, f.start).is_some()
            })
            .count()
    }

    /// [`EH_THUNK_HANDLERS_CAP`] on one image's measure: `None` when its
    /// `__ehhandler$` thunks jump to at most that many distinct handlers, or
    /// the red line naming every handler they jump to.
    pub(super) fn eh_thunk_handler_red(label: &str, m: &Measure) -> Option<String> {
        (m.eh_thunk_handlers.len() > EH_THUNK_HANDLERS_CAP).then(|| {
            format!(
                "{label}: the __ehhandler$ thunks jump to {} distinct handlers, above EH_THUNK_HANDLERS_CAP ({EH_THUNK_HANDLERS_CAP}) — an image links one C++ frame handler, so a second is a thunk the rule should not have accepted: {:#x?}",
                m.eh_thunk_handlers.len(),
                m.eh_thunk_handlers
            )
        })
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

    /// Wave 6 task 11b: one module's discovery figures, and the map's own
    /// `PE0114` summary of what it took and rejected.
    pub(super) fn print_discovery(label: &str, map: &FunctionMap, m: &Measure) {
        eprintln!(
            "  candidates (never starts): PDB functions {:?}, not {:?}",
            m.candidates_true, m.candidates_false
        );
        eprintln!(
            "  discovery: PDB functions only discovery names {:?}; false {:?}; in code the PDB cannot judge {:?}; PDB functions a relocated pointer in read-only data names {}, neither start nor candidate {}",
            m.discovered_true,
            m.discovered_false
                .iter()
                .map(|(k, v)| (k, v.len()))
                .collect::<Vec<_>>(),
            m.discovered_unjudged,
            m.relocated_pdb_functions,
            m.relocated_missed.len()
        );
        eprintln!(
            "  the site rules' cost: {} PDB function(s) a DIR64 pointer in any non-code section names are neither a start nor a candidate{}",
            m.relocated_broad_missed.len(),
            m.relocated_broad_missed
                .first()
                .map(|e| format!(" — {e}"))
                .unwrap_or_default()
        );
        // What the exception handlers and scope tables alone name.
        let reference = m.reference_starts.clone();
        let seh_only: Vec<u32> = map
            .functions()
            .iter()
            .filter(|f| {
                f.evidence.iter().all(|e| {
                    matches!(
                        e,
                        Evidence::Seed(
                            rdex::pe_seeds::EntryKind::ExceptionHandler
                                | rdex::pe_seeds::EntryKind::ScopeFilter
                                | rdex::pe_seeds::EntryKind::ScopeHandler
                        )
                    )
                })
            })
            .map(|f| f.start)
            .collect();
        eprintln!(
            "  seh: {} starts only a handler or a scope table names, {} of them PDB functions",
            seh_only.len(),
            seh_only.iter().filter(|s| reference.contains(s)).count()
        );
        for entry in map.diagnostics().by_code("PE0114") {
            eprintln!("  {label}: {}", entry.message);
        }
        for entry in map.diagnostics().by_code("PE0115") {
            eprintln!("  {label}: {}", entry.message);
        }
        for list in m.discovered_false.values() {
            for e in list.iter().take(10) {
                eprintln!("  DISCOVERED FALSE {e}");
            }
        }
        for e in m.relocated_missed.iter().take(10) {
            eprintln!("  RELOCATED MISSED {e}");
        }
    }

    /// X86-FINALLY decision 2a: the reference the x86 leg measures both
    /// maps against. A PDB function (a procedure, or a public flagged code
    /// or function), and also a PDB public at the exact start that carries
    /// no flag: kernelbase's `__ResourceCallEnum{Lang,Name,Type}Routine@N`
    /// are real stdcall assembly functions whose publics are unflagged, and
    /// ntdll's `_LdrxCallInitRoutine@16`, `__ffexpm1` and `__rtpiby2` too.
    pub(super) fn x86_reference(pdb: &Pdb, image: &PeImage) -> BTreeSet<u32> {
        let mut out: BTreeSet<u32> = pdb.functions(image).into_keys().collect();
        out.extend(
            pdb.publics
                .keys()
                .copied()
                .filter(|&rva| image.is_code_rva(rva)),
        );
        out
    }

    /// Decision 2b's family: the x87/SSE2 math dispatch helpers of the CRT
    /// (`_CI*`, `*_default`, `*_pentium4`, `__ctrandisp*`), by their PDB
    /// names, with the x86 C decoration's leading underscore or not.
    fn math_family(name: &str) -> bool {
        name.starts_with("_CI")
            || name.starts_with("__CI")
            || name.ends_with("_default")
            || name.ends_with("_pentium4")
            || name.starts_with("__ctrandisp")
            || name.starts_with("_ctrandisp")
    }

    /// The x87 transcendental helpers the dispatch family enters (`__fF*`:
    /// ntdll's `__fFATN2`, ucrtbase's `__fFSINH`, `__fFTANH`). Read only for
    /// the shared bodies of decision 2b ("and the shared bodies they
    /// enter"): a label every call of which comes from one of them.
    fn math_helper(name: &str) -> bool {
        name.starts_with("__fF")
    }

    /// Decision 2b's named class, "an x87/SSE2 math dispatch internal label
    /// reached by call": the PDB function `rva` lies inside, or follows
    /// with no stated end, is of [`math_family`]. The label is that
    /// function's name and the offset, for the print.
    pub(super) fn math_label(
        pdb: &Pdb,
        functions: &BTreeMap<u32, Option<u32>>,
        rva: u32,
    ) -> Option<String> {
        let (&start, &end) = functions.range(..rva).next_back()?;
        if end.is_some_and(|end| rva >= end) {
            return None;
        }
        pdb.names_at(start)
            .into_iter()
            .find(|name| math_family(name))
            .map(|name| format!("{name}+{:#x}", rva - start))
    }

    /// Whether only x86 discovery's sources stand behind `function`: a call
    /// target, a relocated pointer, a code immediate or a jump thunk's
    /// target, no table.
    fn discovered_only(function: &rdex::function_map::Function) -> bool {
        function.evidence.iter().all(|e| {
            matches!(
                e,
                Evidence::DirectCall { .. }
                    | Evidence::RelocatedPointer { .. }
                    | Evidence::CodeImmediate { .. }
                    | Evidence::JumpThunkTarget { .. }
            )
        })
    }

    /// Precision and recall at start, in parts per million, rounded down,
    /// with the counts behind them: a start is true when `reference`
    /// (decision 2a) holds it, and recall is of the PDB `functions` (an
    /// unflagged public counts when a map starts there, and is not a
    /// function a map must find). `(precision, recall, true starts,
    /// starts, functions found, functions)`.
    fn start_pr(
        starts: &BTreeSet<u32>,
        reference: &BTreeSet<u32>,
        functions: &BTreeMap<u32, Option<u32>>,
    ) -> (u64, u64, usize, usize, usize, usize) {
        let tp = starts.intersection(reference).count();
        let found = starts.iter().filter(|s| functions.contains_key(s)).count();
        (
            1_000_000 * tp as u64 / starts.len().max(1) as u64,
            1_000_000 * found as u64 / functions.len().max(1) as u64,
            tp,
            starts.len(),
            found,
            functions.len(),
        )
    }

    /// X86-FINALLY decision 2a-2c on one SysWOW64 image, `map` beside `main`
    /// (the same build without x86 discovery: FACTS 29's map). Discovery's
    /// starts that are no PDB function are judged here and taken out of
    /// `m`'s unexplained and discovered-false lists: those decision 2a counts
    /// as functions pass, the math labels count against the image's
    /// [`X86_MATH_LABEL_CAPS`], any other against
    /// [`X86_DISCOVERY_FALSE_START_CAP`]. Then the per-image precision and
    /// recall floors of [`X86_START_PR_FLOORS`]. A start with a table's
    /// evidence keeps the table classes of [`measure`].
    pub(super) fn x86_discovery_red(
        label: &str,
        image: &PeImage,
        map: &FunctionMap,
        main: &FunctionMap,
        pdb: &Pdb,
        m: &mut Measure,
    ) -> Vec<String> {
        let mut red = Vec::new();
        let reference = x86_reference(pdb, image);
        let functions = pdb.functions(image);
        let mut judged: BTreeSet<u32> = BTreeSet::new();
        let mut math: Vec<String> = Vec::new();
        let mut math_at: Vec<u32> = Vec::new();
        let mut other: Vec<String> = Vec::new();
        for function in map.functions().iter().filter(|f| discovered_only(f)) {
            if functions.contains_key(&function.start) {
                continue;
            }
            judged.insert(function.start);
            if reference.contains(&function.start) {
                continue;
            }
            let example = format!(
                "{label} {:#x} {:?}",
                function.start,
                function
                    .evidence
                    .iter()
                    .map(|e| format!("{e:?}"))
                    .collect::<Vec<_>>()
            );
            // The class also holds the shared bodies the family enters: a
            // label whose recorded calls all come from a family function or
            // from one of the x87 helpers the family dispatches to
            // ([`math_helper`]: ucrtbase's `__fFSINH` and `__fFTANH` call
            // three labels in the shared body after `__rtfortnhinf`). The map
            // records the first call site per source, so this reads that site;
            // a label also called from elsewhere is classed by its first call.
            let entered = || -> Option<String> {
                let mut from = None;
                for e in &function.evidence {
                    let Evidence::DirectCall { site } = e else {
                        return None;
                    };
                    let (&caller, &end) = functions.range(..=*site).next_back()?;
                    if end.is_some_and(|end| *site >= end) {
                        return None;
                    }
                    from = Some(
                        pdb.names_at(caller)
                            .into_iter()
                            .find(|name| math_family(name) || math_helper(name))?
                            .to_string(),
                    );
                }
                from.map(|caller| format!("a shared body entered from {caller}"))
            };
            match math_label(pdb, &functions, function.start).or_else(entered) {
                Some(name) => {
                    math.push(format!("{example} in {name}"));
                    math_at.push(function.start);
                }
                None => {
                    let place = |at: u32| {
                        functions
                            .range(..=at)
                            .next_back()
                            .map(|(&s, &e)| (s, e, pdb.names_at(s)))
                    };
                    let callers: Vec<_> = function
                        .evidence
                        .iter()
                        .filter_map(|e| match e {
                            Evidence::DirectCall { site } => Some((*site, place(*site))),
                            _ => None,
                        })
                        .collect();
                    other.push(format!(
                        "{example} after {:?}, called from {callers:?}",
                        place(function.start)
                    ));
                }
            }
        }
        // What this judgement holds leaves the table classes' lists.
        let mut keep = m.unexplained_at.iter().map(|at| !judged.contains(at));
        m.unexplained.retain(|_| keep.next().unwrap_or(true));
        m.unexplained_at.retain(|at| !judged.contains(at));
        for (source, list) in &mut m.discovered_false {
            if let Some(at) = m.discovered_false_at.get_mut(source) {
                let mut keep = at.iter().map(|at| !judged.contains(at));
                list.retain(|_| keep.next().unwrap_or(true));
                at.retain(|at| !judged.contains(at));
            }
        }
        m.discovered_false.retain(|_, list| !list.is_empty());
        let math_set: &[u32] = X86_MATH_LABEL_CAPS
            .iter()
            .find(|(module, _)| *module == label)
            .map_or(&[], |(_, set)| set);
        let math_cap = math_set.len();
        let (outside, gone) = super::math_label_set_check(&math_at, math_set);
        if !gone.is_empty() {
            eprintln!(
                "wow64 {label}: X86_MATH_LABEL_CAPS members no longer a start (remove them from the set): {gone:#x?}"
            );
        }
        if !outside.is_empty() {
            let lines: Vec<&String> = math
                .iter()
                .zip(&math_at)
                .filter(|(_, at)| outside.contains(at))
                .map(|(line, _)| line)
                .collect();
            red.push(format!(
                "wow64 {label}: {} x87/SSE2 math dispatch label start(s) outside the image's X86_MATH_LABEL_CAPS set: {lines:?}",
                outside.len()
            ));
        }
        eprintln!(
            "wow64 {label}: x86 discovery starts no PDB function names: {} decision 2a counts as functions, {} x87/SSE2 math dispatch label(s) (cap {math_cap}), {} other (cap {X86_DISCOVERY_FALSE_START_CAP})",
            judged.len() - math.len() - other.len(),
            math.len(),
            other.len()
        );
        for line in math.iter().chain(&other) {
            eprintln!("  {line}");
        }
        if math.len() > math_cap {
            red.push(format!(
                "wow64 {label}: {} x87/SSE2 math dispatch labels are starts, above X86_MATH_LABEL_CAPS {math_cap}: {math:?}",
                math.len()
            ));
        }
        if other.len() > X86_DISCOVERY_FALSE_START_CAP {
            red.push(format!(
                "wow64 {label}: {} x86 discovery starts are neither a function of decision 2a's reference nor a math label (X86_DISCOVERY_FALSE_START_CAP {X86_DISCOVERY_FALSE_START_CAP}): {:?}",
                other.len(),
                &other[..other.len().min(8)]
            ));
        }
        let starts: BTreeSet<u32> = map.functions().iter().map(|f| f.start).collect();
        let main_starts: BTreeSet<u32> = main.functions().iter().map(|f| f.start).collect();
        let (p, r, tp, n, found, all) = start_pr(&starts, &reference, &functions);
        let (main_p, main_r, main_tp, main_n, main_found, _) =
            start_pr(&main_starts, &reference, &functions);
        eprintln!(
            "wow64 {label}: at start against decision 2a: this map P {p} R {r} per million ({tp} of {n} starts true, {found} of {all} PDB functions); FACTS 29's map without x86 discovery P {main_p} R {main_r} ({main_tp} of {main_n}, {main_found} of {all})"
        );
        match X86_START_PR_FLOORS
            .iter()
            .find(|(module, _, _)| *module == label)
        {
            Some(&(_, p_floor, r_floor)) => {
                if p < p_floor || r < r_floor {
                    red.push(format!(
                        "wow64 {label}: precision {p} and recall {r} per million at start, below the floors {p_floor} and {r_floor} (X86_START_PR_FLOORS; FACTS 29's map: {main_p} and {main_r})"
                    ));
                }
            }
            None => red.push(format!(
                "wow64 {label}: no X86_START_PR_FLOORS row (precision {p}, recall {r} per million)"
            )),
        }
        red
    }

    /// The discovery caps, over a measurement: no start only discovery
    /// names may be one the PDB does not call a function, and every PDB
    /// function a relocated pointer outside code names must be a start.
    /// `cost_cap` is the [`BROAD_RELOCATED_MISSED_CAP`] for an image this
    /// repository controls, and `None` for one it does not (`vectre.exe`):
    /// that leg prints the site rules' cost and cannot move the ratchet
    /// (fix round 3).
    pub(super) fn discovery_red(m: &Measure, cost_cap: Option<usize>) -> Vec<String> {
        let mut red = Vec::new();
        if !m.candidates_that_are_starts.is_empty() {
            red.push(format!(
                "{} candidate(s) are also starts of the same map, which `FunctionMap::candidates` says cannot happen (re-review N1): {:?}",
                m.candidates_that_are_starts.len(),
                &m.candidates_that_are_starts[..m.candidates_that_are_starts.len().min(5)]
            ));
        }
        for (source, list) in &m.discovered_false {
            if list.len() > DISCOVERED_FALSE_START_CAP {
                red.push(format!(
                    "{} starts only \"{source}\" names are not PDB functions (DISCOVERED_FALSE_START_CAP {DISCOVERED_FALSE_START_CAP}): {:?}",
                    list.len(),
                    &list[..list.len().min(5)]
                ));
            }
        }
        if cost_cap.is_some_and(|cap| m.relocated_broad_missed.len() > cap) {
            red.push(format!(
                "{} PDB functions a DIR64 pointer in any non-code section names are neither a start nor a candidate (BROAD_RELOCATED_MISSED_CAP {BROAD_RELOCATED_MISSED_CAP}) — what the writable-site and loader-written rules cost: {:?}",
                m.relocated_broad_missed.len(),
                &m.relocated_broad_missed[..m.relocated_broad_missed.len().min(5)]
            ));
        }
        if m.relocated_missed.len() > RELOCATED_MISSED_CAP {
            red.push(format!(
                "{} PDB functions a relocated pointer outside code names are not starts (RELOCATED_MISSED_CAP {RELOCATED_MISSED_CAP}): {:?}",
                m.relocated_missed.len(),
                &m.relocated_missed[..m.relocated_missed.len().min(5)]
            ));
        }
        red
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
    // Task HOS fix round 1: every module not compared, named at once in the
    // one failure below rather than one per strict run.
    let mut not_compared: Vec<String> = Vec::new();
    for path in REFERENCE_MODULES {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) => {
                eprintln!("not compared: {failure}");
                not_compared.push(failure.to_string());
                continue;
            }
        };
        let image = rdex::PeImage::load(&bytes).unwrap();
        let pdb_path = match store_pdb(&image) {
            Ok(pdb) => pdb,
            Err(why) => {
                eprintln!("not compared: {path}: {why}");
                not_compared.push(format!("{path} ({why})"));
                continue;
            }
        };
        let started = std::time::Instant::now();
        let map = map_without_pdb(&image);
        let built = started.elapsed();
        let pdb = read_pdb(&pdb_path);
        let label = path.rsplit('\\').next().unwrap_or(path);
        let m = measure(label, &image, &map, &pdb);
        audit_image(label, &image, &bytes, &map, None, &pdb, &m);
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
        print_discovery(label, &map, &m);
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
        for (source, count) in m.discovered_true {
            *total.discovered_true.entry(source).or_default() += count;
        }
        for (source, list) in m.discovered_false {
            total
                .discovered_false
                .entry(source)
                .or_default()
                .extend(list);
        }
        total.relocated_missed.extend(m.relocated_missed);
        total
            .relocated_broad_missed
            .extend(m.relocated_broad_missed);
        total
            .candidates_that_are_starts
            .extend(m.candidates_that_are_starts);
        total.relocated_pdb_functions += m.relocated_pdb_functions;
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
    eprintln!(
        "TOTAL discovery: PDB functions only discovery names {:?}; starts only discovery names that the PDB does not {:?}; PDB functions a relocated pointer outside code names {}, of them not starts {}",
        total.discovered_true,
        total
            .discovered_false
            .iter()
            .map(|(k, v)| (k, v.len()))
            .collect::<Vec<_>>(),
        total.relocated_pdb_functions,
        total.relocated_missed.len()
    );
    if compared < MIN_COMPARED {
        skip(&format!(
            "only {compared} of the x64 reference modules have their PDB in the symbol store (MIN_COMPARED is {MIN_COMPARED}); not compared: {}",
            not_compared.join("; ")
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
        (NAME_CLASS_THUNK, NAME_THUNK_CAP),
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
    red.extend(discovery_red(&total, Some(BROAD_RELOCATED_MISSED_CAP)));
    for (source, floor) in [
        (SOURCE_CALL, CALL_RECOVERED_FLOOR),
        (SOURCE_RELOCATION, RELOCATION_RECOVERED_FLOOR),
        (SOURCE_DELAY_STUB, DELAY_STUB_RECOVERED_FLOOR),
    ] {
        let count = total.discovered_true.get(source).copied().unwrap_or(0);
        if count < floor {
            red.push(format!(
                "{count} PDB functions only \"{source}\" names, below its floor {floor}"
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
    let mut candidate_red: Vec<String> = Vec::new();
    // `(module, its floor, what it measured)`, per module: see
    // `X86_COVERAGE_RATCHETS`.
    let mut coverage: Vec<(String, usize, usize)> = Vec::new();
    // Task HOS: every module the leg could not compare, and every one of
    // those with `__ehhandler$` thunks the PDB would have judged.
    let mut not_compared: Vec<String> = Vec::new();
    let mut eh_unmeasured: Vec<String> = Vec::new();
    let mut eh_thunks_measured = 0usize;
    for path in WOW64_MODULES {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) => {
                eprintln!("not compared: {failure}");
                not_compared.push(failure.to_string());
                continue;
            }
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
        // Wave 6 task 11b pinned "no x86 start carries a call as its
        // evidence". X86-RECALL superseded it (a call target the decision
        // rules accept is a start, `Evidence::DirectCall`), and X86-FINALLY
        // replaces it with what the PDB says of each such start: decision
        // 2a-2c, held below by `x86_discovery_red`.
        let pdb_path = match store_pdb(&image) {
            Ok(pdb) => pdb,
            Err(why) => {
                // Task HOS: the class the PDB would judge, read from the
                // bytes alone, so what went unmeasured is counted, not
                // guessed.
                let thunks = eh_thunks_by_bytes(&image, &map);
                eprintln!(
                    "{path}: {} functions, none with an extent, {} unproven candidates, {} __ehhandler$ thunks by their bytes; not compared: {why}",
                    map.functions().len(),
                    map.candidates().len(),
                    thunks
                );
                not_compared.push(format!("{path} ({why})"));
                if thunks > 0 {
                    eh_unmeasured.push(format!("{path}: {thunks} thunks"));
                }
                continue;
            }
        };
        let pdb = read_pdb(&pdb_path);
        let label = path.rsplit('\\').next().unwrap_or(path);
        let mut m = measure(&format!("wow64 {label}"), &image, &map, &pdb);
        // X86-FINALLY: discovery's own starts are judged by decision 2a-2c
        // (per-image precision and recall, the math-label class and its cap,
        // every other false start capped at 0), not by the table classes.
        let main = rdex::function_map::FunctionMap::of_with_type_recovery_with(
            &image,
            &rdex::function_map::FunctionMapOptions::new().without_x86_discovery(),
        )
        .expect("an uncancelled build");
        candidate_red.extend(x86_discovery_red(label, &image, &map, &main, &pdb, &mut m));
        audit_image(label, &image, &bytes, &map, Some(&main), &pdb, &m);
        // The candidate tier's precision against the PDB.
        let reference = pdb.functions(&image);
        let (true_candidates, false_candidates) = map
            .candidates()
            .iter()
            .partition::<Vec<_>, _>(|c| reference.contains_key(&c.start));
        eprintln!(
            "wow64 {label}: {} candidates (refusal records since X86-RECALL): {} PDB functions, {} not ({:.1}% are functions); were the functions starts, the start coverage would rise from {} to {} of {}",
            map.candidates().len(),
            true_candidates.len(),
            false_candidates.len(),
            100.0 * true_candidates.len() as f64 / map.candidates().len().max(1) as f64,
            m.at_start,
            m.at_start + true_candidates.len(),
            m.pdb_functions
        );
        for c in false_candidates.iter().take(8) {
            eprintln!("  false candidate {:#x} {:?}", c.start, c.evidence);
        }
        if let Some((_, true_cap, cap)) =
            X86_CANDIDATE_RATCHETS.iter().find(|(m, _, _)| *m == label)
        {
            if true_candidates.len() > *true_cap {
                candidate_red.push(format!(
                    "wow64 {label}: {} candidates the PDB calls functions (refusals of real functions), above the cap {true_cap}",
                    true_candidates.len()
                ));
            }
            if false_candidates.len() > *cap {
                candidate_red.push(format!(
                    "wow64 {label}: {} false candidates, above the cap {cap}",
                    false_candidates.len()
                ));
            }
        }
        candidate_red.extend(discovery_red(&m, Some(BROAD_RELOCATED_MISSED_CAP)));
        candidate_red.extend(eh_thunk_handler_red(&format!("wow64 {label}"), &m));
        let eh_thunks = m
            .false_starts
            .get(FALSE_START_EH_THUNK)
            .map_or(0, |(count, _)| *count);
        eh_thunks_measured += eh_thunks;
        eprintln!(
            "wow64 {label}: {eh_thunks} __ehhandler$ thunks against the PDB, jumping to {} distinct handler(s) {:#x?} (EH_THUNK_HANDLERS_CAP {EH_THUNK_HANDLERS_CAP})",
            m.eh_thunk_handlers.len(),
            m.eh_thunk_handlers
        );
        compared += 1;
        pdb_functions += m.pdb_functions;
        at_start += m.at_start;
        unexplained += m.unexplained.len();
        if let Some((_, floor)) = X86_COVERAGE_RATCHETS.iter().find(|(l, _)| *l == label) {
            coverage.push((
                label.to_string(),
                *floor,
                1000 * m.at_start / m.pdb_functions.max(1),
            ));
        }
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
    // Task HOS: a leg that compared fewer modules than its floor for want of
    // PDBs has not measured what its ratchets claim; under the strict
    // variable that is a failure naming every module it did not compare.
    // Until this floor the leg read zero for five of its six modules on the
    // gate's store and stayed green.
    let mut unmeasured: Vec<String> = Vec::new();
    if compared < X86_MIN_COMPARED {
        unmeasured.push(format!(
            "the x86 leg compared {compared} of the {} SysWOW64 modules with a PDB (X86_MIN_COMPARED is {X86_MIN_COMPARED}); not compared: {}",
            WOW64_MODULES.len(),
            not_compared.join("; ")
        ));
    }
    // Task HOS: the zero-cap on what the `__ehhandler$` class could not
    // measure — an image with thunks and no PDB is an image
    // `EH_THUNK_HANDLERS_CAP` was not held on. Reported with the floor, in
    // one failure, so a store missing PDBs is told both at once.
    if eh_unmeasured.len() > EH_THUNK_UNMEASURED_CAP {
        unmeasured.push(format!(
            "{} SysWOW64 image(s) have __ehhandler$ thunks and no PDB to judge them, above EH_THUNK_UNMEASURED_CAP ({EH_THUNK_UNMEASURED_CAP}): {}",
            eh_unmeasured.len(),
            eh_unmeasured.join("; ")
        ));
    }
    if !unmeasured.is_empty() {
        skip(&unmeasured.join("\n"));
    }
    if compared == 0 {
        return;
    }
    eprintln!(
        "x86: {compared} of {} modules compared with a PDB (floor {X86_MIN_COMPARED}); __ehhandler$ thunks measured {eh_thunks_measured}, on images with no PDB {}",
        WOW64_MODULES.len(),
        eh_unmeasured.len()
    );
    let per_mille = 1000 * at_start / pdb_functions.max(1);
    eprintln!(
        "x86 TOTAL over {compared} DLLs: PDB {pdb_functions} functions, {at_start} at the right start ({per_mille} per mille) from SafeSEH, Guard CF, exports and the header alone; unexplained false starts {unexplained}"
    );
    for (module, floor, measured) in &coverage {
        if measured < floor {
            candidate_red.push(format!(
                "wow64 {module}: coverage {measured} per mille, below its floor {floor}"
            ));
        }
    }
    assert!(
        coverage.iter().any(|(module, _, _)| module == "ntdll.dll"),
        "the x86 leg compared {compared} modules and none was ntdll.dll, whose floor is X86_COVERAGE_AT_START_FLOOR ({X86_COVERAGE_AT_START_FLOOR})"
    );
    assert!(
        unexplained.saturating_sub(UNEXPLAINED_FALSE_START_CAP) == 0,
        "x86: {unexplained} false starts are unexplained"
    );
    assert!(candidate_red.is_empty(), "{}", candidate_red.join("\n"));
}

/// Task HOS: `symbol_store::GATE_IMAGES` — the list `cargo xtask gate`'s
/// pre-flight checks the store against — is exactly the union of the
/// images the PDB legs compare, both ways (fix round 1). A module a leg
/// gains without an entry there would be found missing twenty minutes in
/// instead of at `[1/6]`; an entry no leg reads would make the pre-flight
/// demand a PDB nothing measures. `POINTER_TABLES_MODULES` is held to that
/// file's own lists by `pointer_tables_host_oracle.rs`.
#[test]
fn the_preflight_image_list_is_the_union_of_what_the_legs_compare() {
    use std::collections::BTreeSet;
    let listed: BTreeSet<&str> = symbol_store::GATE_IMAGES.iter().copied().collect();
    assert_eq!(
        listed.len(),
        symbol_store::GATE_IMAGES.len(),
        "symbol_store::GATE_IMAGES lists an image twice"
    );
    let read: BTreeSet<&str> = REFERENCE_MODULES
        .iter()
        .chain(WOW64_MODULES)
        .chain(HELD_OUT_MODULES)
        .chain(symbol_store::POINTER_TABLES_MODULES)
        .copied()
        .collect();
    let unlisted: Vec<&&str> = read.difference(&listed).collect();
    let unread: Vec<&&str> = listed.difference(&read).collect();
    assert!(
        unlisted.is_empty() && unread.is_empty(),
        "symbol_store::GATE_IMAGES is not the union of the legs' images. Compared by a leg and not listed, so the pre-flight does not check their PDBs: {unlisted:?}. Listed and read by no leg, so the pre-flight demands a PDB nothing measures: {unread:?}"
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
    // Task HOS: a module this leg could not compare — not on this host, or
    // no PDB with its key — is named, all of them in one failure under the
    // strict variable, rather than left for the floors below to notice as a
    // smaller count.
    let mut not_compared: Vec<String> = Vec::new();
    for path in REFERENCE_MODULES {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) => {
                eprintln!("not compared: {failure}");
                not_compared.push(failure.to_string());
                continue;
            }
        };
        let image = rdex::PeImage::load(&bytes).unwrap();
        let pdb_path = match store_pdb(&image) {
            Ok(pdb) => pdb,
            Err(why) => {
                not_compared.push(format!("{path} ({why})"));
                continue;
            }
        };
        subjects.push((path.to_string(), image, pdb_path));
    }
    if !not_compared.is_empty() {
        skip(&format!(
            "the RTTI data-symbol leg did not compare {} of the {} x64 reference modules: {}",
            not_compared.len(),
            REFERENCE_MODULES.len(),
            not_compared.join("; ")
        ));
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

// ===========================================================================
// Wave 6 task 11b: images beyond MSVC, each against its full PDB
// ===========================================================================

mod rust_fixture;

/// Floors on the fixtures this host compiles from the repo's sources
/// (deterministic for a toolchain): start coverage per mille.
///
/// measured: 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
///
/// The Rust fixture's floor is the toolchain's as much as rdex's. Rust 1.100,
/// 2026-11-16: 908 -> 907. The same tree (361562ca) compiles it into 268 of 295
/// PDB functions at a start under rustc 1.99.0 (908) and 266 of 293 under
/// 1.100.0 (907). The fixture moved, not the map.
#[allow(dead_code)]
const FIXTURE_COVERAGE_FLOORS: &[(&str, usize)] = &[
    ("itanium_rtti.dll clang-gnu -O0", 1000),
    ("itanium_rtti.dll clang-gnu -O2", 1000),
    ("rdex_rust_fixture.dll rustc -O2", 907),
];

/// The functions of `vectre.exe` its audit found only as data pointers,
/// matched by name in its PDB: the `type_name<vect_db::decomp_query::*>`
/// monomorphs and the `io::error` `DEFAULT` closure's `call_once` shim.
///
/// The floor is a property of **one build**, not of `VectRE`: a rebuild
/// can inline, merge or drop a monomorph, so each row pins the build it was
/// measured on by the `RSDS` GUID (text form) and age of `vectre.exe`'s
/// debug directory. On a listed build fewer matches is red (a partial match
/// hides a regression as easily as a rename does); on any other build the
/// floor is printed as not enforced and only the build-independent rules
/// hold — every match a start or a candidate, and at least one match.
///
/// Eight was measured on 2026-09-22 on the 15:15 and 18:27 builds, whose
/// GUIDs were not recorded, so those builds have no row.
#[allow(dead_code)]
const VECTRE_TAIL_FLOORS: &[(&str, u32, usize)] = &[
    // The 09:45 release build of VectRE 63becf7c.
    // measured: 2026-10-09 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
    ("109A2DD1-5029-44FA-964A-DB6B5C0011EB", 1, 5),
];

/// The `RSDS` GUID and age of `image`'s debug directory, the GUID in the
/// text form a symbol-server path uses.
#[allow(dead_code)]
fn pdb_key(image: &rdex::PeImage) -> Option<(String, u32)> {
    rdex::read_pe_debug_directory(image)
        .ok()?
        .into_iter()
        .find_map(|entry| match entry.payload {
            rdex::pe_debug::DebugPayload::CodeView(info) => {
                let g = info.guid;
                let text = format!(
                    "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                    u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
                    u16::from_le_bytes([g[4], g[5]]),
                    u16::from_le_bytes([g[6], g[7]]),
                    g[8],
                    g[9],
                    g[10],
                    g[11],
                    g[12],
                    g[13],
                    g[14],
                    g[15]
                );
                Some((text, info.age))
            }
            _ => None,
        })
}

/// The tail floor of the `vectre.exe` build `image` is: `Ok(floor)` when
/// [`VECTRE_TAIL_FLOORS`] lists its GUID/age, `Err(why)` naming the build
/// when it does not.
#[allow(dead_code)]
fn vectre_tail_floor(image: &rdex::PeImage) -> Result<usize, String> {
    let Some((guid, age)) = pdb_key(image) else {
        return Err("not enforced: the build has no RSDS record".to_string());
    };
    VECTRE_TAIL_FLOORS
        .iter()
        .find(|(g, a, _)| g.eq_ignore_ascii_case(&guid) && *a == age)
        .map(|&(_, _, floor)| floor)
        .ok_or_else(|| format!("not enforced: build {guid}/{age} is not a measured one"))
}

/// `exe` and its PDB as one build, or why not (task FLAKE-ROOT).
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn paired_build(
    exe: &std::path::Path,
    pdb: &std::path::Path,
) -> Result<(rdex::PeImage, std::path::PathBuf), String> {
    let bytes = std::fs::read(exe).map_err(|e| format!("reading {}: {e}", exe.display()))?;
    let image = rdex::PeImage::load(&bytes)
        .map_err(|e| format!("{} is not a whole image: {e}", exe.display()))?;
    let (guid, age) = pdb_key(&image)
        .ok_or_else(|| format!("{} has no RSDS record to pair a PDB by", exe.display()))?;
    let file = std::fs::File::open(pdb).map_err(|e| format!("opening {}: {e}", pdb.display()))?;
    let mut opened =
        pdb::PDB::open(file).map_err(|e| format!("{} is not a whole PDB: {e}", pdb.display()))?;
    let info = opened
        .pdb_information()
        .map_err(|e| format!("{}: its information stream: {e}", pdb.display()))?;
    // The age a PE's RSDS record carries is the DBI stream's; the
    // information stream's may be higher after an incremental link.
    let pdb_age = opened
        .debug_information()
        .ok()
        .and_then(|dbi| dbi.age())
        .unwrap_or(info.age);
    let pdb_guid = info.guid.to_string();
    if !pdb_guid.eq_ignore_ascii_case(&guid) || pdb_age != age {
        return Err(format!(
            "{} (RSDS {guid}/{age}) and {} ({pdb_guid}/{pdb_age}) are of another build each: a build in progress, or a rebuild between the two reads",
            exe.display(),
            pdb.display()
        ));
    }
    Ok((image, pdb.to_path_buf()))
}

/// `vectre.exe` and the PDB beside it, copied together into a directory of
/// this process and held to one build ([`paired_build`]), so a VectRE build
/// that runs during the measurement changes neither file under it.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn vectre_snapshot(
    exe: &std::path::Path,
    into: &std::path::Path,
) -> Result<(rdex::PeImage, std::path::PathBuf), String> {
    let pdb = exe.with_extension("pdb");
    if !pdb.is_file() {
        return Err(format!("{} has no PDB beside it", exe.display()));
    }
    std::fs::create_dir_all(into).map_err(|e| format!("creating {}: {e}", into.display()))?;
    let (exe_copy, pdb_copy) = (into.join("vectre.exe"), into.join("vectre.pdb"));
    std::fs::copy(exe, &exe_copy).map_err(|e| format!("copying {}: {e}", exe.display()))?;
    std::fs::copy(&pdb, &pdb_copy).map_err(|e| format!("copying {}: {e}", pdb.display()))?;
    paired_build(&exe_copy, &pdb_copy)
}

/// **An executable whose PDB is another build's is not measured** (task
/// FLAKE-ROOT). `vectre.exe` is another repository's build output, read
/// live: on 2026-10-09 a VectRE rebuild between the two reads made the
/// leg red ("5 functions match, below floor 8"), and VectRE rebuilt it again
/// at 00:42 on 2026-10-14 while this task ran. An exe and a PDB of two
/// builds give a measurement of nothing. Here the Rust fixture's DLL is
/// paired with the clang fixture's PDB.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn an_executable_whose_pdb_is_another_builds_is_not_measured() {
    if !host_can_run_the_oracle() {
        return;
    }
    let (dll, own_pdb) = match rust_fixture::build() {
        Ok(built) => (built.dll, built.pdb),
        Err(why) => return skip(&format!("the Rust fixture could not be built: {why}")),
    };
    // Its own PDB pairs, through the snapshot the vectre.exe leg takes.
    let into = std::env::temp_dir().join(format!("rdex-pair-check-{}", std::process::id()));
    let snapshot = vectre_snapshot(&dll, &into);
    let _ = std::fs::remove_dir_all(&into);
    if let Err(why) = snapshot {
        panic!(
            "{} and its own PDB {}: {why}",
            dll.display(),
            own_pdb.display()
        );
    }
    let other_pdb = match cxx_fixture::build("itanium_rtti.cpp", cxx_fixture::Target::CLANG_GNU_X64)
    {
        Ok(built) => match built.pdb.clone().filter(|p| p.is_file()) {
            Some(pdb) => pdb,
            None => return skip("clang wrote no PDB"),
        },
        Err(why) => return why.require(REQUIRE_FUNCTION_MAP_ORACLE),
    };
    match paired_build(&dll, &other_pdb) {
        Ok(_) => panic!(
            "{} was paired with {}, a PDB of another build, and would have been measured against it",
            dll.display(),
            other_pdb.display()
        ),
        Err(why) => assert!(
            why.contains("another build"),
            "the refusal names the mismatch: {why}"
        ),
    }
}

/// **Builders of the Rust fixture that meet on a cold cache each get a whole
/// build** (task FLAKE-ROOT-2). Two tests of this binary build it on
/// libtest's threads; they shared one scratch directory, named by the
/// process alone, so one compiler wrote into the directory while the other
/// builder tried to rename it into place (Windows refuses to rename a
/// directory with a handle open inside it): "could not move
/// `<key>.<pid>` to `<key>`" in the 2a0 solo gate's census run, 37 of 40
/// cold runs of the two tests red here. Four builders start together on a
/// cache of their own; each must come back with a DLL and a PDB that load.
#[cfg(windows)]
#[test]
fn builders_of_the_rust_fixture_that_meet_on_a_cold_cache_each_get_a_whole_build() {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rust-fixture-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    const BUILDERS: usize = 4;
    let start = std::sync::Barrier::new(BUILDERS);
    let answers: Vec<std::thread::Result<Result<rust_fixture::Built, String>>> =
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..BUILDERS)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        rust_fixture::build_in(&root)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join()).collect()
        });
    let mut failures = Vec::new();
    for (index, answer) in answers.into_iter().enumerate() {
        match answer {
            Ok(Ok(built)) => {
                let dll = std::fs::read(&built.dll).map(|bytes| rdex::PeImage::load(&bytes));
                if !matches!(dll, Ok(Ok(_))) {
                    failures.push(format!(
                        "builder {index}: {} is not a whole DLL",
                        built.dll.display()
                    ));
                }
                if !built.pdb.is_file() {
                    failures.push(format!(
                        "builder {index}: {} is missing",
                        built.pdb.display()
                    ));
                }
            }
            Ok(Err(why)) => failures.push(format!("builder {index}: {why}")),
            Err(_) => failures.push(format!("builder {index} panicked")),
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The map measured on images no MSVC compiler built, each against its
/// **full** PDB (every function of a module with debug records a procedure
/// record): `itanium_rtti.cpp` by clang for the gnu target at `-O0` and
/// `-O2`, the Rust fixture (`tests/rust_fixture`, required under the strict
/// variable), and the optional binary explicitly named by `RDEX_VECTRE_EXE`. Per image: coverage,
/// every discovery source's false starts (cap 0), reader-bug misses (cap 0),
/// unexplained false starts (cap 0), and every PDB function a relocated
/// pointer in read-only data names is a start or a candidate (cap 0). On the
/// Rust fixture and `vectre.exe`, the functions reachable only through a
/// static table — `type_name` monomorphs, a `call_once` shim — are held by
/// name: every one found, each a start or a candidate.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn images_beyond_msvc_are_measured_against_their_full_pdbs() {
    use oracle::*;
    if !host_can_run_the_oracle() {
        return;
    }
    let mut subjects: Vec<(String, rdex::PeImage, std::path::PathBuf)> = Vec::new();
    for (target, label) in [
        (
            cxx_fixture::Target::CLANG_GNU_X64,
            "itanium_rtti.dll clang-gnu -O0",
        ),
        (
            cxx_fixture::Target::CLANG_GNU_X64.optimized(),
            "itanium_rtti.dll clang-gnu -O2",
        ),
    ] {
        match cxx_fixture::build("itanium_rtti.cpp", target) {
            Ok(built) => {
                let image = rdex::PeImage::load(&built.bytes()).unwrap();
                let Some(pdb) = built.pdb.clone().filter(|p| p.is_file()) else {
                    skip(&format!("{label}: clang wrote no PDB"));
                    continue;
                };
                subjects.push((label.to_string(), image, pdb));
            }
            Err(why) => why.require(REQUIRE_FUNCTION_MAP_ORACLE),
        }
    }
    match rust_fixture::build() {
        Ok(built) => {
            eprintln!("rust fixture: {}", built.command);
            let image = rdex::PeImage::load(&std::fs::read(&built.dll).unwrap()).unwrap();
            subjects.push((
                "rdex_rust_fixture.dll rustc -O2".to_string(),
                image,
                built.pdb,
            ));
        }
        Err(why) => skip(&format!("the Rust fixture could not be built: {why}")),
    }
    let vectre_required = std::env::var_os("RDEX_VECTRE_EXE").is_some();
    // A snapshot of this process's own (task FLAKE-ROOT): the leg reads the
    // copies, never VectRE's live build output, and they are removed when
    // the test ends.
    struct Snapshot(std::path::PathBuf);
    impl Drop for Snapshot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let snapshot =
        Snapshot(std::env::temp_dir().join(format!("rdex-vectre-snapshot-{}", std::process::id())));
    match host_files::vectre_reference() {
        Some(exe) => match vectre_snapshot(&exe, &snapshot.0) {
            Ok((image, pdb)) => subjects.push(("vectre.exe".to_string(), image, pdb)),
            Err(why) => {
                assert!(!vectre_required, "RDEX_VECTRE_EXE is set and {why}");
                eprintln!("not measured: {why}");
            }
        },
        None => eprintln!(
            "not measured: optional external reference not requested (RDEX_VECTRE_EXE unset)"
        ),
    }
    let mut red = Vec::new();
    for (label, image, pdb_path) in &subjects {
        let started = std::time::Instant::now();
        let map = map_without_pdb(image);
        let built = started.elapsed();
        let pdb = read_full_pdb(pdb_path);
        let m = measure(label, image, &map, &pdb);
        let per_mille = 1000 * m.at_start / m.pdb_functions.max(1);
        eprintln!(
            "{label}: map {} functions ({} with an extent), {} candidates, in {built:?}; PDB {} functions; at start {} ({per_mille} per mille); missed: no table {}, reader bug {}; extents exact {}/{}; false starts {:?}; unexplained {}",
            m.map_functions,
            m.with_extent,
            map.candidates().len(),
            m.pdb_functions,
            m.at_start,
            m.missed_no_table,
            m.missed_reader_bug.len(),
            m.extents_exact,
            m.extents_both,
            m.false_starts
                .iter()
                .map(|(k, v)| (k, v.0))
                .collect::<Vec<_>>(),
            m.unexplained.len()
        );
        print_discovery(label, &map, &m);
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
        let tail: Option<(Vec<&str>, Result<usize, String>)> = if label
            .starts_with("rdex_rust_fixture")
        {
            Some((
                rust_fixture::TAIL_PATTERNS.to_vec(),
                Ok(rust_fixture::TAIL_PATTERNS.len()),
            ))
        } else if label == "vectre.exe" {
            Some((
                vec![
                    "core::any::type_name<vect_db::decomp_query::",
                    "core::ops::function::FnOnce::call_once<core::io::error::impl$7::DEFAULT::closure_env$1,",
                ],
                vectre_tail_floor(image),
            ))
        } else {
            None
        };
        if let Some((patterns, floor)) = tail {
            red.extend(data_pointer_tail(
                label, image, &map, &pdb, &patterns, &floor,
            ));
        }
        // The site rules' cost is measured by the **pre-rules** reading, not
        // by the rule itself (re-review N5): the Rust fixture is built here
        // and always carries the instance — `_guard_check_icall_nop`, named
        // only by the Load Config's check slot — so a reader narrowed back to
        // what the rules allow loses it and goes red.
        if label.starts_with("rdex_rust_fixture")
            && !m
                .relocated_broad_missed
                .iter()
                .any(|e| e.contains("_guard_check_icall_nop"))
        {
            red.push(format!(
                "{label}: the site rules' cost is measured by a reader that no longer sees the Load Config check slot's function: {:?}",
                m.relocated_broad_missed
            ));
        }
        // `vectre.exe` is another repository's build output: it reports the
        // site rules' cost and cannot move the ratchet (fix round 3). Its
        // own assertions — the tail's names, the zero-false caps, the
        // candidate/start invariant — still hold it.
        let cost_cap = (label != "vectre.exe").then_some(BROAD_RELOCATED_MISSED_CAP);
        red.extend(discovery_red(&m, cost_cap));
        if !m.missed_reader_bug.is_empty() {
            red.push(format!(
                "{label}: {} PDB functions a table names are not starts",
                m.missed_reader_bug.len()
            ));
        }
        if m.unexplained.len() > UNEXPLAINED_FALSE_START_CAP {
            red.push(format!(
                "{label}: {} false starts are unexplained: {:?}",
                m.unexplained.len(),
                &m.unexplained[..m.unexplained.len().min(5)]
            ));
        }
        if let Some((_, floor)) = FIXTURE_COVERAGE_FLOORS.iter().find(|(l, _)| l == label)
            && per_mille < *floor
        {
            red.push(format!(
                "{label}: start coverage {per_mille} per mille, below its floor {floor}"
            ));
        }
    }
    assert!(red.is_empty(), "{}", red.join("\n"));
}

/// The functions an image holds only as data pointers, matched by name
/// (`patterns`: a procedure whose name starts with one) in its full PDB:
/// at least `floor` must match — none, or fewer, is red (the names are
/// gone, or the build changed: update the patterns or retire the leg) — and
/// every match must be a start or a candidate, each printed with its
/// evidence.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn data_pointer_tail(
    label: &str,
    image: &rdex::PeImage,
    map: &rdex::FunctionMap,
    pdb: &oracle::Pdb,
    patterns: &[&str],
    floor: &Result<usize, String>,
) -> Vec<String> {
    let tail: Vec<(u32, &str)> = pdb
        .procs
        .iter()
        .filter(|(_, (_, name))| patterns.iter().any(|p| name.starts_with(p)))
        .map(|(&rva, (_, name))| (rva, name.as_str()))
        .collect();
    let mut red = Vec::new();
    let mut found = 0usize;
    for (rva, name) in &tail {
        let how = if let Some(f) = map.function_starting_at(*rva) {
            Some(format!("a start, evidence {:?}", f.evidence))
        } else {
            map.candidates()
                .iter()
                .find(|c| c.start == *rva)
                .map(|c| format!("a candidate, evidence {:?}", c.evidence))
        };
        eprintln!(
            "  {label} tail: {:#x} {name}: {}",
            image.base() + u64::from(*rva),
            how.as_deref().unwrap_or("NEITHER a start nor a candidate")
        );
        match how {
            Some(_) => found += 1,
            None => red.push(format!(
                "{label}: {name} at RVA {rva:#x} is neither a start nor a candidate"
            )),
        }
    }
    let floor_line = match floor {
        Ok(floor) => format!("floor {floor}"),
        Err(why) => format!("floor {why}"),
    };
    eprintln!(
        "  {label} tail: {} matched ({floor_line}), {found} a start or a candidate",
        tail.len()
    );
    // On a build the floor was not measured on, one match is still owed:
    // zero means the names are gone, and an empty tail proves nothing.
    let floor = *floor.as_ref().unwrap_or(&1);
    if tail.len() < floor {
        red.push(format!(
            "{label}: {} functions match the tail's names, below its floor {floor} ({floor_line}) — the names are gone from this build or only part of them match: update the patterns or retire the leg",
            tail.len()
        ));
    }
    red
}

// ===========================================================================
// Wave 6 task 11b fix round 1: held-out images (review C1, C2, M2)
// ===========================================================================

/// Microsoft x64 images the discovery rules were **not** fitted to, whose
/// public PDBs the symbol server has — the review measured 3,300 false starts
/// on three of them before the fix round: `ntoskrnl.exe` (RSB-fill call
/// chains; text in code sections), `tpm.sys` (an SDDL table in `NONPAGE`),
/// `tcblaunch.exe` (no Guard CF table), `wow64cpu.dll` (pointers into the
/// middle of functions), `mscories.dll` (CRT strings in `.text`).
#[allow(dead_code)]
const HELD_OUT_MODULES: &[&str] = &[
    "C:\\Windows\\System32\\ntoskrnl.exe",
    "C:\\Windows\\System32\\win32kbase_rs.sys",
    "C:\\Windows\\System32\\drivers\\tpm.sys",
    "C:\\Windows\\System32\\tcblaunch.exe",
    "C:\\Windows\\System32\\wow64cpu.dll",
    "C:\\Windows\\System32\\mscories.dll",
];

/// The held-out images this run must have compared **with their PDB**: all
/// of them (fix round 2, re-review N2 — the leg passed green having compared
/// nothing on a host whose store lacked them, because both its skips were
/// prints). The floor is the same instrument as [`MIN_COMPARED`] on the
/// fitted leg.
///
/// measured: 6 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const HELD_OUT_MIN_COMPARED: usize = HELD_OUT_MODULES.len();

/// `wow64cpu.dll`: relocated pointers the map rejects as lying strictly
/// inside a `.pdata` range — the rule's real instance (review M2); the
/// review counted 41.
///
/// measured: 41 on 2026-09-22 by cargo test -p rdex --test function_map_host_oracle -- --nocapture
#[allow(dead_code)]
const WOW64CPU_INSIDE_REJECTS_FLOOR: usize = 41;

/// The rules held where they were not fitted. Always, with no PDB: no start
/// only discovery names lies strictly inside another function's `.pdata`
/// range, and `wow64cpu.dll`'s rejections by that rule are at their floor.
/// With the module's PDB (in `D:\remu64-symbols`, fetched with `symchk`:
/// `symbol_store`; a module not compared with one is a failure by name under
/// the strict variable, [`HELD_OUT_MIN_COMPARED`]): every discovery source's
/// false starts are 0, and the candidate tier's precision is printed.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn held_out_images_hold_every_discovery_source_at_zero_false_starts() {
    use oracle::*;
    if !host_can_run_the_oracle() {
        return;
    }
    let mut red = Vec::new();
    let mut compared = 0usize;
    // Task HOS fix round 1: named at once in the one failure below.
    let mut not_compared: Vec<String> = Vec::new();
    for path in HELD_OUT_MODULES {
        let bytes = match crate::host_files::read(path) {
            Ok(bytes) => bytes,
            Err(failure) => {
                eprintln!("not compared: {failure}");
                not_compared.push(failure.to_string());
                continue;
            }
        };
        let label = path.rsplit('\\').next().unwrap_or(path);
        let image = rdex::PeImage::load(&bytes).unwrap();
        let map = map_without_pdb(&image);
        // PDB-free: a discovery-only start inside another function.
        let table = pdata(&image);
        let mut ranges: Vec<(u32, u32)> = table.primaries.iter().map(|(&b, &e)| (b, e)).collect();
        for entry in &table.table {
            ranges.push((entry.begin, entry.end));
        }
        ranges.sort_unstable();
        let inside = |rva: u32| {
            ranges.iter().any(|&(b, e)| b < rva && rva < e) || (table.fragments.contains_key(&rva))
        };
        let mut discovery_inside = Vec::new();
        for function in map.functions() {
            let only_discovery = function.evidence.iter().all(|e| {
                matches!(
                    e,
                    rdex::function_map::Evidence::DirectCall { .. }
                        | rdex::function_map::Evidence::RelocatedPointer { .. }
                        | rdex::function_map::Evidence::DelayLoadStub { .. }
                )
            });
            if only_discovery
                && inside(function.start)
                && !table.primaries.contains_key(&function.start)
            {
                discovery_inside.push(format!(
                    "{label} {:#x} {:?}",
                    function.start, function.evidence
                ));
            }
        }
        let summary = map
            .diagnostics()
            .by_code("PE0114")
            .first()
            .map(|e| e.message.clone())
            .unwrap_or_default();
        eprintln!(
            "held out {label}: {} functions, {} candidates; {summary}",
            map.functions().len(),
            map.candidates().len()
        );
        for e in discovery_inside.iter().take(10) {
            eprintln!("  INSIDE {e}");
        }
        if !discovery_inside.is_empty() {
            red.push(format!(
                "{label}: {} starts only discovery names lie strictly inside another function's .pdata range: {:?}",
                discovery_inside.len(),
                &discovery_inside[..discovery_inside.len().min(5)]
            ));
        }
        if label == "wow64cpu.dll" {
            let rejected = inside_rejections(&summary);
            eprintln!(
                "  wow64cpu.dll: {rejected} relocated pointers rejected as strictly inside a .pdata range"
            );
            if rejected < WOW64CPU_INSIDE_REJECTS_FLOOR {
                red.push(format!(
                    "wow64cpu.dll: {rejected} pointers rejected as strictly inside a .pdata range, below WOW64CPU_INSIDE_REJECTS_FLOOR ({WOW64CPU_INSIDE_REJECTS_FLOOR})"
                ));
            }
        }
        // With the PDB: every source at zero false starts.
        let pdb_path = match store_pdb(&image) {
            Ok(pdb) => pdb,
            Err(why) => {
                eprintln!("not compared: the held-out image {label}: {why}");
                not_compared.push(format!("{path} ({why})"));
                continue;
            }
        };
        let pdb = read_pdb(&pdb_path);
        let m = measure(&format!("held out {label}"), &image, &map, &pdb);
        eprintln!(
            "  held out {label}: PDB {} functions; at start {} ({} per mille); false starts {:?}; unexplained {}",
            m.pdb_functions,
            m.at_start,
            1000 * m.at_start / m.pdb_functions.max(1),
            m.false_starts
                .iter()
                .map(|(k, v)| (k, v.0))
                .collect::<Vec<_>>(),
            m.unexplained.len()
        );
        // Unlike the fitted leg, `unexplained` is **not** capped here: a
        // public kernel PDB does not call every `.pdata` primary a function
        // (ntoskrnl: 200, every one carrying `Pdata` evidence, so the table
        // named them, not discovery). What this leg caps is discovery's own
        // false starts, which is what the sources are judged by.
        print_discovery(&format!("held out {label}"), &map, &m);
        for e in m.unexplained.iter().take(10) {
            eprintln!("  UNEXPLAINED {e}");
        }
        red.extend(discovery_red(&m, Some(BROAD_RELOCATED_MISSED_CAP)));
        compared += 1;
    }
    // A leg that compared nothing proves nothing (re-review N2).
    if compared < HELD_OUT_MIN_COMPARED {
        skip(&format!(
            "only {compared} of the {} held-out images were compared with a PDB (HELD_OUT_MIN_COMPARED is {HELD_OUT_MIN_COMPARED}); the zero-false-start claim is what this leg exists for; not compared: {}",
            HELD_OUT_MODULES.len(),
            not_compared.join("; ")
        ));
    }
    eprintln!("held out: {compared} image(s) compared with a PDB (floor {HELD_OUT_MIN_COMPARED})");
    assert!(red.is_empty(), "{}", red.join("\n"));
}

/// How many relocated pointers a `PE0114` summary says were rejected as
/// lying strictly inside a `.pdata` range.
#[allow(dead_code)]
fn inside_rejections(summary: &str) -> usize {
    let rule = " — the target lies strictly inside a range .pdata gives a function";
    summary
        .find(rule)
        .and_then(|at| {
            let before = &summary[..at];
            let start = before
                .rfind(|c: char| !c.is_ascii_digit())
                .map_or(0, |i| i + 1);
            before[start..].parse().ok()
        })
        .unwrap_or(0)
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
    // All eight reference modules (review C3: three were compared).
    for path in REFERENCE_MODULES {
        let name = path.rsplit('\\').next().unwrap();
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: a NUL-terminated name; a module handle needs no release.
        let host_base = unsafe { win32::LoadLibraryW(wide.as_ptr()) } as u64;
        assert_ne!(host_base, 0, "this host cannot load {name}");
        let file = crate::host_files::read_or_panic(format!("C:\\Windows\\System32\\{name}"));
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
        // The loader of a CFG process writes ntdll's validator and
        // dispatcher into the Load Config's function-pointer slots (review
        // C3, measured in explorer.exe); this test process is not /guard:cf
        // and leaves the file's values there, so the write is simulated —
        // a foreign address in every slot.
        for slot in oracle::load_config_slots(&from_file) {
            memory
                .write_code(
                    GUEST_BASE + u64::from(slot),
                    &0x7FFA_0000_1000u64
                        .wrapping_sub(GUEST_BASE)
                        .wrapping_add(host_base)
                        .to_le_bytes(),
                )
                .unwrap();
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
                        // Review I1: the evidence too — a slot the process
                        // rewrites changes evidence before it changes starts.
                        format!("{:?}", f.evidence),
                    )
                })
                .chain(map.candidates().iter().map(|c| {
                    (
                        c.start,
                        None,
                        Vec::new(),
                        "candidate".to_string(),
                        String::new(),
                        format!("{:?}", c.evidence),
                    )
                }))
                .collect()
        };
        let (a, b) = (key(&mapped), key(&filed));
        let (set_a, set_b): (
            std::collections::HashSet<&FunctionKey>,
            std::collections::HashSet<&FunctionKey>,
        ) = (a.iter().collect(), b.iter().collect());
        let only_memory: Vec<&FunctionKey> =
            a.iter().filter(|k| !set_b.contains(k)).take(5).collect();
        let only_file: Vec<&FunctionKey> =
            b.iter().filter(|k| !set_a.contains(k)).take(5).collect();
        assert!(
            only_memory.is_empty() && only_file.is_empty(),
            "{name}: the map of the module read out of memory has {} entries and the file's {}; only in memory {only_memory:?}; only in the file {only_file:?}",
            a.len(),
            b.len()
        );
        eprintln!(
            "{name}: {} functions, identical from this process's loaded copy and from the file",
            a.len()
        );
        compared += 1;
    }
    assert_eq!(compared, REFERENCE_MODULES.len());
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
    let bytes = crate::host_files::read_or_panic(&path);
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
    // Wave 6 task 11b: the x86 candidate tier on the owner's sample. No PDB,
    // so nothing here says which are real; the count is the printout.
    eprintln!(
        "clmods.dll: {} unproven call-target candidates beside the {} functions ({})",
        map.candidates().len(),
        map.functions().len(),
        map.diagnostics().by_code("PE0114")[0]
    );
    assert!(
        map.candidates()
            .iter()
            .all(|c| map.function_starting_at(c.start).is_none()),
        "a candidate is never a function start"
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
    let read = u64::from_le_bytes(
        image.image().get(at..at + 8).unwrap()[..]
            .try_into()
            .unwrap(),
    );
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
    let bytes = crate::host_files::read_or_panic(source);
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

// ===========================================================================
// Wave 6 task 11b fix round 2 (re-review N4): the `__ehhandler$` class,
// held on a crafted image rather than on a host's symbol store
// ===========================================================================

/// The addresses [`eh_thunk_fixture`] puts its SafeSEH entries at.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
struct EhThunkFixture {
    file: Vec<u8>,
    /// The `/GS` form: `nop; nop; mov edx, [esp+8]; lea eax, [edx+0xC]; mov
    /// ecx, [edx+N]; xor ecx, eax; call __security_check_cookie; mov eax,
    /// <FuncInfo>; jmp <__CxxFrameHandler>` (`ucrtbase`, `combase`, and 25
    /// of Chromium x86's 283).
    guarded: u32,
    /// The cookie-free form: `mov eax, <FuncInfo>; jmp <__CxxFrameHandler>`
    /// and nothing else (258 of Chromium x86's 283, task 11d D2). Its
    /// `FuncInfo`'s first dword carries `bbtFlags` in bits 29..31 (fix round
    /// 1, m7: the magic is the low 29 bits, as `pe_cxx_eh` reads it).
    lean: u32,
    /// A `mov eax, imm32; jmp rel32` whose immediate is not a `FuncInfo`,
    /// then — at the jump's own target — a real thunk tail (fix round 1,
    /// m7: the scan goes on past a pair that fails the checks).
    scan_on: u32,
    /// A SafeSEH entry that is not a thunk: `ret`.
    plain: u32,
    /// `mov eax, imm32; jmp rel32` whose immediate is **not** a `FuncInfo`:
    /// the shape without the thing that makes it an `__ehhandler$` thunk.
    not_func_info: u32,
}

/// The C++ frame handler the fixture's thunks jump to.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const EH_HANDLER: u32 = 0x1300;
/// A second one, which a real image does not link.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const EH_HANDLER_2: u32 = 0x1320;

/// A PE32 image whose SafeSEH table names four entries — the two
/// `__ehhandler$` forms, an entry that is not a thunk, and a `mov eax, imm32;
/// jmp rel32` whose immediate names no `FuncInfo` — and whose `.text` also
/// holds the handler and the cookie check the thunks name. `lean_handler`
/// is where the cookie-free thunk jumps: [`EH_HANDLER`] like the other, or
/// [`EH_HANDLER_2`], a second handler.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn eh_thunk_fixture(lean_handler: u32) -> EhThunkFixture {
    use pe_fixture::*;
    const THUNK: u32 = 0x1100;
    const LEAN: u32 = 0x1180;
    const PLAIN: u32 = 0x1200;
    const NOT_FUNC_INFO: u32 = 0x1280;
    const SCAN_ON: u32 = 0x1380;
    const COOKIE: u32 = 0x1340;
    const FUNC_INFO: u32 = 0x3100;
    /// A `FuncInfo` whose first dword has `bbtFlags` set.
    const FUNC_INFO_FLAGGED: u32 = 0x3180;
    /// Zeros in `.data`: an in-image address that is not a `FuncInfo`.
    const NOT_A_FUNC_INFO: u32 = 0x3200;
    let mut code = vec![0xCCu8; 0x400];
    let at = (THUNK - TEXT_RVA) as usize;
    code[at..at + 9].copy_from_slice(&[0x90, 0x90, 0x8B, 0x54, 0x24, 0x08, 0x8D, 0x42, 0x0C]);
    code[at + 9..at + 14].copy_from_slice(&[0x8B, 0x4A, 0xE0, 0x33, 0xC8]);
    code[at + 14] = 0xE8; // call __security_check_cookie
    let call = (i64::from(COOKIE) - i64::from(THUNK + 14 + 5)) as i32;
    code[at + 15..at + 19].copy_from_slice(&call.to_le_bytes());
    // `mov eax, <imm>; jmp <handler>` at `rva`.
    let mut tail = |rva: u32, imm_rva: u32, handler: u32| {
        let o = (rva - TEXT_RVA) as usize;
        code[o] = 0xB8;
        code[o + 1..o + 5].copy_from_slice(&(PREFERRED_BASE_32 as u32 + imm_rva).to_le_bytes());
        code[o + 5] = 0xE9;
        let jump = (i64::from(handler) - i64::from(rva + 10)) as i32;
        code[o + 6..o + 10].copy_from_slice(&jump.to_le_bytes());
    };
    tail(THUNK + 19, FUNC_INFO, EH_HANDLER);
    tail(LEAN, FUNC_INFO_FLAGGED, lean_handler);
    tail(NOT_FUNC_INFO, NOT_A_FUNC_INFO, EH_HANDLER);
    tail(SCAN_ON, NOT_A_FUNC_INFO, SCAN_ON + 10);
    tail(SCAN_ON + 10, FUNC_INFO, EH_HANDLER);
    for rva in [PLAIN, EH_HANDLER, EH_HANDLER_2, COOKIE] {
        code[(rva - TEXT_RVA) as usize] = 0xC3;
    }
    // The SafeSEH table, in `.data`, and a load config that declares it.
    let table_rva = DATA_RVA + 0x800;
    let entries = [THUNK, LEAN, PLAIN, NOT_FUNC_INFO, SCAN_ON];
    let config = build_load_config_blob(
        false,
        &LoadConfig {
            size: LOAD_CONFIG_32_THROUGH_GUARD_FLAGS,
            security_cookie: 0,
            se_handler_table: (
                PREFERRED_BASE_32 + u64::from(table_rva),
                entries.len() as u64,
            ),
            guard_cf_check_function_pointer: 0,
            guard_cf_function_table: (0, 0),
            guard_flags: 0,
        },
    );
    let mut data = vec![0u8; 0x900];
    for (i, rva) in entries.iter().enumerate() {
        let o = (table_rva - DATA_RVA) as usize + 4 * i;
        data[o..o + 4].copy_from_slice(&rva.to_le_bytes());
    }
    // The `FuncInfo` both thunks name begins with the magic (x86 FH3's).
    let o = (FUNC_INFO - DATA_RVA) as usize;
    data[o..o + 4].copy_from_slice(&0x1993_0522u32.to_le_bytes());
    let o = (FUNC_INFO_FLAGGED - DATA_RVA) as usize;
    data[o..o + 4].copy_from_slice(&(0x1993_0522u32 | 1 << 29).to_le_bytes());
    let file = Fixture::x86()
        .section(Section::text(code))
        .load_config(&config)
        .section(Section::data(data))
        .build();
    EhThunkFixture {
        file,
        guarded: THUNK,
        lean: LEAN,
        plain: PLAIN,
        not_func_info: NOT_FUNC_INFO,
        scan_on: SCAN_ON,
    }
}

/// Measure the fixture against a PDB that knows nothing, so every SafeSEH
/// entry is a false start and the classes say which are explained.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn measure_eh_thunk_fixture(fixture: &EhThunkFixture) -> oracle::Measure {
    use oracle::*;
    use std::collections::BTreeMap;
    let image = rdex::PeImage::load(&fixture.file).unwrap();
    let map = rdex::FunctionMap::of(&image, None);
    for rva in [
        fixture.guarded,
        fixture.lean,
        fixture.plain,
        fixture.not_func_info,
        fixture.scan_on,
    ] {
        assert!(
            map.function_starting_at(rva).is_some(),
            "the SafeSEH table gives {rva:#x} a start"
        );
    }
    let pdb = Pdb {
        publics: BTreeMap::new(),
        procs: BTreeMap::new(),
        contributions: BTreeMap::new(),
        procless: Vec::new(),
        full: false,
    };
    measure("eh-thunk fixture", &image, &map, &pdb)
}

/// The `__ehhandler$` class is recognised by **bytes**, on any host: both
/// thunk forms the SafeSEH table names are explained false starts, and the
/// entries that are not thunks stay unexplained. Before fix round 2 the only
/// pin for this class was the x86 leg over SysWOW64 PDBs, which the gate's
/// own store does not hold (re-review N4). Task PAD, D2: the cookie-free
/// form — 258 of Chromium x86's 283 — was missed, because the recogniser
/// required the `/GS` preamble; and a `mov eax, imm32; jmp rel32` whose
/// immediate is not a `FuncInfo` is not the class.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn the_eh_handler_thunk_class_is_read_from_the_bytes() {
    use oracle::*;
    let fixture = eh_thunk_fixture(EH_HANDLER);
    let m = measure_eh_thunk_fixture(&fixture);
    assert_eq!(
        m.false_starts
            .get(FALSE_START_EH_THUNK)
            .map(|(count, _)| *count),
        Some(3),
        "both thunk forms are the class's, the /GS one at {:#x}, the cookie-free one at {:#x} whose FuncInfo carries bbtFlags, and the tail found past a failing pair at {:#x}; classes seen: {:?}; unexplained: {:?}",
        fixture.guarded,
        fixture.lean,
        fixture.scan_on,
        m.false_starts.keys().collect::<Vec<_>>(),
        m.unexplained
    );
    assert_eq!(
        m.unexplained.len(),
        2,
        "the entry that is not a thunk and the tail whose immediate is not a FuncInfo are not explained: {:?}",
        m.unexplained
    );
    for rva in [fixture.plain, fixture.not_func_info] {
        assert!(
            m.unexplained
                .iter()
                .any(|e| e.contains(&format!("{rva:#x}"))),
            "{rva:#x} is not explained: {:?}",
            m.unexplained
        );
    }
    assert!(
        eh_thunk_handler_red("eh-thunk fixture", &m).is_none(),
        "one handler: {:?}",
        m.eh_thunk_handlers
    );
}

/// Task PAD, D2: [`EH_THUNK_HANDLERS_CAP`] — two distinct jump targets among
/// one image's `__ehhandler$` thunks are red, whatever the count of thunks.
/// The expectation is one C++ frame handler per image, a hypothesis
/// measured 1 on Chromium x86 and, since task HOS restored the SysWOW64
/// PDBs to the gate's store (2026-09-24), on SysWOW64 `combase` and
/// `ucrtbase` in the x86 leg. This fixture holds the red side, which no
/// real image has shown.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn an_image_whose_eh_thunks_jump_to_two_handlers_is_red() {
    use oracle::*;
    let fixture = eh_thunk_fixture(EH_HANDLER_2);
    let m = measure_eh_thunk_fixture(&fixture);
    let red = eh_thunk_handler_red("eh-thunk fixture", &m);
    assert!(
        red.as_deref()
            .is_some_and(|r| r.contains(&format!("{EH_HANDLER:#x}"))
                && r.contains(&format!("{EH_HANDLER_2:#x}"))),
        "two handlers, both named: {red:?}; the measure holds {:?}",
        m.eh_thunk_handlers
    );
}
