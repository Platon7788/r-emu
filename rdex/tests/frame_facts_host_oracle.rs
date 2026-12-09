//! Task FACADE4 (VectRE R19′): `rdex::facts::frame_facts` held to two
//! unwinders on shipped x64 images, and its handler kind held to the
//! compiler.
//!
//! # What is compared
//!
//! Every `RUNTIME_FUNCTION` of `kernelbase.dll`, `ntdll.dll`, `combase.dll`
//! and `mshtml.dll`, and of a sweep of System32 (one DLL in
//! [`SWEEP_MODULUS`], by a hash of its own name), each loaded into this
//! process with `LoadLibraryExW` and
//! `DONT_RESOLVE_DLL_REFERENCES` (mapped, its `DllMain` not run) and copied,
//! page for page as the host mapped it, into an engine memory at the same
//! base. For every entry the facts are taken over that copy; then a frame is
//! built from them ([`frame_check::probe`]): a pc in the body — past
//! `SizeOfProlog` and every code of the entry, in no epilogue by the
//! unwinder's own matcher — the stack pointer `stack_allocation` below the
//! entry's, the frame register at the value the facts give it, and a stack
//! filled with a counting pattern (every slot holds its own address),
//! mapped at the same address on the host and in the copy. That frame goes
//! to two unwinders:
//!
//! - **(a) the internal one**, rdex's `virtual_unwind` over the copy;
//! - **(b) the host's** `RtlVirtualUnwind` over the real module, with a
//!   `KNONVOLATILE_CONTEXT_POINTERS` to say which slot each register came
//!   back from.
//!
//! Each must restore exactly the registers the facts name, each from the slot
//! they name, and leave `Rsp` at the entry's plus eight with `Rip` the value
//! at the entry's stack pointer ([`frame_check::compare`]). The one place the
//! host's pointer cannot say is a `UWOP_SAVE_NONVOL_FAR`, for which it writes
//! none: such a register is judged by its value alone
//! ([`frame_check::far_saves_by_value`]). The host is also
//! asked for the exception handler (`UNW_FLAG_EHANDLER`): it must return the
//! facts' handler exactly when the primary has that flag. A lone machine
//! frame is compared too (fix round 1, review I1): `Rip` and `Rsp` then come
//! out of the frame, where the stack pattern predicts them. Every "could not
//! compare" — a function too short for a body pc, a frame reaching past the
//! pattern stack — is counted by its reason and each reason capped at its
//! measured size; the named images are held to no refusal at all (review
//! M2).
//!
//! # What a green run does not say
//!
//! The sweep is a sample, and "every record restores" is true of the sample.
//! The images a full run of `System32` singled out are outside it, so they are
//! compared by name on every run, each held to exactly what it is known to
//! answer: [`KNOWN_CASES`].
//!
//! # The handler kind held to a name
//!
//! `frame_facts` is asked with no name resolver, so a handler's kind is the
//! one its code's shape gives. That kind is held to the handler's name where
//! one is known (review M4): the module's export at the handler's RVA, and
//! the image's PDB publics at that RVA, read from the local symbol store
//! (`symbol_store`, GUID and age the image's). The exports never name one —
//! the `__GSHandlerCheck*` family is linked statically and not exported — so
//! the PDB is the witness that compares. Every compared kind must equal
//! [`HandlerKind::from_name`] of a public at its RVA, and the comparisons
//! are floored ([`FLOOR_KINDS_BY_PDB`]) over the named images whose PDB the
//! gate's pre-flight guarantees (`symbol_store::GATE_IMAGES`), so a run that
//! compared nothing is red, not `0 of 0`. A PDB is read only with the
//! `pdb-symbols` feature (rdex's default, the gate's suite).
//!
//! # The `/GS` witness
//!
//! `seh.c`, compiled at test time by this host's `cl.exe` (x64, `/GS`, `/Od`
//! and `/O2`), has a function whose only handler is the cookie check
//! (`seh_gs_only`) beside `__try` functions with and without a `/GS` buffer:
//! the source says which is which, and the facts' `HandlerKind` must agree —
//! `GsHandlerCheck`, `GsHandlerCheckSeh`, `CSpecificHandler`. Over the
//! System32 images the `/GS`-only count is printed and floored.
//!
//! # Host requirements
//!
//! **Windows on x86-64** with `cl.exe` and clang/lld (the owned native BND
//! fixture). `RDEX_REQUIRE_FRAME_FACTS_ORACLE=1`
//! turns a skip into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `tests/` is a separate crate, exempt from rdex's `deny(unsafe_code)`:
//! asking the host's own unwinder is the point.

mod frame_check;

#[path = "cxx_fixture/mod.rs"]
mod cxx_fixture;

#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "cxx_fixture/bnd_epilogue.rs"]
mod bnd_epilogue;

/// The sweep's rule: a file is in by its own name, not by its place.
mod host_sample;

/// The local symbol store: the PDB names a handler's kind by shape is held
/// to (task FACADE4 M4).
mod symbol_store;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

const STRICT: &str = "RDEX_REQUIRE_FRAME_FACTS_ORACLE";

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var(STRICT).as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], both inputs as
/// arguments so the strict-mode panic can be exercised on a Windows host.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{STRICT}=1 but this host is not Windows on x86-64: the frame-facts comparisons against RtlVirtualUnwind did not run, so this test verified nothing"
        );
    }
    eprintln!("skipping: this host is not Windows on x86-64");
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

#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_frame_facts_oracle_needs_a_windows_x86_64_host() {
    assert!(!host_can_run_the_oracle());
}

/// The sweep takes one System32 DLL in this many: those whose
/// [`host_sample::takes`] answers yes, so a DLL a host gains or loses costs
/// the sweep that one DLL. The positional every-80th pick this replaces
/// passed its floor by the luck of where it started.
///
/// **Chosen by measurement** (2026-11-06, Windows 10.0.26200.8037), over a
/// run of every one of the 3,176 DLLs that are not named images: 2,788 have
/// a `.pdata`, with 3,760,473 records. At 19 **every** residue beats the
/// recorded sweep of 2026-10-20 (35 images, 67,987 records, 66,397 primaries,
/// 7,942 `/GS`-only): the weakest of the 19 gives 122 images, 133,524 records,
/// 124,281 primaries and 10,738 `/GS`-only. So the floors' strength is not
/// the luck of one residue, and the one taken is 0, untuned. It holds two
/// images of `wmp.dll`'s scale (20,000 records or more; the recorded sweep
/// had one), four of `wininet.dll`'s (6,000; it had two) and 14 of
/// `vssapi.dll`'s (3,000; it had eight). At 31 the weakest residue falls under
/// the recorded `/GS`-only count, and at 23 residue 0 holds no image of
/// `wmp.dll`'s scale.
///
/// **The verdict is the luck of the residue, and that is why [`KNOWN_CASES`]
/// exists.** The same run found four images that were not clean, and 4 of the
/// 19 residues hold one: residue 3 `mfperfhelper.dll`, 7 `nvcpl.dll`, 11
/// `Windows.Media.Protection.PlayReady.dll`, 13 `quartz.dll`. Residue 0 holds
/// none, so a green sweep says nothing about them. It stays 0 because moving
/// it, or widening it, would only trade which images the sweep reaches: the
/// four are compared by name on every run, whatever the sweep takes, and at
/// every prime from 11 to 31 residue 0 is clean, so no choice of a neighbouring
/// modulus avoided them.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
const SWEEP_MODULUS: u64 = 19;

/// What one image outside the sample is known to answer, exactly.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
struct KnownCase {
    /// The file, in `System32`.
    name: &'static str,
    /// A count row tied to one measured build: TDS, SizeOfImage, PDB name/key.
    identity: Option<(u32, u64, &'static str, &'static str)>,
    /// What the image's one disagreement must say, every text of it; empty
    /// when the image has none. No image here has more than one.
    disagreements: &'static [&'static str],
    /// The refusals, by code.
    refusals: &'static [(&'static str, usize)],
    /// Registers judged by value because the host gave no pointer for a
    /// `UWOP_SAVE_NONVOL_FAR` ([`frame_check::far_saves_by_value`]).
    far_by_value: usize,
    /// Records that agreed, against `virtual_unwind`, then against the host:
    /// what the row is worth. The columns above all hold at zero for an image
    /// that compared nothing.
    agreed: [usize; 2],
    /// The records skipped, by reason, the same against each unwinder: a
    /// comparison lost shows here, or as a reason that is new.
    could_not: &'static [(&'static str, usize)],
    /// Entries the row is about, each of which must be among those agreed, by
    /// its index in the image's `.pdata`.
    must_agree: &'static [usize],
    /// Why the image answers so, which is what a changed count is read against.
    why: &'static str,
}

/// What one image answered, in the units of a [`KnownCase`].
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
struct KnownAnswer<'a> {
    disagreements: &'a [String],
    refusals: &'a BTreeMap<&'static str, usize>,
    far_by_value: usize,
    /// Agreed against `virtual_unwind`, then against the host.
    agreed: [usize; 2],
    /// Skipped against `virtual_unwind`, then against the host, by reason.
    could_not: [&'a BTreeMap<String, usize>; 2],
    /// The entries the host agreed on.
    agreed_entries: &'a BTreeSet<usize>,
}

/// The images outside the sample that a full run of `System32` singled out
/// (2026-11-06, 2,788 images, 3,760,473 records), compared on every run by
/// `the_known_cases_outside_the_sample_stay_what_they_were`. The match is
/// exact, so a fix is as red as a regression and this table cannot go stale,
/// and a comparison lost is as red as one that disagrees. A new build of an
/// image moves these figures with no defect behind them: re-measure the row
/// from the log line this test prints, and read the difference first.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
// Nvidia re-measured 2026-11-08: 12,659 pdata records, 12,654 agreements
// against each unwinder and five records with no body pc. The three far-save
// witness indices were re-read from the current file, not shifted by guess.
// PlayReady is separately re-measured on this build and is a count witness
// only: no compared BND-JMP epilogue remains. The owned native fixture below
// carries the F2 E9 case, not an unrelated replacement .pdata index.
// PlayReady re-identified 2026-11-16 after KB5132061 (26300.9974): TDS
// e51ee70e -> 94f035b4, same SizeOfImage, new PDB key; every count re-read
// from the log line and unchanged (12,615 / 11,789 / 826).
// Re-identified 2026-12-09 after KB5135565/6 (26300.10248): TDS 94f035b4 ->
// 9bcbd4fb, SizeOfImage 6d4000 -> 6d6000, new PDB key. The image grew: 12,638
// records, 11,789 -> 11,810 agreements per unwinder, 828 skipped, still zero
// disagreements and refusals. The same update rebuilt quartz.dll without its
// 14 `.setframe rax, 0` functions (0 refusals now, 5,188 agreements per
// unwinder, 8 skipped). mfperfhelper.dll still carries the same 14. The rdex
// code these rows judge is the code that passed against the old files at
// 2411c097.
const KNOWN_CASES: &[KnownCase] = &[
    KnownCase {
        name: "nvcpl.dll",
        identity: None,
        disagreements: &[],
        refusals: &[],
        far_by_value: 3,
        agreed: [12_654, 12_654],
        could_not: &[("no body pc outside an epilogue", 5)],
        must_agree: &[8106, 8115, 8119],
        why: "the only UWOP_SAVE_NONVOL_FAR in System32, three records; the host restores rbx from the slot the facts name and writes no pointer for it, so these three are judged by value",
    },
    KnownCase {
        name: "Windows.Media.Protection.PlayReady.dll",
        identity: Some((
            0x9bcb_d4fb,
            0x6d_6000,
            "Windows.Media.Protection.PlayReady.pdb",
            "96E081A07D446212E8E703C36CCBEFA31",
        )),
        disagreements: &[],
        refusals: &[],
        far_by_value: 0,
        agreed: [11_810, 11_810],
        could_not: &[("no body pc outside an epilogue", 828)],
        must_agree: &[],
        why: "count witness only on this identity: 12,638 records, 11,810 agreements per unwinder, 828 skipped and zero disagreements/refusals; the compared PCs no longer contain an f2 e9 epilogue on this build, so the owned native bnd_epilogue.c fixture carries exactly that case",
    },
    KnownCase {
        name: "quartz.dll",
        identity: None,
        disagreements: &[],
        refusals: &[],
        far_by_value: 0,
        agreed: [5_188, 5_188],
        could_not: &[("no body pc outside an epilogue", 8)],
        must_agree: &[],
        why: "until 26300.10248 it carried mfperfhelper.dll's 14 `.setframe rax, 0` functions; that update rebuilt it without them, and every record it has agrees with both unwinders",
    },
    KnownCase {
        name: "mfperfhelper.dll",
        identity: None,
        disagreements: &[],
        refusals: &[("PE0323", 14)],
        far_by_value: 0,
        agreed: [1_438, 1_438],
        could_not: &[],
        must_agree: &[],
        why: "14 hand-written functions state `.setframe rax, 0`, which encodes as FrameRegister 0; the host then restores xmm6 and xmm7 relative to the body's Rsp, so no slot from the entry exists to state (quartz.dll carried the same 14 until 26300.10248)",
    },
];

/// Which way a [`KnownCase`] column moved. The columns do not move alike: fewer
/// disagreements can be a fix, while fewer agreements is a comparison that
/// stopped running, and that must not read as one.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
#[derive(Clone, Copy)]
enum Moved {
    CoverageLost,
    CoverageGained,
    DefectsFell,
    DefectsRose,
    DefectsChanged,
}

/// Every row's last word, whichever way it moved.
const REBUILT_IMAGE: &str = "A rebuilt image moves these either way: if its build changed, check the move in both directions against the host before updating the row";

#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
impl Moved {
    /// What a count of comparisons that ran says, `known` being the row's.
    fn compared(now: usize, known: usize) -> Self {
        if now < known {
            Self::CoverageLost
        } else {
            Self::CoverageGained
        }
    }

    /// What a count of comparisons that did not run says. Skips that moved
    /// between reasons at one total are lost until diagnosed.
    fn skipped(now: usize, known: usize) -> Self {
        if now < known {
            Self::CoverageGained
        } else {
            Self::CoverageLost
        }
    }

    /// What a count of disagreements or refusals says.
    fn defects(now: usize, known: usize) -> Self {
        match now.cmp(&known) {
            std::cmp::Ordering::Less => Self::DefectsFell,
            std::cmp::Ordering::Greater => Self::DefectsRose,
            std::cmp::Ordering::Equal => Self::DefectsChanged,
        }
    }

    fn advice(self) -> &'static str {
        match self {
            Self::CoverageLost => {
                "Fewer agreements or more skips is coverage lost: find what stopped comparing, and do not lower the row to make this pass."
            }
            Self::CoverageGained => {
                "More agreements or fewer skips is coverage gained: find what began comparing before raising the row."
            }
            Self::DefectsFell => {
                "Fewer disagreements or refusals may be a fix: confirm that one is what changed, then lower the row in the same commit."
            }
            Self::DefectsRose => {
                "More disagreements or refusals is a new defect until shown otherwise: find it before touching the row."
            }
            Self::DefectsChanged => {
                "The same count of other disagreements or refusals is another defect: find it before touching the row."
            }
        }
    }
}

/// Where `case` differs from what the run measured, one sentence each, by the
/// image's name and with what to do about that column; empty when it matches
/// exactly.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
fn known_case_problems(case: &KnownCase, answer: &KnownAnswer<'_>) -> Vec<String> {
    let KnownAnswer {
        disagreements,
        refusals,
        far_by_value,
        ..
    } = *answer;
    let name = case.name;
    let what_to_do = |moved: Moved| {
        format!(
            "KNOWN_CASES says of it: {}. {} {REBUILT_IMAGE}",
            case.why,
            moved.advice()
        )
    };
    let mut problems = Vec::new();
    let known_disagreements = usize::from(!case.disagreements.is_empty());
    let texts_match = disagreements.len() == known_disagreements
        && disagreements
            .iter()
            .all(|found| case.disagreements.iter().all(|text| found.contains(text)));
    if !texts_match {
        let moved = Moved::defects(disagreements.len(), known_disagreements);
        problems.push(format!(
            "{name}: {} disagreement(s), not the known {:?}: {disagreements:?}. {}",
            disagreements.len(),
            case.disagreements,
            what_to_do(moved)
        ));
    }
    let known: BTreeMap<&str, usize> = case.refusals.iter().copied().collect();
    if *refusals != known {
        let moved = Moved::defects(refusals.values().sum(), known.values().sum());
        problems.push(format!(
            "{name}: refusals {refusals:?}, not the known {known:?}. {}",
            what_to_do(moved)
        ));
    }
    if far_by_value != case.far_by_value {
        problems.push(format!(
            "{name}: {far_by_value} register(s) judged by value for want of a host pointer, not the known {}. {}",
            case.far_by_value,
            what_to_do(Moved::compared(far_by_value, case.far_by_value))
        ));
    }
    let skipped: BTreeMap<String, usize> = case
        .could_not
        .iter()
        .map(|(reason, count)| (reason.to_string(), *count))
        .collect();
    for (index, unwinder) in ["virtual_unwind", "the host"].into_iter().enumerate() {
        let (agreed, could_not) = (answer.agreed[index], answer.could_not[index]);
        if agreed != case.agreed[index] {
            problems.push(format!(
                "{name}: {agreed} record(s) agreed against {unwinder}, not the known {}: comparisons were gained or lost. {}",
                case.agreed[index],
                what_to_do(Moved::compared(agreed, case.agreed[index]))
            ));
        }
        if *could_not != skipped {
            let moved = Moved::skipped(could_not.values().sum(), skipped.values().sum());
            problems.push(format!(
                "{name}: skipped against {unwinder} {could_not:?}, not the known {skipped:?}: a comparison that does not run proves nothing. {}",
                what_to_do(moved)
            ));
        }
    }
    for entry in case.must_agree {
        if !answer.agreed_entries.contains(entry) {
            problems.push(format!(
                "{name}: entry {entry} did not agree with the host, and this row is about it: disagreed, refused or no longer compared. {}",
                what_to_do(Moved::CoverageLost)
            ));
        }
    }
    problems
}

/// The standing red control: every way a row can move goes red by the
/// image's name, and an exact match is silent.
#[test]
fn a_known_case_that_moves_goes_red_by_its_name() {
    const REASON: &str = "no body pc outside an epilogue";
    let case = KnownCase {
        name: "known.dll",
        identity: None,
        disagreements: &["entry 7", "register 3"],
        refusals: &[("PE0323", 2)],
        far_by_value: 1,
        agreed: [100, 100],
        could_not: &[(REASON, 5)],
        must_agree: &[9],
        why: "the reason",
    };
    let matching = vec!["(b) known.dll entry 7: register 3: the facts say".to_string()];
    let refused = BTreeMap::from([("PE0323", 2)]);
    let skipped = BTreeMap::from([(REASON.to_string(), 5)]);
    let entries = BTreeSet::from([8, 9]);
    /// Exactly the row, with `change` made to one column of the answer.
    fn with<'a>(
        disagreements: &'a [String],
        refusals: &'a BTreeMap<&'static str, usize>,
        skipped: &'a BTreeMap<String, usize>,
        entries: &'a BTreeSet<usize>,
        change: impl FnOnce(&mut KnownAnswer<'a>),
    ) -> KnownAnswer<'a> {
        let mut answer = KnownAnswer {
            disagreements,
            refusals,
            far_by_value: 1,
            agreed: [100, 100],
            could_not: [skipped, skipped],
            agreed_entries: entries,
        };
        change(&mut answer);
        answer
    }
    let exact = with(&matching, &refused, &skipped, &entries, |_| {});
    assert!(known_case_problems(&case, &exact).is_empty());

    let two_disagreements = [matching.clone(), matching.clone()].concat();
    let other_disagreement = vec!["(b) known.dll entry 8: register 3".to_string()];
    let one_refused = BTreeMap::from([("PE0323", 1)]);
    let three_refused = BTreeMap::from([("PE0323", 3)]);
    let other_code = BTreeMap::from([("PE0324", 2)]);
    let more_skipped = BTreeMap::from([(REASON.to_string(), 6)]);
    let fewer_skipped = BTreeMap::from([(REASON.to_string(), 4)]);
    let moved_reason = BTreeMap::from([(REASON.to_string(), 4), ("a new reason".to_string(), 1)]);
    let new_reason = BTreeMap::from([(REASON.to_string(), 5), ("a new reason".to_string(), 1)]);
    let without_the_entry = BTreeSet::from([8]);
    type Change<'a> = Box<dyn FnOnce(&mut KnownAnswer<'a>) + 'a>;
    const LOST: &str = "is coverage lost";
    const GAINED: &str = "is coverage gained";
    const FELL: &str = "may be a fix";
    const ROSE: &str = "is a new defect";
    const OTHER: &str = "is another defect";
    let moved: Vec<(&str, &str, Change<'_>)> = vec![
        (
            "a disagreement fixed",
            FELL,
            Box::new(|a| a.disagreements = &[]),
        ),
        (
            "one more disagreement",
            ROSE,
            Box::new(|a| a.disagreements = &two_disagreements),
        ),
        (
            "another disagreement",
            OTHER,
            Box::new(|a| a.disagreements = &other_disagreement),
        ),
        (
            "a refusal fixed",
            FELL,
            Box::new(|a| a.refusals = &one_refused),
        ),
        (
            "one more refusal",
            ROSE,
            Box::new(|a| a.refusals = &three_refused),
        ),
        (
            "another code",
            OTHER,
            Box::new(|a| a.refusals = &other_code),
        ),
        ("no far save judged", LOST, Box::new(|a| a.far_by_value = 0)),
        (
            "one more far save judged",
            GAINED,
            Box::new(|a| a.far_by_value = 2),
        ),
        ("one comparison lost", LOST, Box::new(|a| a.agreed[1] = 99)),
        ("one lost from ours", LOST, Box::new(|a| a.agreed[0] = 99)),
        (
            "one comparison gained",
            GAINED,
            Box::new(|a| a.agreed[1] = 101),
        ),
        (
            "one more skipped",
            LOST,
            Box::new(|a| a.could_not[1] = &more_skipped),
        ),
        (
            "one more skipped by ours",
            LOST,
            Box::new(|a| a.could_not[0] = &more_skipped),
        ),
        (
            "one fewer skipped",
            GAINED,
            Box::new(|a| a.could_not[1] = &fewer_skipped),
        ),
        (
            "a new reason",
            LOST,
            Box::new(|a| a.could_not[1] = &new_reason),
        ),
        (
            "skips moved between reasons",
            LOST,
            Box::new(|a| a.could_not[1] = &moved_reason),
        ),
        (
            "the entry no longer compared",
            LOST,
            Box::new(|a| a.agreed_entries = &without_the_entry),
        ),
    ];
    for (what, advice, change) in moved {
        let answer = with(&matching, &refused, &skipped, &entries, change);
        let problems = known_case_problems(&case, &answer);
        assert_eq!(problems.len(), 1, "{what}: {problems:?}");
        let problem = &problems[0];
        assert!(
            problem.starts_with("known.dll: ")
                && problem.contains("the reason")
                && problem.contains(advice)
                && problem.contains(REBUILT_IMAGE),
            "{what}: {problems:?}"
        );
        // The review's case: a comparison lost must not be told it is a fix.
        for other in [LOST, GAINED, FELL, ROSE, OTHER] {
            assert!(
                other == advice || !problem.contains(other),
                "{what}: `{other}` is another column's advice: {problems:?}"
            );
        }
    }
    // The reviewer's case: the whole image stops comparing, and no column that
    // counts a defect moves.
    let nothing = BTreeSet::new();
    let silent = KnownAnswer {
        disagreements: &matching,
        refusals: &refused,
        far_by_value: 1,
        agreed: [0, 0],
        could_not: [&more_skipped, &more_skipped],
        agreed_entries: &nothing,
    };
    let problems = known_case_problems(&case, &silent);
    assert_eq!(problems.len(), 5, "{problems:?}");
    assert!(problems.iter().any(|problem| problem.contains("entry 9")));
    assert!(
        problems.iter().all(|problem| problem.contains(LOST)),
        "{problems:?}"
    );
}

/// The swept images that left the comparison without a reason to: a file the
/// loader would not take, or a `.pdata` that would not read. Both are pinned at
/// zero, because the floors alone would miss a loss of ten images. An image
/// with no `.pdata` is not here: 21 of the sweep have none, and that is the file.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
fn lost_from_the_sweep(load_failed: &[String], unreadable_pdata: &[String]) -> Vec<String> {
    let lines = |what: &str, names: &[String]| -> Vec<String> {
        names.iter().map(|name| format!("{what}: {name}")).collect()
    };
    [
        lines("did not load", load_failed),
        lines("unreadable .pdata", unreadable_pdata),
    ]
    .concat()
}

/// The standing red control: an image lost either way is named, and nothing
/// lost is silent.
#[test]
fn an_image_lost_from_the_sweep_goes_red_by_name() {
    assert!(lost_from_the_sweep(&[], &[]).is_empty());
    assert_eq!(
        lost_from_the_sweep(&["a.dll".to_string()], &[]),
        ["did not load: a.dll"]
    );
    assert_eq!(
        lost_from_the_sweep(&[], &["b.dll: the reason".to_string()]),
        ["unreadable .pdata: b.dll: the reason"]
    );
}

/// What the comparison reached, in the units the floors hold.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
#[derive(Clone, Copy)]
struct Reached {
    images: usize,
    internal_primaries: usize,
    host_primaries: usize,
    gs_only: usize,
}

/// The floors. Measured 2026-11-06 on Windows 10.0.26200.8037 with
/// `cargo test -p rdex --test frame_facts_host_oracle -- --nocapture` under
/// every strict variable: 139 images, 285,718 records, 268,397 primaries
/// agreeing with both unwinders, 29,365 `/GS`-only functions. The named four
/// give 87,333 of the records, 82,322 primaries and 8,259 `/GS`-only.
///
/// **The margin** is what the largest swept image holds, then 3% of the rest,
/// so one DLL lost cannot trip a floor alone while a lost comparison still
/// does: 27,213 primaries (`windowsudk.shellcommon.dll`) and 5,805 `/GS`-only
/// (`shell32.dll`). The image count takes 8%, as the floor of 2026-10-20 did.
/// Every floor is above the 36, 140,000 and 15,000 it replaces.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
const FLOORS: Reached = Reached {
    images: 128,
    internal_primaries: 233_000,
    host_primaries: 233_000,
    gs_only: 22_500,
};

/// Each floor `reached` falls short of, by the floor's name and with both
/// numbers; empty when all hold.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
fn floor_shortfalls(reached: Reached, floors: Reached) -> Vec<String> {
    [
        ("images", "images compared", reached.images, floors.images),
        (
            "internal_primaries",
            "primaries agreed with rdex's unwinder",
            reached.internal_primaries,
            floors.internal_primaries,
        ),
        (
            "host_primaries",
            "primaries agreed with the host's unwinder",
            reached.host_primaries,
            floors.host_primaries,
        ),
        (
            "gs_only",
            "/GS-only functions",
            reached.gs_only,
            floors.gs_only,
        ),
    ]
    .into_iter()
    .filter(|(_, _, got, floor)| got < floor)
    .map(|(name, what, got, floor)| format!("floor `{name}`: {got} {what}, under {floor}"))
    .collect()
}

/// The standing red control: each floor, raised one past what was reached,
/// goes red by its own name and no other, and a floor met is silent.
#[test]
fn a_raised_floor_goes_red_by_its_name() {
    let reached = Reached {
        images: 10,
        internal_primaries: 20,
        host_primaries: 30,
        gs_only: 40,
    };
    assert_eq!(floor_shortfalls(reached, reached), Vec::<String>::new());
    type Raise = (&'static str, fn(&mut Reached));
    let raised: [Raise; 4] = [
        ("images", |f| f.images += 1),
        ("internal_primaries", |f| f.internal_primaries += 1),
        ("host_primaries", |f| f.host_primaries += 1),
        ("gs_only", |f| f.gs_only += 1),
    ];
    for (name, raise) in raised {
        let mut floors = reached;
        raise(&mut floors);
        let short = floor_shortfalls(reached, floors);
        assert_eq!(short.len(), 1, "raising {name}: {short:?}");
        assert!(
            short[0].starts_with(&format!("floor `{name}`:")),
            "raising {name}: {short:?}"
        );
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Ties this module's `#[cfg]` to the gate's claim, as the other host
    /// oracles do: compiled out on a host the gate says can run it is a
    /// build error, not an `ok` that compared nothing.
    pub(super) const COMPILED: () = ();

    use std::path::{Path, PathBuf};

    use rdex::facts::{
        ContextPointers, FrameFacts, HandlerKind, HandlerNames, MemoryTrait, PeImage,
        PeRuntimeFunction, Permission, UnwindCode, frame_facts, frame_facts_resolving,
        read_pe_exception_directory, read_pe_exception_directory_from_memory, read_pe_exports,
        read_pe_exports_from_memory, read_pe_imports, read_unwind_info, virtual_unwind,
    };
    use remu64::memory::OwnedMemory;

    use super::frame_check::{self, Stack, Verdict};
    use super::{
        BTreeMap, BTreeSet, FLOORS, KNOWN_CASES, KnownAnswer, Reached, STRICT, SWEEP_MODULUS,
        cxx_fixture, floor_shortfalls, host_sample, known_case_problems, lost_from_the_sweep,
    };

    #[allow(non_snake_case)]
    mod win32 {
        use core::ffi::c_void;

        pub type Handle = *mut c_void;
        pub const MEM_COMMIT: u32 = 0x1000;
        pub const MEM_RESERVE: u32 = 0x2000;
        pub const PAGE_READWRITE: u32 = 0x04;
        pub const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;

        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
            pub fn GetCurrentProcess() -> Handle;
            pub fn ReadProcessMemory(
                process: Handle,
                address: *const c_void,
                buffer: *mut c_void,
                size: usize,
                read: *mut usize,
            ) -> i32;
            pub fn VirtualAlloc(
                address: *mut c_void,
                size: usize,
                allocation_type: u32,
                protect: u32,
            ) -> *mut c_void;
        }

        /// `RtlVirtualUnwind(HandlerType, ImageBase, ControlPc, FunctionEntry,
        /// ContextRecord, HandlerData, EstablisherFrame, ContextPointers)`.
        pub type RtlVirtualUnwind = unsafe extern "system" fn(
            u32,
            u64,
            u64,
            *const u8,
            *mut u8,
            *mut u64,
            *mut u64,
            *mut c_void,
        ) -> *const c_void;
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The module at `path`, mapped into this process without its `DllMain`;
    /// never freed.
    fn load(path: &Path) -> Option<u64> {
        let name = wide(&path.to_string_lossy());
        // SAFETY: `name` is NUL-terminated; the handle is checked.
        let handle = unsafe {
            win32::LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                win32::DONT_RESOLVE_DLL_REFERENCES,
            )
        };
        (!handle.is_null()).then_some(handle as u64)
    }

    fn rtl_virtual_unwind() -> win32::RtlVirtualUnwind {
        let ntdll = load(Path::new("C:\\Windows\\System32\\ntdll.dll")).expect("ntdll");
        // SAFETY: a live module handle and a NUL-terminated name.
        let address = unsafe {
            win32::GetProcAddress(
                ntdll as win32::Handle,
                c"RtlVirtualUnwind".as_ptr() as *const u8,
            )
        };
        assert!(!address.is_null(), "ntdll exports RtlVirtualUnwind");
        // SAFETY: the export has the documented signature the type spells.
        unsafe { std::mem::transmute::<*const core::ffi::c_void, win32::RtlVirtualUnwind>(address) }
    }

    /// `size` bytes of this process at `address`, or `None` where the
    /// process does not let them be read.
    fn read_host(address: u64, size: usize) -> Option<Vec<u8>> {
        let mut buffer = vec![0u8; size];
        let mut read = 0usize;
        // SAFETY: ReadProcessMemory on this process copies into `buffer`,
        // which holds `size` bytes, and fails rather than faults on a page
        // that cannot be read.
        let ok = unsafe {
            win32::ReadProcessMemory(
                win32::GetCurrentProcess(),
                address as *const core::ffi::c_void,
                buffer.as_mut_ptr().cast(),
                size,
                &mut read,
            )
        };
        (ok != 0 && read == size).then_some(buffer)
    }

    /// The module mapped at `base`, copied page for page as the host mapped
    /// it into an engine memory at the same base: every page the process
    /// lets be read, nothing else.
    fn copy_module(memory: &mut OwnedMemory, base: u64) {
        let header = read_host(base, 0x1000).expect("a module's header page");
        let e_lfanew = u32::from_le_bytes(header[0x3c..0x40].try_into().unwrap()) as usize;
        let field = e_lfanew + 0x18 + 0x38;
        let size_of_image = u64::from(u32::from_le_bytes(
            header[field..field + 4].try_into().unwrap(),
        ));
        // Runs of readable pages, each mapped once.
        let mut run: Vec<u8> = Vec::new();
        let mut run_start = 0u64;
        let flush = |memory: &mut OwnedMemory, start: u64, bytes: &mut Vec<u8>| {
            if !bytes.is_empty() {
                memory
                    .map(
                        start,
                        bytes.len(),
                        Permission::READ | Permission::WRITE | Permission::EXEC,
                    )
                    .unwrap();
                memory.write(start, bytes).unwrap();
                bytes.clear();
            }
        };
        let mut offset = 0u64;
        while offset < size_of_image {
            match read_host(base + offset, 0x1000) {
                Some(page) => {
                    if run.is_empty() {
                        run_start = base + offset;
                    }
                    run.extend_from_slice(&page);
                }
                None => flush(memory, run_start, &mut run),
            }
            offset += 0x1000;
        }
        flush(memory, run_start, &mut run);
    }

    /// The pattern stack on the host, written once.
    struct HostStack {
        stack: Stack,
        pattern: Vec<u8>,
    }

    fn host_stack(size: usize) -> HostStack {
        // SAFETY: a fresh anonymous allocation, checked against null; never
        // freed, one per test.
        let low = unsafe {
            win32::VirtualAlloc(
                std::ptr::null_mut(),
                size,
                win32::MEM_COMMIT | win32::MEM_RESERVE,
                win32::PAGE_READWRITE,
            )
        } as u64;
        assert!(low != 0, "VirtualAlloc of the pattern stack");
        let pattern = frame_check::counting_pattern(low, size);
        // SAFETY: `low` is a committed read-write buffer of `size` bytes.
        unsafe { std::ptr::copy_nonoverlapping(pattern.as_ptr(), low as *mut u8, size) };
        HostStack {
            stack: Stack {
                low,
                high: low + size as u64,
                entry: low + size as u64 - 0x1_0000,
            },
            pattern,
        }
    }

    /// The host's pattern stack, the same bytes at the same address in
    /// `memory`. The host's copy is written again: an unwind reads it only.
    fn map_stack(memory: &mut OwnedMemory, host: &HostStack) {
        memory
            .map(
                host.stack.low,
                host.pattern.len(),
                Permission::READ | Permission::WRITE,
            )
            .unwrap();
        memory.write(host.stack.low, &host.pattern).unwrap();
    }

    /// `sizeof(CONTEXT)` on AMD64, and the offsets used.
    const CONTEXT_SIZE: usize = 0x4d0;
    const CONTEXT_FLAGS: usize = 0x30;
    const CONTEXT_ALL: u32 = 0x0010_001f;
    const CONTEXT_RAX: usize = 0x78;
    const CONTEXT_RIP: usize = 0xf8;
    const CONTEXT_XMM0: usize = 0x1a0;
    const HANDLER_DATA_SENTINEL: u64 = 0xD00D_D00D_D00D_D00D;

    #[repr(C, align(16))]
    struct HostContext([u8; CONTEXT_SIZE]);

    impl HostContext {
        fn from_probe(probe: &frame_check::Probe) -> Self {
            let mut host = HostContext([0u8; CONTEXT_SIZE]);
            host.0[CONTEXT_FLAGS..CONTEXT_FLAGS + 4].copy_from_slice(&CONTEXT_ALL.to_le_bytes());
            for (index, value) in probe.context.gpr.iter().enumerate() {
                let at = CONTEXT_RAX + index * 8;
                host.0[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            host.0[CONTEXT_RIP..CONTEXT_RIP + 8].copy_from_slice(&probe.context.rip.to_le_bytes());
            for (index, value) in probe.context.xmm.iter().enumerate() {
                let at = CONTEXT_XMM0 + index * 16;
                host.0[at..at + 16].copy_from_slice(&value.to_le_bytes());
            }
            host
        }

        fn u64_at(&self, at: usize) -> u64 {
            u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
        }
    }

    /// What the host answered for one probe.
    struct HostAnswer {
        restored_from: ContextPointers,
        gpr: [u64; 16],
        rip: u64,
        handler: Option<u64>,
    }

    fn host_unwind(
        unwind: win32::RtlVirtualUnwind,
        base: u64,
        entry_address: u64,
        probe: &frame_check::Probe,
    ) -> HostAnswer {
        let mut context = HostContext::from_probe(probe);
        let mut handler_data = HANDLER_DATA_SENTINEL;
        let mut establisher = 0u64;
        // KNONVOLATILE_CONTEXT_POINTERS: FloatingContext[16], then
        // IntegerContext[16].
        let mut pointers = [0u64; 32];
        // SAFETY: `entry_address` is a RUNTIME_FUNCTION of a module mapped
        // for the life of this process; the context is a full aligned
        // CONTEXT; the out-pointers are live locals; the frame the context
        // describes lies inside the committed pattern stack, which
        // `frame_check::probe` checked against every slot the facts name.
        let handler = unsafe {
            unwind(
                1,
                base,
                probe.pc,
                entry_address as *const u8,
                context.0.as_mut_ptr(),
                &mut handler_data,
                &mut establisher,
                pointers.as_mut_ptr().cast(),
            )
        };
        let as_slot = |pointer: u64| (pointer != 0).then_some(pointer);
        HostAnswer {
            restored_from: ContextPointers {
                integer: std::array::from_fn(|index| as_slot(pointers[16 + index])),
                xmm: std::array::from_fn(|index| as_slot(pointers[index])),
            },
            gpr: std::array::from_fn(|index| context.u64_at(CONTEXT_RAX + index * 8)),
            rip: context.u64_at(CONTEXT_RIP),
            handler: (!handler.is_null()).then_some(handler as u64),
        }
    }

    /// Why a comparison could not be made, by its kind.
    fn reason_class(why: &str) -> String {
        for (prefix, class) in [
            ("a machine frame", "machine frame"),
            ("the frame reaches", "frame past the pattern stack"),
            ("no offset from", "no body pc outside an epilogue"),
            ("epilogue_at", "epilogue matcher refused"),
            ("virtual_unwind refused", "rdex's unwinder refused"),
        ] {
            if why.starts_with(prefix) {
                return class.to_string();
            }
        }
        format!("other: {why}")
    }

    #[derive(Default)]
    struct Tally {
        images: Vec<String>,
        records: usize,
        primaries: usize,
        fragments: usize,
        refused: BTreeMap<&'static str, usize>,
        internal_agreed: usize,
        internal_primaries_agreed: usize,
        internal_could_not: BTreeMap<String, usize>,
        host_agreed: usize,
        host_primaries_agreed: usize,
        host_could_not: BTreeMap<String, usize>,
        /// The `.pdata` indices of the records the host agreed on.
        host_agreed_entries: BTreeSet<usize>,
        handlers_compared: usize,
        disagreements: Vec<String>,
        /// Registers the host restored from a `UWOP_SAVE_NONVOL_FAR` with no
        /// pointer, so judged by value.
        far_by_value: usize,
        kinds: BTreeMap<String, usize>,
        gs_only: usize,
        /// Swept images not compared, by why, so a log line cannot read one
        /// with no `.pdata` as one that failed to load.
        load_failed: Vec<String>,
        no_pdata: Vec<String>,
        unreadable_pdata: Vec<String>,
        /// Refusals on the four named images, pinned at zero (review M2).
        named_refused: Vec<String>,
        /// Handlers whose kind the code's shape gave and an export names,
        /// and how many of those the name confirmed (review M4).
        kinds_by_name: usize,
        kinds_confirmed: usize,
        /// The same against the image's PDB publics: compared, and confirmed
        /// (task FACADE4 M4). `_on_gate` counts those on the named images
        /// whose PDB the gate's pre-flight guarantees, by the kind the code
        /// gave, which the floors hold.
        kinds_by_pdb: usize,
        kinds_by_pdb_confirmed: usize,
        kinds_by_pdb_on_gate: BTreeMap<String, usize>,
        /// A shape-given kind whose handler RVA the PDB has no public for.
        kinds_pdb_unnamed: usize,
        /// Handlers the PDB names as a known kind the code's shape did not
        /// give (`None`): reported, not judged — the shape is not claimed
        /// to know every build.
        kinds_pdb_only: BTreeMap<String, usize>,
        /// Images whose PDB was read, and the named gate images whose PDB
        /// was not (with why).
        pdb_images: Vec<String>,
        pdb_missing_on_gate: Vec<String>,
    }

    /// The PDB publics of the image at `path`, by RVA, from the local symbol
    /// store (only a PDB whose GUID and age are the image's).
    #[cfg(feature = "pdb-symbols")]
    fn pdb_publics(path: &Path) -> Result<BTreeMap<u32, Vec<String>>, String> {
        use pdb::FallibleIterator;
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let image = PeImage::load(&bytes).map_err(|e| format!("{}: {e:#}", path.display()))?;
        let pdb_path = super::symbol_store::store_pdb(&image)?;
        let file =
            std::fs::File::open(&pdb_path).map_err(|e| format!("{}: {e}", pdb_path.display()))?;
        let mut pdb = pdb::PDB::open(file).map_err(|e| format!("{}: {e}", pdb_path.display()))?;
        let address_map = pdb.address_map().map_err(|e| e.to_string())?;
        let globals = pdb.global_symbols().map_err(|e| e.to_string())?;
        let mut iter = globals.iter();
        let mut publics: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        while let Some(symbol) = iter.next().map_err(|e| e.to_string())? {
            if let Ok(pdb::SymbolData::Public(data)) = symbol.parse()
                && let Some(rva) = data.offset.to_rva(&address_map)
            {
                publics
                    .entry(rva.0)
                    .or_default()
                    .push(data.name.to_string().into_owned());
            }
        }
        Ok(publics)
    }

    #[cfg(not(feature = "pdb-symbols"))]
    fn pdb_publics(_: &Path) -> Result<BTreeMap<u32, Vec<String>>, String> {
        Err("this test was built without rdex's pdb-symbols feature".to_string())
    }

    /// Whether `name` is the file name of an image in
    /// `symbol_store::GATE_IMAGES` under System32: one whose PDB the gate's
    /// pre-flight guarantees.
    fn on_gate(name: &str) -> bool {
        super::symbol_store::GATE_IMAGES.iter().any(|image| {
            image
                .strip_prefix("C:\\Windows\\System32\\")
                .is_some_and(|file| file.eq_ignore_ascii_case(name))
        })
    }

    /// Every System32 DLL but the named four, sorted by lower-cased name.
    fn listing(named: &[&str]) -> Vec<PathBuf> {
        let mut all: Vec<PathBuf> = std::fs::read_dir("C:\\Windows\\System32")
            .expect("System32 lists")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
                    && path.is_file()
            })
            .filter(|path| {
                let name = path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_ascii_lowercase();
                !named.contains(&name.as_str())
            })
            .collect();
        by_name(&mut all);
        all
    }

    fn by_name(paths: &mut [PathBuf]) {
        paths.sort_by_key(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .to_ascii_lowercase()
        });
    }

    fn file_name(path: &Path) -> String {
        path.file_name().unwrap().to_string_lossy().into_owned()
    }

    /// The System32 DLLs of the sweep: one in [`SWEEP_MODULUS`], by name.
    fn sweep(listed: &[PathBuf]) -> Vec<PathBuf> {
        listed
            .iter()
            .filter(|path| host_sample::takes(&file_name(path), SWEEP_MODULUS))
            .cloned()
            .collect()
    }

    /// The property the sweep is for, on this host's own listing: without any
    /// one sampled DLL, or with one more name anywhere in the order, the
    /// sample differs by that name at most.
    #[test]
    fn one_dll_more_or_less_moves_the_sweep_by_at_most_that_dll() {
        let listed = listing(&NAMED);
        let picked = sweep(&listed);
        assert!(!picked.is_empty() && picked.len() < listed.len());
        for gone in &picked {
            let rest: Vec<PathBuf> = listed.iter().filter(|p| *p != gone).cloned().collect();
            let expected: Vec<PathBuf> = picked.iter().filter(|p| *p != gone).cloned().collect();
            assert_eq!(sweep(&rest), expected, "without {}", gone.display());
        }
        let mut gained = 0;
        for phantom in (0..500).map(|n| format!("{}{n}.dll", ["0", "m", "z"][n % 3])) {
            let path = Path::new("C:\\Windows\\System32").join(&phantom);
            let mut more = listed.clone();
            more.push(path.clone());
            by_name(&mut more);
            let mut expected = picked.clone();
            if host_sample::takes(&phantom, SWEEP_MODULUS) {
                expected.push(path);
                by_name(&mut expected);
                gained += 1;
            }
            assert_eq!(sweep(&more), expected, "with {phantom}");
        }
        assert!(gained > 0, "no phantom name was one the sweep takes");
    }

    fn one_image(
        tally: &mut Tally,
        unwind: win32::RtlVirtualUnwind,
        path: &Path,
        host_stack: &HostStack,
        required: bool,
    ) {
        let name = file_name(path);
        let Some(base) = load(path) else {
            assert!(!required, "{name} does not load into this process");
            tally.load_failed.push(name);
            return;
        };
        let mut memory = OwnedMemory::new();
        copy_module(&mut memory, base);
        map_stack(&mut memory, host_stack);
        let stack = host_stack.stack;
        let table = match read_pe_exception_directory_from_memory(&memory, base) {
            Ok(table) if !table.is_empty() => table,
            Ok(_) => {
                assert!(!required, "{name} has no .pdata");
                tally.no_pdata.push(name);
                return;
            }
            Err(error) => {
                assert!(!required, "{name} has no readable .pdata: {error}");
                tally.unreadable_pdata.push(format!("{name}: {error}"));
                return;
            }
        };
        let (pdata_rva, _) = rdex::pe_image::mapped_data_directory(&memory, base, 3)
            .expect("headers")
            .expect("an exception directory");
        tally.images.push(name.clone());
        // The module's exports by RVA: the names a handler's kind by shape is
        // held to where the module exports the handler.
        let exports: BTreeMap<u32, String> = read_pe_exports_from_memory(&memory, base)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|export| match (export.target, export.name) {
                (rdex::facts::PeExportTarget::Address { rva }, Some(name)) => Some((rva, name)),
                _ => None,
            })
            .collect();
        // The image's PDB publics by RVA (M4): the witness that names the
        // statically linked handlers the exports never do.
        let gate = required && on_gate(&name);
        let publics = match pdb_publics(path) {
            Ok(publics) => {
                tally.pdb_images.push(name.clone());
                Some(publics)
            }
            Err(why) => {
                if gate {
                    tally.pdb_missing_on_gate.push(format!("{name}: {why}"));
                }
                None
            }
        };
        for (index, function) in table.iter().enumerate() {
            tally.records += 1;
            let facts = match frame_facts(&memory, base, function) {
                Ok(facts) => facts,
                Err(error) => {
                    *tally.refused.entry(error.code()).or_default() += 1;
                    if required {
                        tally
                            .named_refused
                            .push(format!("{name} entry {index} {function:x?}: {error}"));
                    }
                    continue;
                }
            };
            if let Some(handler) = &facts.handler
                && let Some(kind) = &handler.kind
                && let Some(exported) = exports.get(&handler.rva)
            {
                tally.kinds_by_name += 1;
                if HandlerKind::from_name(exported) == *kind {
                    tally.kinds_confirmed += 1;
                } else {
                    tally.disagreements.push(format!(
                        "{name} entry {index}: the handler at RVA {:#x} is {kind} by its code and exported as `{exported}`",
                        handler.rva
                    ));
                }
            }
            if let Some(handler) = &facts.handler
                && let Some(publics) = &publics
            {
                let named = publics.get(&handler.rva);
                match (&handler.kind, named) {
                    (Some(kind), Some(names)) => {
                        tally.kinds_by_pdb += 1;
                        if gate {
                            *tally
                                .kinds_by_pdb_on_gate
                                .entry(kind.to_string())
                                .or_default() += 1;
                        }
                        if names.iter().any(|n| HandlerKind::from_name(n) == *kind) {
                            tally.kinds_by_pdb_confirmed += 1;
                        } else {
                            tally.disagreements.push(format!(
                                "{name} entry {index}: the handler at RVA {:#x} is {kind} by its code and the PDB names it {names:?}",
                                handler.rva
                            ));
                        }
                    }
                    (Some(_), None) => tally.kinds_pdb_unnamed += 1,
                    (None, Some(names)) => {
                        for n in names {
                            if !matches!(HandlerKind::from_name(n), HandlerKind::Other(_)) {
                                *tally.kinds_pdb_only.entry(n.clone()).or_default() += 1;
                            }
                        }
                    }
                    (None, None) => {}
                }
            }
            let primary = facts.chain.len() == 1;
            if primary {
                tally.primaries += 1;
            } else {
                tally.fragments += 1;
            }
            if let Some(handler) = &facts.handler {
                let kind = handler
                    .kind
                    .as_ref()
                    .map_or("(by name only)".to_string(), |kind| kind.to_string());
                *tally.kinds.entry(kind).or_default() += 1;
                if handler.kind == Some(HandlerKind::GsHandlerCheck) {
                    tally.gs_only += 1;
                }
            }
            let what = || format!("{name} entry {index} {function:x?}");
            match frame_check::against_virtual_unwind(&memory, base, &facts, &stack) {
                Verdict::Agrees => {
                    tally.internal_agreed += 1;
                    tally.internal_primaries_agreed += usize::from(primary);
                }
                Verdict::CouldNotCompare(why) => {
                    *tally
                        .internal_could_not
                        .entry(reason_class(&why))
                        .or_default() += 1;
                }
                Verdict::Disagrees(why) => {
                    tally.disagreements.push(format!("(a) {}: {why}", what()))
                }
            }
            let probe = match frame_check::probe(&memory, base, &facts, &stack) {
                Ok(probe) => probe,
                Err(why) => {
                    *tally.host_could_not.entry(reason_class(&why)).or_default() += 1;
                    continue;
                }
            };
            let entry_address = if function.unwind_info & 1 != 0 {
                base + u64::from(function.unwind_info & !1)
            } else {
                base + u64::from(pdata_rva) + 12 * index as u64
            };
            let host = host_unwind(unwind, base, entry_address, &probe);
            let far = frame_check::far_integer_saves(&memory, base, &facts);
            let (restored_from, by_value) =
                frame_check::far_saves_by_value(&facts, &probe, &host.restored_from, &far);
            tally.far_by_value += by_value;
            match frame_check::compare(&facts, &probe, &restored_from, &host.gpr, host.rip) {
                Verdict::Agrees => {
                    tally.host_agreed += 1;
                    tally.host_primaries_agreed += usize::from(primary);
                    tally.host_agreed_entries.insert(index);
                }
                Verdict::CouldNotCompare(why) => {
                    *tally.host_could_not.entry(reason_class(&why)).or_default() += 1;
                }
                Verdict::Disagrees(why) => {
                    tally.disagreements.push(format!("(b) {}: {why}", what()))
                }
            }
            let expected_handler = facts
                .handler
                .as_ref()
                .filter(|handler| handler.flags & 1 != 0)
                .map(|handler| base + u64::from(handler.rva));
            tally.handlers_compared += 1;
            if host.handler != expected_handler {
                tally.disagreements.push(format!(
                    "(b) {}: the host's EHANDLER answer is {:#x?}, the facts' is {expected_handler:#x?}",
                    what(),
                    host.handler
                ));
            }
        }
    }

    /// The images every run compares, lower-cased; the sweep leaves them out.
    const NAMED: [&str; 4] = ["kernelbase.dll", "ntdll.dll", "combase.dll", "mshtml.dll"];

    /// The named images and the sweep, every record against both unwinders.
    #[test]
    fn every_record_restores_from_the_slots_the_facts_name_on_both_unwinders() {
        let named = NAMED;
        let unwind = rtl_virtual_unwind();
        let mut tally = Tally::default();
        let system32 = Path::new("C:\\Windows\\System32");
        let stack = host_stack(8 << 20);
        for name in named {
            one_image(&mut tally, unwind, &system32.join(name), &stack, true);
        }
        let listed = listing(&named);
        let swept = sweep(&listed);
        for path in &swept {
            one_image(&mut tally, unwind, path, &stack, false);
        }
        let could_not = |map: &BTreeMap<String, usize>| map.values().sum::<usize>();
        let refused: usize = tally.refused.values().sum();
        eprintln!(
            "frame facts oracle: {} images compared ({} named, {} of the {} of {} listed DLLs swept: {} have no .pdata, {} an unreadable one, {} did not load), {} records ({} primaries, {} fragments), {} refused {:?}",
            tally.images.len(),
            named.len(),
            tally.images.len() - named.len(),
            swept.len(),
            listed.len(),
            tally.no_pdata.len(),
            tally.unreadable_pdata.len(),
            tally.load_failed.len(),
            tally.records,
            tally.primaries,
            tally.fragments,
            refused,
            tally.refused
        );
        eprintln!(
            "  (a) rdex's virtual_unwind: {} agreed ({} primaries), could not compare {} {:?}",
            tally.internal_agreed,
            tally.internal_primaries_agreed,
            could_not(&tally.internal_could_not),
            tally.internal_could_not
        );
        eprintln!(
            "  (b) the host's RtlVirtualUnwind: {} agreed ({} primaries), could not compare {} {:?}; {} EHANDLER answers compared",
            tally.host_agreed,
            tally.host_primaries_agreed,
            could_not(&tally.host_could_not),
            tally.host_could_not,
            tally.handlers_compared
        );
        eprintln!(
            "  handler kinds {:?}; /GS-only (GsHandlerCheck): {}; kinds by code held to an export's name: {} of {}",
            tally.kinds, tally.gs_only, tally.kinds_confirmed, tally.kinds_by_name
        );
        eprintln!(
            "  kinds by code held to the PDB's name: {} of {} (on the gate images {:?}), {} with no public at the handler; named by the PDB only (the shape gave none): {:?}; PDBs read for {} images: {}",
            tally.kinds_by_pdb_confirmed,
            tally.kinds_by_pdb,
            tally.kinds_by_pdb_on_gate,
            tally.kinds_pdb_unnamed,
            tally.kinds_pdb_only,
            tally.pdb_images.len(),
            tally.pdb_images.join(", ")
        );
        eprintln!("  images: {}", tally.images.join(", "));
        eprintln!(
            "  swept, not compared: no .pdata [{}]; unreadable .pdata [{}]; did not load [{}]",
            tally.no_pdata.join(", "),
            tally.unreadable_pdata.join("; "),
            tally.load_failed.join(", ")
        );
        assert!(
            tally.disagreements.is_empty(),
            "{} disagreement(s), the first:\n{}",
            tally.disagreements.len(),
            tally
                .disagreements
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        // Floors and caps: measured on this host's System32, a margin below
        // and above. The images go in the message: a sweep that fell short
        // says what it did reach, and the log of a green run says the rest.
        let short = floor_shortfalls(
            Reached {
                images: tally.images.len(),
                internal_primaries: tally.internal_primaries_agreed,
                host_primaries: tally.host_primaries_agreed,
                gs_only: tally.gs_only,
            },
            FLOORS,
        );
        assert!(
            short.is_empty(),
            "{}\nimages compared: {}",
            short.join("\n"),
            tally.images.join(", ")
        );
        // M4: the shape-given kinds held to the PDB's names, floored over
        // the named images whose PDB the gate guarantees. Without those
        // PDBs the comparison did not run: red under the strict variable.
        if tally.pdb_missing_on_gate.is_empty() {
            for (kind, floor) in FLOORS_KINDS_BY_PDB {
                let compared = tally
                    .kinds_by_pdb_on_gate
                    .get(&kind.to_string())
                    .copied()
                    .unwrap_or(0);
                assert!(
                    compared >= *floor,
                    "{compared} handler(s) the code gives {kind} held to the PDB's name on the gate images, under the floor of {floor}: {:?}",
                    tally.kinds_by_pdb_on_gate
                );
            }
        } else {
            let why = format!(
                "the PDB of {} named gate image(s) was not read, so the handler kinds were not held to a name: {}",
                tally.pdb_missing_on_gate.len(),
                tally.pdb_missing_on_gate.join("; ")
            );
            assert!(
                std::env::var(STRICT).as_deref() != Ok("1"),
                "{STRICT}=1 but {why}"
            );
            eprintln!("skipping the PDB floor: {why}");
        }
        // Review M2: no refusal on the named images, and every bucket capped
        // by its own reason at its measured size, not one share of all.
        assert!(
            tally.named_refused.is_empty(),
            "{} refusal(s) on the named images:\n{}",
            tally.named_refused.len(),
            tally.named_refused.join("\n")
        );
        // The refusals over the sample, the named images and the sweep:
        // measured 0 (2026-10-20, again 2026-11-06), so pinned at zero rather
        // than capped. Over all of System32 there are 28, `PE0323` on the two
        // images KNOWN_CASES holds; the sample does not reach them.
        assert_eq!(
            refused, 0,
            "refusals over the sample, measured 0: {:?}",
            tally.refused
        );
        // Measured 0 and 0 on 2026-11-06. `required` is false for a swept
        // image, so nothing else stops one leaving the tally: the floors have
        // room for ten images and 35,000 primaries.
        let lost = lost_from_the_sweep(&tally.load_failed, &tally.unreadable_pdata);
        assert!(
            lost.is_empty(),
            "{} swept image(s) left the comparison; a reader or the host changed, so find which before lowering anything:\n{}",
            lost.len(),
            lost.join("\n")
        );
        for (which, buckets) in [
            ("(a)", &tally.internal_could_not),
            ("(b)", &tally.host_could_not),
        ] {
            for (reason, count) in buckets {
                let cap = CAPS_COULD_NOT
                    .iter()
                    .find(|(class, _)| class == reason)
                    .map_or(0, |(_, cap)| *cap);
                assert!(
                    *count <= cap,
                    "{which} could not compare, {reason}: {count}, above its cap of {cap}"
                );
            }
        }
    }

    /// Every image of [`KNOWN_CASES`], whatever the sweep takes, against both
    /// unwinders, held to exactly what it is known to answer. `nvcpl.dll` is a
    /// display driver's, so an image a host lacks is a named skip, and red
    /// under the strict variable.
    #[test]
    fn the_known_cases_outside_the_sample_stay_what_they_were() {
        let unwind = rtl_virtual_unwind();
        let stack = host_stack(8 << 20);
        let strict = std::env::var(STRICT).as_deref() == Ok("1");
        let mut problems = Vec::new();
        for case in KNOWN_CASES {
            let path = Path::new("C:\\Windows\\System32").join(case.name);
            if !path.is_file() {
                assert!(
                    !strict,
                    "{STRICT}=1 but {} is not on this host, so what KNOWN_CASES says of it was not compared",
                    path.display()
                );
                eprintln!("skipping {}: not on this host", case.name);
                continue;
            }
            if let Some((tds, size, pdb_name, pdb_key)) = case.identity {
                let bytes = std::fs::read(&path).expect("known-case identity file");
                let image = PeImage::load(&bytes).expect("known-case identity image");
                assert_eq!(
                    image.time_date_stamp(),
                    tds,
                    "{} TDS: re-measure before changing the count row",
                    case.name
                );
                assert_eq!(image.size_of_image(), size, "{} SizeOfImage", case.name);
                assert_eq!(
                    super::symbol_store::pdb_key(&image).expect("known-case PDB identity"),
                    (pdb_name.to_string(), pdb_key.to_string()),
                    "{} PDB identity",
                    case.name
                );
                eprintln!(
                    "known case {} identity: TDS {tds:08x}, SizeOfImage {size:x}, PDB {pdb_name}/{pdb_key}; count witness only; owned native fixture carries f2 e9",
                    case.name
                );
            }
            let mut tally = Tally::default();
            one_image(&mut tally, unwind, &path, &stack, false);
            eprintln!(
                "known case {}: {} records, {} disagreement(s), refusals {:?}, {} judged by value; agreed {} and {}, skipped {:?} and {:?}",
                case.name,
                tally.records,
                tally.disagreements.len(),
                tally.refused,
                tally.far_by_value,
                tally.internal_agreed,
                tally.host_agreed,
                tally.internal_could_not,
                tally.host_could_not
            );
            if tally.images.is_empty() {
                problems.push(format!(
                    "{}: not compared: no .pdata [{}], unreadable .pdata [{}], did not load [{}]",
                    case.name,
                    tally.no_pdata.join(", "),
                    tally.unreadable_pdata.join("; "),
                    tally.load_failed.join(", ")
                ));
                continue;
            }
            problems.extend(known_case_problems(
                case,
                &KnownAnswer {
                    disagreements: &tally.disagreements,
                    refusals: &tally.refused,
                    far_by_value: tally.far_by_value,
                    agreed: [tally.internal_agreed, tally.host_agreed],
                    could_not: [&tally.internal_could_not, &tally.host_could_not],
                    agreed_entries: &tally.host_agreed_entries,
                },
            ));
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// Ordinary body PCs use the public facts unchanged. For the three
    /// explicit epilogue PCs, step ONLY the owned add/pop instructions by
    /// hand: after ADD, RSP is entry-8; after POP, RSP is entry and RBX is
    /// already restored. The remaining-save projection is a test expectation,
    /// not a claim that FrameFacts describes epilogues. No epilogue matcher
    /// chooses or filters these PCs; a missing F2 branch must disagree.
    #[test]
    fn owned_native_bnd_epilogue_matches_facts_on_both_unwinders() {
        let Some(built) = super::bnd_epilogue::build(STRICT) else {
            return;
        };
        let image = PeImage::load(&built.bytes()).expect("owned BND image");
        let (index, function) = super::bnd_epilogue::entry(&image);
        let base = load(&built.dll).expect("owned BND native module");
        let mut memory = OwnedMemory::new();
        copy_module(&mut memory, base);
        super::bnd_epilogue::check_layout(&memory, base, &function);
        let stack = host_stack(1 << 20);
        map_stack(&mut memory, &stack);
        let facts = frame_facts(&memory, base, &function).expect("owned BND frame facts");
        assert_eq!(facts.stack_allocation, 40);
        assert_eq!(facts.integer_slot(3), Some(-8));
        assert_eq!(facts.saved_integers.len(), 1);
        assert!(facts.saved_xmm.is_empty() && facts.frame.is_none() && facts.handler.is_none());
        let body =
            frame_check::probe(&memory, base, &facts, &stack.stack).expect("owned body probe");
        assert_eq!(body.pc, base + u64::from(function.begin) + 5);
        let (pdata, _) = rdex::pe_image::mapped_data_directory(&memory, base, 3)
            .expect("owned headers")
            .expect("owned .pdata");
        let entry_address = base + u64::from(pdata) + 12 * index as u64;
        let unwind = rtl_virtual_unwind();
        for &(offset, remaining, popped) in super::bnd_epilogue::PCS {
            let mut probe = body.clone();
            probe.pc = base + u64::from(function.begin + offset);
            probe.context.rip = probe.pc;
            probe.context.gpr[4] = probe.entry_rsp - remaining;
            if popped {
                probe.context.gpr[3] = frame_check::pattern_at(probe.entry_rsp - 8);
            }
            let mut remaining_facts = facts.clone();
            remaining_facts.stack_allocation = remaining;
            if popped {
                remaining_facts.saved_integers.clear();
            }
            let host = host_unwind(unwind, base, entry_address, &probe);
            let guest = virtual_unwind(
                &memory,
                base,
                probe.pc,
                &function,
                &probe.context,
                rdex::facts::HandlerType::None,
            )
            .expect("owned BND virtual_unwind");
            assert_eq!(
                frame_check::compare(
                    &remaining_facts,
                    &probe,
                    &host.restored_from,
                    &host.gpr,
                    host.rip
                ),
                Verdict::Agrees,
                "owned BND host/facts at +{offset}"
            );
            assert_eq!(
                frame_check::compare(
                    &remaining_facts,
                    &probe,
                    &guest.restored_from,
                    &guest.context.gpr,
                    guest.context.rip
                ),
                Verdict::Agrees,
                "owned BND rdex/facts at +{offset}"
            );
            let mut expected = probe.context.gpr;
            expected[3] = frame_check::pattern_at(probe.entry_rsp - 8);
            expected[4] = probe.entry_rsp + 8;
            assert_eq!(
                host.gpr, expected,
                "owned BND host final registers at +{offset}"
            );
            assert_eq!(
                guest.context.gpr, expected,
                "owned BND rdex final registers at +{offset}"
            );
            assert_eq!(guest.context.xmm, probe.context.xmm);
            assert_eq!(host.handler, None);
            assert_eq!(guest.handler, None);
            assert_eq!(
                guest.restored_from, host.restored_from,
                "owned BND restore slots at +{offset}"
            );
        }
        eprintln!(
            "owned native BND frame-facts witness: body PCs +5,+6 and epilogue PCs +7,+11,+12 (f2 e9) agreed on both unwinders; RSP=entry+8, RIP=pattern(entry), RBX=pattern(entry-8)"
        );
    }

    /// The control the judging by value owes on a real image: every far save
    /// of `nvcpl.dll` agrees where the host read it, and the same frame eight
    /// bytes up makes the host restore the register from the neighbouring
    /// slot, which reads as a disagreement naming the register. So a far save
    /// restored from the wrong slot could not pass as the right one.
    #[test]
    fn a_far_save_of_a_real_image_read_from_the_next_slot_disagrees() {
        let unwind = rtl_virtual_unwind();
        let host_stack = host_stack(8 << 20);
        let strict = std::env::var(STRICT).as_deref() == Ok("1");
        let path = Path::new("C:\\Windows\\System32").join("nvcpl.dll");
        let Some(base) = path.is_file().then(|| load(&path)).flatten() else {
            assert!(!strict, "{STRICT}=1 but nvcpl.dll is not on this host");
            eprintln!("skipping nvcpl.dll: not on this host");
            return;
        };
        let mut memory = OwnedMemory::new();
        copy_module(&mut memory, base);
        map_stack(&mut memory, &host_stack);
        let table = read_pe_exception_directory_from_memory(&memory, base).expect(".pdata");
        let (pdata_rva, _) = rdex::pe_image::mapped_data_directory(&memory, base, 3)
            .expect("headers")
            .expect("an exception directory");
        let mut judged = 0usize;
        for (index, function) in table.iter().enumerate() {
            let Ok(facts) = frame_facts(&memory, base, function) else {
                continue;
            };
            let far = frame_check::far_integer_saves(&memory, base, &facts);
            if far.is_empty() {
                continue;
            }
            let probe = frame_check::probe(&memory, base, &facts, &host_stack.stack)
                .unwrap_or_else(|why| panic!("entry {index}: {why}"));
            let entry_address = base + u64::from(pdata_rva) + 12 * index as u64;
            let host = host_unwind(unwind, base, entry_address, &probe);
            let (filled, by_value) =
                frame_check::far_saves_by_value(&facts, &probe, &host.restored_from, &far);
            assert_eq!(by_value, far.len(), "entry {index}");
            assert_eq!(
                frame_check::compare(&facts, &probe, &filled, &host.gpr, host.rip),
                Verdict::Agrees,
                "entry {index}"
            );
            let mut context = probe.context.clone();
            context.gpr[4] += 8;
            let moved = frame_check::Probe {
                pc: probe.pc,
                entry_rsp: probe.entry_rsp + 8,
                context,
            };
            let next_slot = host_unwind(unwind, base, entry_address, &moved);
            for register in &far {
                let index_of = usize::from(*register);
                let slot = facts
                    .integer_slot(*register)
                    .expect("a far save has a slot");
                assert_eq!(
                    next_slot.gpr[index_of],
                    frame_check::pattern_value(probe.entry_rsp.wrapping_add_signed(slot) + 8),
                    "entry {index}: the host read the next slot"
                );
                let mut wrong = host.gpr;
                wrong[index_of] = next_slot.gpr[index_of];
                let verdict = frame_check::compare(&facts, &probe, &filled, &wrong, host.rip);
                assert!(
                    matches!(&verdict, Verdict::Disagrees(why) if why.contains(&format!("register {register}"))),
                    "entry {index}: {verdict:?}"
                );
                judged += 1;
            }
        }
        assert_eq!(judged, 3, "the known case's three registers");
    }

    /// Every `PE0323` record of `quartz.dll` and `mfperfhelper.dll`, on the
    /// real module: why the facts refuse, and that the unwinder need not.
    /// Since 26300.10248 only `mfperfhelper.dll` has any; `quartz.dll` is
    /// still walked, so records that come back are compared too.
    ///
    /// `frame_facts` has no answer to give. These functions move `Rsp` below
    /// the frame in their bodies, and the host reads the saved XMM registers
    /// off the body's `Rsp`, so their slots are no fixed distance from the
    /// entry, which is what a slot is. That is pinned here by moving `Rsp` and
    /// watching the XMM pointers follow it. `virtual_unwind` does have one,
    /// the host's, and is held to it register for register.
    #[test]
    fn the_set_fpreg_records_refused_as_facts_unwind_as_the_host_unwinds_them() {
        let unwind = rtl_virtual_unwind();
        let host_stack = host_stack(8 << 20);
        let entry_rsp = host_stack.stack.entry;
        let strict = std::env::var(STRICT).as_deref() == Ok("1");
        let mut compared = 0usize;
        for name in ["quartz.dll", "mfperfhelper.dll"] {
            let path = Path::new("C:\\Windows\\System32").join(name);
            let Some(base) = path.is_file().then(|| load(&path)).flatten() else {
                assert!(!strict, "{STRICT}=1 but {name} is not on this host");
                eprintln!("skipping {name}: not on this host");
                continue;
            };
            let mut memory = OwnedMemory::new();
            copy_module(&mut memory, base);
            map_stack(&mut memory, &host_stack);
            let table = read_pe_exception_directory_from_memory(&memory, base).expect(".pdata");
            let (pdata_rva, _) = rdex::pe_image::mapped_data_directory(&memory, base, 3)
                .expect("headers")
                .expect("an exception directory");
            for (index, function) in table.iter().enumerate() {
                if !frame_facts(&memory, base, function)
                    .is_err_and(|error| error.code() == "PE0323")
                {
                    continue;
                }
                let info = read_unwind_info(&memory, base, function.unwind_info).expect("info");
                // The frame `Rax` holds: the pushes and the allocation.
                let frame: u64 = info
                    .codes
                    .iter()
                    .map(|code| match *code {
                        UnwindCode::PushNonvol { .. } => 8,
                        UnwindCode::AllocSmall { size, .. }
                        | UnwindCode::AllocLarge { size, .. } => u64::from(size),
                        _ => 0,
                    })
                    .sum();
                let saved_xmm: Vec<(u8, u32)> = info
                    .codes
                    .iter()
                    .filter_map(|code| match *code {
                        UnwindCode::SaveXmm128 { reg, disp, .. } => Some((reg, disp)),
                        _ => None,
                    })
                    .collect();
                assert!(!saved_xmm.is_empty(), "{name} entry {index}: {info:x?}");
                let pc = base + u64::from(function.begin) + u64::from(info.size_of_prolog);
                let rax = entry_rsp - frame;
                for moved in [0u64, 0x100] {
                    let mut context = rdex::facts::ThreadContext::new_x64(0x1234, 0);
                    context.rip = pc;
                    context.gpr = std::array::from_fn(frame_check::sentinel);
                    context.xmm = std::array::from_fn(frame_check::xmm_sentinel);
                    context.gpr[0] = rax;
                    context.gpr[4] = rax - moved;
                    context.rflags = 0x202;
                    context.mxcsr = 0x1f80;
                    let what = format!("{name} entry {index}, Rsp {moved:#x} below Rax");
                    let probe = frame_check::Probe {
                        pc,
                        entry_rsp,
                        context: context.clone(),
                    };
                    let entry_address = base + u64::from(pdata_rva) + 12 * index as u64;
                    let host = host_unwind(unwind, base, entry_address, &probe);
                    let ours = virtual_unwind(
                        &memory,
                        base,
                        pc,
                        function,
                        &context,
                        rdex::facts::HandlerType::None,
                    )
                    .unwrap_or_else(|error| panic!("{what}: ours refused: {error:#}"));
                    assert_eq!(ours.context.gpr, host.gpr, "{what}");
                    assert_eq!(ours.context.rip, host.rip, "{what}");
                    assert_eq!(ours.restored_from, host.restored_from, "{what}");
                    assert_eq!(host.gpr[4], entry_rsp + 8, "{what}: Rsp came from Rax");
                    for (register, disp) in &saved_xmm {
                        assert_eq!(
                            host.restored_from.xmm[usize::from(*register)],
                            Some(rax - moved + u64::from(*disp)),
                            "{what}: xmm{register} is read off the body's Rsp"
                        );
                    }
                    compared += 1;
                }
            }
        }
        eprintln!("PE0323 records against the host: {compared} frames compared");
        assert!(
            compared == 28 || !strict,
            "{compared} frames compared, not mfperfhelper.dll's 14 records at two stack pointers each (quartz.dll's 14 went with 26300.10248)"
        );
    }

    /// Handler kinds by code held to the PDB's name on the named images
    /// whose PDB the gate guarantees (ntdll, kernelbase, combase; task
    /// FACADE4 M4), each kind the code gives floored on its own, so a shape
    /// that read one kind as the other cannot keep the total. Measured
    /// 2026-10-23 on Windows 10.0.26200: 4,051 `__GSHandlerCheck` and 104
    /// `__GSHandlerCheck_SEH`, every one confirmed, none without a public;
    /// set about 7% below, as the floors above are.
    const FLOORS_KINDS_BY_PDB: &[(HandlerKind, usize)] = &[
        (HandlerKind::GsHandlerCheck, 3_800),
        (HandlerKind::GsHandlerCheckSeh, 95),
    ];
    /// Each "could not compare" reason's cap; a reason not listed is capped
    /// at zero. Measured 2026-11-06 over the sweep [`FLOORS`] describes: 363
    /// records with no body pc outside an epilogue (43 of them on the named
    /// images), of 285,718, against 94 of 155,320 on 2026-10-20. The cap keeps
    /// the headroom 110 gave 94. The 4 machine frames that were a bucket are
    /// compared since fix round 1 (review I1).
    const CAPS_COULD_NOT: &[(&str, usize)] = &[("no body pc outside an epilogue", 425)];

    /// `seh.c`'s functions, with the handler the source and `/GS` give them.
    const SEH_KINDS: &[(&str, HandlerKind)] = &[
        ("seh_gs_only", HandlerKind::GsHandlerCheck),
        ("seh_with_gs_buffer", HandlerKind::GsHandlerCheckSeh),
        ("seh_aligned_gs", HandlerKind::GsHandlerCheckSeh),
        ("seh_simple", HandlerKind::CSpecificHandler),
        ("seh_finally", HandlerKind::CSpecificHandler),
        ("seh_nested", HandlerKind::CSpecificHandler),
    ];

    fn kinds_of(built: &cxx_fixture::Built, label: &str) {
        let image = PeImage::load(&built.bytes()).expect("the fixture loads");
        let memory = image.as_memory();
        let base = image.base();
        let table = read_pe_exception_directory(&image).expect(".pdata");
        let exports = read_pe_exports(&image).expect("exports");
        let imports = read_pe_imports(&image).expect("imports");
        let names = HandlerNames::new(&image, &imports, &exports);
        for (function, kind) in SEH_KINDS {
            let rva = exports
                .iter()
                .find(|export| export.name.as_deref() == Some(*function))
                .and_then(|export| match export.target {
                    rdex::facts::PeExportTarget::Address { rva } => Some(rva),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{label}: {function} is exported"));
            let entry: &PeRuntimeFunction =
                rdex::pe_exception::lookup_runtime_function(&table, rva)
                    .unwrap_or_else(|| panic!("{label}: {function} has a RUNTIME_FUNCTION"));
            let facts: FrameFacts =
                frame_facts_resolving(&memory, base, entry, &|va| names.resolve(va))
                    .unwrap_or_else(|error| panic!("{label} {function}: {error}"));
            assert_eq!(
                facts.handler.as_ref().and_then(|h| h.kind.clone()).as_ref(),
                Some(kind),
                "{label} {function}: {facts:#?}"
            );
            // The two the CRT links statically are known by their code
            // alone, with no resolver.
            if *kind != HandlerKind::CSpecificHandler {
                let by_shape = frame_facts(&memory, base, entry).unwrap();
                assert_eq!(
                    by_shape.handler.and_then(|h| h.kind).as_ref(),
                    Some(kind),
                    "{label} {function}, by shape"
                );
            }
        }
        eprintln!(
            "{label}: the handler kinds of {} seh.c functions agree with the source",
            SEH_KINDS.len()
        );
    }

    #[test]
    fn a_gs_only_function_is_gs_handler_check_as_the_compiler_built_it() {
        for target in [
            cxx_fixture::Target::MSVC_X64,
            cxx_fixture::Target::MSVC_X64.optimized(),
        ] {
            let built = match cxx_fixture::build("seh.c", target) {
                Ok(built) => built,
                Err(skip) => {
                    skip.require(STRICT);
                    return;
                }
            };
            kinds_of(&built, &format!("{target:?}"));
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
