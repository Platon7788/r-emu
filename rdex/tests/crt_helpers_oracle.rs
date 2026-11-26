//! `rdex::crt_helpers` held to the PDBs it does not need — task R22, slice
//! S0a (the oracle and the names, on the toolset `find_tool` yields).
//!
//! # The reference
//!
//! A PDB names the statically linked CRT helpers an image carries. The
//! role-name table here ([`ROLE_NAMES`]) says which name plays which
//! **role** at which width; a kind in rdex is a role, never a name, and
//! this table is the oracle's, never an identification source in rdex.
//! x86 PDB publics are decorated (`__chkstk`, `@__security_check_cookie@4`)
//! and are read undecorated ([`undecorate`]).
//!
//! # The legs
//!
//! * **L1**: the 25 images of `symbol_store::GATE_IMAGES` (System32 x64,
//!   SysWOW64 x86, the kernel images), each with the PDB its `RSDS` record
//!   names from the local store.
//! * **L1-ref**: ntdll's exports whose names are roles. The list is pinned
//!   ([`NTDLL_REFERENCE_EXPORTS`]) from the export table, and each must
//!   certify as the role its name gives through `crt_helpers::certify_at`.
//! * **L2**: `crt_helpers.c`, `crt_helpers.cpp` and `crt_lookalikes.c`
//!   built x64 and x86 over the flag matrix ([`l2_matrix`]), with their
//!   full PDBs, by every toolchain of [`L2_TOOLCHAINS`] (slice S0c): MSVC
//!   14.44, 14.51 and 14.52 through `cxx_fixture`'s direct path builder,
//!   and clang-cl pinned to LLVM 22. Floors and tallies are per toolchain.
//!
//! Each L1 and L2 image is answered twice. **Named**: the image's names and
//! the PDB's as the caller's symbols. **Blind**: `ignore_image_names(true)`
//! and no symbols, so every kind must come from an anchor and a
//! certificate; the precision floor applies here, where names cannot help.
//!
//! # Buckets, decided here from the bytes and the PDB, never from the answer
//!
//! Every PDB-named body is in exactly one bucket:
//! * `kernel-contract`: the image's subsystem is native; counted and capped,
//!   outside every recall floor;
//! * `folded`: the PDB gives the body a non-role name as well (identical
//!   code folded): could not compare; capped;
//! * `uncalled`: no `call`/`jmp rel32` reaches the body or a `jmp` thunk to
//!   it (a GS handler: no `UNWIND_INFO` names it); informational, capped
//!   only so a rise is seen;
//! * `called-not-anchored`: called, never in the anchor shape this file
//!   tests (`oracle::anchored`); capped, because a rise is an anchor
//!   regression. A failure report is anchored only through a site inside a
//!   cookie check that is itself anchored (ruling 1, 2026-10-23), and one
//!   no anchored check reaches is `uncalled`;
//! * `anchored`: the blind pass's denominator.
//!
//! The named pass's denominator is every body outside `kernel-contract` and
//! `folded`, plus every import whose name is a role's.
//!
//! The caps are per image and keyed by its `RSDS` GUID and age (a fixture's
//! by its build key), in `crt_helpers_l1.recorded` and
//! `crt_helpers_l2.recorded`, re-taken with `RDEX_CRT_HELPERS_BLESS=1`. On an
//! image whose key the record does not hold (a monthly update) the image is
//! listed by name and only the build-independent rules gate: precision, the
//! two cap-0 buckets (`refused-but-named`, `name-disagrees`), the presence
//! floors and the minimum denominators.
//!
//! The record also holds every PDB-named body's **layout**: its bytes with
//! branch displacements, RIP-relative displacements and relocated words
//! masked, as a SHA-256 prefix. It is an oracle-side detector of a layout
//! change (a new CRT build) and never a source; under a matching key the
//! layouts must be exactly the recorded ones.
//!
//! # Floors, and how each can fail
//!
//! * **Precision, 1.0 on the blind pass** (and checked on the named pass):
//!   red when a reported helper's body is named by the PDB as another role
//!   or as no role, or is a lookalike; red when the blind pass reports an
//!   import or a kind decided by a name.
//! * **Recall** per leg, pass, width and role, over its denominator, at
//!   [`RECALL_FLOOR`] (the design's target until slice S4 measures
//!   ratchets): red when an instance is not answered.
//! * **Minimum denominators** ([`MIN_DENOMINATORS`]): red when a
//!   leg's instance count for a role falls below the measured minimum; the
//!   (leg, pass, width, role) rows with no instance at all must be exactly
//!   [`NOT_COVERED_BY_LEG`], both ways, so no recall floor is computed over
//!   0/0 unnoticed.
//! * **Presence** (L2): every role at every width where it exists has at
//!   least one answered instance with a usable effect; red otherwise.
//! * **`refused-but-named` and `name-disagrees` (`PE0333`), cap 0**: red on
//!   one PDB-named body among the refused candidates or with a refuted
//!   effect, or one `PE0333`.
//! * **`partial`, cap 0** on L1 and L2: red on any reason the answer is not
//!   the whole image's.
//! * **Lookalikes**: each must be refused with the code (`PE0332`, or
//!   `PE0335` for the one a limit of the sandbox stops) when certified as
//!   the role it imitates, on the run and for the reason [`LOOKALIKES`]
//!   states; the hand-written probe must certify.
//!
//! # The certificates (slice S0b)
//!
//! Every PDB-named body of L1 and L2 that is not a `jmp [IAT]` stub or a
//! language handler is certified at its address as the role its name gives
//! (`crt_helpers::certify_at` on the blind pass's image, no anchor, no name
//! read), and so are the ntdll reference exports (L1-ref). Outside the
//! kernel images and the folded bodies, each must be answered: certified
//! with an observed effect, or inferred by name. Under the controller's
//! ruling C (2026-10-23) a cookie check is certified once its mismatch run
//! leaves it for a local function that does not come back; that function
//! (the failure report) is judged by the rest of the same run — observed at
//! a listed ending, inferred by name with the stop named at any other (the
//! Windows build's own `gs_report`) — and must be a PDB-named failure
//! report. A probe whose runs all leave by a tail `jmp` through an import
//! is inferred by name. Every (leg, width, role) row has a floor on its
//! answered and its observed counts ([`MIN_CERTIFIED`]); the bodies no
//! certificate answers are pinned by name ([`NOT_CERTIFIABLE`]). The
//! lookalikes of `crt_lookalikes.c` must be refused, each for its stated
//! reason, and its hand probe certified. The union of the encodings the
//! certified and inferred runs executed is `crt_helpers_encodings.recorded`,
//! which remu64's differential census holds to its cases; an encoding a
//! run executes that the record lacks is red.
//!
//! # Host requirements
//!
//! Windows on x86-64, the `pdb-symbols` feature, the PDBs of the 25 images
//! in the local symbol store, the MSVC toolsets 14.44, 14.51 and 14.52 for
//! both widths, and clang-cl 22 at the stock LLVM path.
//! `RDEX_REQUIRE_CRT_HELPERS_ORACLE=1` turns every skip into a failure
//! naming this variable — a missing toolchain by its tag and what was
//! looked for; `cargo xtask gate` sets it.

mod cxx_fixture;
mod host_files;
mod symbol_store;

use std::sync::atomic::{AtomicUsize, Ordering};

/// The strict-mode variable this file answers to.
const STRICT: &str = "RDEX_REQUIRE_CRT_HELPERS_ORACLE";

/// Set to `1` to re-take the two records from this run.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const BLESS: &str = "RDEX_CRT_HELPERS_BLESS";

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

fn strict() -> bool {
    std::env::var(STRICT).as_deref() == Ok("1")
}

/// A skip: named in lenient mode, a failure under the strict variable.
fn skip_decision(reason: &str, strict: bool) {
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{STRICT}=1 but {reason}; the comparisons that need it did not run, so this test verified nothing"
        );
    }
    eprintln!("skipping: {reason}");
}

fn skip(reason: &str) {
    skip_decision(reason, strict());
}

#[cfg(not(all(windows, target_arch = "x86_64", feature = "pdb-symbols")))]
fn host_can_run_the_oracle() -> bool {
    if cfg!(all(
        windows,
        target_arch = "x86_64",
        feature = "pdb-symbols"
    )) {
        return true;
    }
    skip("this host is not Windows on x86-64 built with the pdb-symbols feature");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| skip_decision("a test skip", true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
}

#[test]
fn lenient_mode_skips_quietly() {
    skip_decision("a test skip", false);
}

// ---------------------------------------------------------------------------
// Roles and their names
// ---------------------------------------------------------------------------

/// The image's width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Width {
    X64,
    X86,
}

/// The roles, as the oracle counts them (one row per `CrtHelperKind`
/// value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    StackProbe,
    AllocaProbe,
    AllocaProbe8,
    AllocaProbe16,
    SecurityCheckCookie,
    ReportGsFailure,
    GsHandlerCheck,
    GsHandlerCheckSeh,
    GsHandlerCheckEh,
    GsHandlerCheckEh4,
}

impl Role {
    const ALL: [Role; 10] = [
        Role::StackProbe,
        Role::AllocaProbe,
        Role::AllocaProbe8,
        Role::AllocaProbe16,
        Role::SecurityCheckCookie,
        Role::ReportGsFailure,
        Role::GsHandlerCheck,
        Role::GsHandlerCheckSeh,
        Role::GsHandlerCheckEh,
        Role::GsHandlerCheckEh4,
    ];

    /// Whether the role exists at `width`: the alloca probes are x86's,
    /// the GS language handlers x64's (x86 `/GS` has no handler of its own).
    fn exists_at(self, width: Width) -> bool {
        match self {
            Role::AllocaProbe | Role::AllocaProbe8 | Role::AllocaProbe16 => width == Width::X86,
            Role::GsHandlerCheck
            | Role::GsHandlerCheckSeh
            | Role::GsHandlerCheckEh
            | Role::GsHandlerCheckEh4 => width == Width::X64,
            _ => true,
        }
    }

    #[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
    fn is_handler(self) -> bool {
        matches!(
            self,
            Role::GsHandlerCheck
                | Role::GsHandlerCheckSeh
                | Role::GsHandlerCheckEh
                | Role::GsHandlerCheckEh4
        )
    }

    #[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
    fn is_probe(self) -> bool {
        matches!(
            self,
            Role::StackProbe | Role::AllocaProbe | Role::AllocaProbe8 | Role::AllocaProbe16
        )
    }

    /// rdex's kind for the role.
    fn kind(self) -> rdex::crt_helpers::CrtHelperKind {
        use rdex::HandlerKind;
        use rdex::crt_helpers::CrtHelperKind as K;
        match self {
            Role::StackProbe => K::StackProbe,
            Role::AllocaProbe => K::AllocaProbe,
            Role::AllocaProbe8 => K::AllocaProbeAligned { align: 8 },
            Role::AllocaProbe16 => K::AllocaProbeAligned { align: 16 },
            Role::SecurityCheckCookie => K::SecurityCheckCookie,
            Role::ReportGsFailure => K::ReportGsFailure,
            Role::GsHandlerCheck => K::GsHandlerCheck(HandlerKind::GsHandlerCheck),
            Role::GsHandlerCheckSeh => K::GsHandlerCheck(HandlerKind::GsHandlerCheckSeh),
            Role::GsHandlerCheckEh => K::GsHandlerCheck(HandlerKind::GsHandlerCheckEh),
            Role::GsHandlerCheckEh4 => K::GsHandlerCheck(HandlerKind::GsHandlerCheckEh4),
        }
    }

    /// The role of an rdex kind; `None` for a kind this table has no row
    /// for (which the precision check calls wrong).
    fn of_kind(kind: &rdex::crt_helpers::CrtHelperKind) -> Option<Role> {
        Role::ALL.into_iter().find(|role| role.kind() == *kind)
    }
}

/// Every known spelling of each role, **undecorated**, per width, and who
/// uses it. Documentation and the oracle's table; rdex never identifies by
/// it. The MinGW and libgcc rows are from memory and have no ground truth
/// on this host: no PDB carries them, so they are never measured here.
pub const ROLE_NAMES: &[(Role, Width, &str, &str)] = &[
    (
        Role::StackProbe,
        Width::X64,
        "__chkstk",
        "MSVC x64 CRT (chkstk.obj); ntdll x64 export",
    ),
    (
        Role::StackProbe,
        Width::X64,
        "_alloca_probe",
        "MSVC x64 CRT, a second name of __chkstk's body",
    ),
    (
        Role::StackProbe,
        Width::X64,
        "___chkstk_ms",
        "MinGW-w64 libgcc (unmeasured)",
    ),
    (
        Role::StackProbe,
        Width::X86,
        "___chkstk_ms",
        "MinGW libgcc (unmeasured)",
    ),
    (
        Role::AllocaProbe,
        Width::X86,
        "_chkstk",
        "MSVC x86 CRT (chkstk.obj); ntdll x86 export",
    ),
    (
        Role::AllocaProbe,
        Width::X86,
        "_alloca_probe",
        "MSVC x86 CRT, the body of _chkstk",
    ),
    (
        Role::AllocaProbe,
        Width::X86,
        "___chkstk",
        "libgcc x86 (unmeasured)",
    ),
    (
        Role::AllocaProbe,
        Width::X86,
        "__alloca",
        "libgcc x86 (unmeasured)",
    ),
    (
        Role::AllocaProbe8,
        Width::X86,
        "_alloca_probe_8",
        "MSVC x86 CRT (alloca16.obj)",
    ),
    (
        Role::AllocaProbe16,
        Width::X86,
        "_alloca_probe_16",
        "MSVC x86 CRT (alloca16.obj)",
    ),
    (
        Role::SecurityCheckCookie,
        Width::X64,
        "__security_check_cookie",
        "MSVC x64 CRT (amdsecgs.obj)",
    ),
    (
        Role::SecurityCheckCookie,
        Width::X86,
        "__security_check_cookie",
        "MSVC x86 CRT (secchk.obj), __fastcall",
    ),
    (
        Role::ReportGsFailure,
        Width::X64,
        "__report_gsfailure",
        "MSVC CRT (gs_report.obj)",
    ),
    (
        Role::ReportGsFailure,
        Width::X86,
        "__report_gsfailure",
        "MSVC CRT (gs_report.obj)",
    ),
    (
        Role::GsHandlerCheck,
        Width::X64,
        "__GSHandlerCheck",
        "MSVC x64 CRT (gshandler.obj)",
    ),
    (
        Role::GsHandlerCheckSeh,
        Width::X64,
        "__GSHandlerCheck_SEH",
        "MSVC x64 CRT (gshandlerseh.obj)",
    ),
    (
        Role::GsHandlerCheckEh,
        Width::X64,
        "__GSHandlerCheck_EH",
        "MSVC x64 CRT, __CxxFrameHandler3",
    ),
    (
        Role::GsHandlerCheckEh4,
        Width::X64,
        "__GSHandlerCheck_EH4",
        "MSVC x64 CRT, __CxxFrameHandler4",
    ),
];

/// Bodies in the fixtures that play a role under a name no table knows:
/// pinned as instances of that role.
pub const FIXTURE_ROLE_INSTANCES: &[(Role, Width, &str)] =
    &[(Role::StackProbe, Width::X86, "rdex_hand_stack_probe")];

/// The lookalikes of `crt_lookalikes.c`: the body, the width it exists at,
/// the role it imitates, and the reason it must be refused for — the run
/// that refuses it and a fragment of the refusal's sentence. Each must be
/// refused with its code for that reason when certified as that role, and
/// never be reported as a helper. A lookalike refused for another reason
/// is red: it no longer tests what it was written to.
pub const LOOKALIKES: &[Lookalike] = &[
    Lookalike {
        code: "PE0332",
        name: "lookalike_ret_only",
        width: Width::X64,
        role: Role::StackProbe,
        run: "size 0x7000",
        why: "never touched the stack page",
    },
    Lookalike {
        code: "PE0332",
        name: "lookalike_ret_only",
        width: Width::X86,
        role: Role::AllocaProbe,
        run: "size 0x3000",
        why: "not down by the size",
    },
    Lookalike {
        code: "PE0332",
        name: "lookalike_memset",
        width: Width::X64,
        role: Role::StackProbe,
        run: "size 0x7000",
        why: "did not return",
    },
    Lookalike {
        code: "PE0332",
        name: "lookalike_memset",
        width: Width::X86,
        role: Role::AllocaProbe,
        run: "size 0x3000",
        why: "not down by the size",
    },
    Lookalike {
        code: "PE0332",
        name: "lookalike_probe_no_move",
        width: Width::X86,
        role: Role::AllocaProbe,
        run: "size 0x3000",
        why: "not down by the size",
    },
    // Writes a global: refused on the matching run, where the write stops
    // it.
    Lookalike {
        code: "PE0332",
        name: "lookalike_cookie_check",
        width: Width::X64,
        role: Role::SecurityCheckCookie,
        run: "cookie matches",
        why: "did not return",
    },
    Lookalike {
        code: "PE0332",
        name: "lookalike_cookie_check",
        width: Width::X86,
        role: Role::SecurityCheckCookie,
        run: "cookie matches",
        why: "did not return",
    },
    // Writes nothing and returns on both sides: only the mismatch run tells
    // it from a check (the run that accepting any mismatch ending would
    // let through).
    Lookalike {
        code: "PE0332",
        name: "lookalike_cookie_compare",
        width: Width::X64,
        role: Role::SecurityCheckCookie,
        run: "cookie mismatches",
        why: "returned to the caller",
    },
    Lookalike {
        code: "PE0332",
        name: "lookalike_cookie_compare",
        width: Width::X86,
        role: Role::SecurityCheckCookie,
        run: "cookie mismatches",
        why: "returned to the caller",
    },
    // Returns on a match and spins on a mismatch (`jmp $`, inside the
    // body): its `jmp` is not a transfer out of the check, and the run
    // ends at the step budget, which certifies nothing (fix round 1,
    // review I1): PE0335, not a check whose report is its own interior.
    Lookalike {
        code: "PE0335",
        name: "lookalike_cookie_spin",
        width: Width::X64,
        role: Role::SecurityCheckCookie,
        run: "cookie mismatches",
        why: "a limit of the sandbox",
    },
    Lookalike {
        code: "PE0335",
        name: "lookalike_cookie_spin",
        width: Width::X86,
        role: Role::SecurityCheckCookie,
        run: "cookie mismatches",
        why: "a limit of the sandbox",
    },
];

/// One row of [`LOOKALIKES`].
pub struct Lookalike {
    /// The body's name in the PDB, undecorated.
    pub name: &'static str,
    /// The width it exists at.
    pub width: Width,
    /// The role it imitates.
    pub role: Role,
    /// The run that must refuse it.
    pub run: &'static str,
    /// A fragment of the refusal's sentence.
    pub why: &'static str,
    /// The refusal's code: `PE0332` for a run that showed something else
    /// than the role, `PE0335` for one a limit of the sandbox stopped.
    pub code: &'static str,
}

/// A PDB public's name without its x86 decoration: `_name` (cdecl),
/// `_name@N` (stdcall) and `@name@N` (fastcall) all give `name`. x64 names
/// carry no decoration and are returned as they are.
pub fn undecorate(name: &str, width: Width) -> &str {
    if width == Width::X64 {
        return name;
    }
    if let Some(rest) = name.strip_prefix('@') {
        return match rest.rsplit_once('@') {
            Some((stem, digits))
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) =>
            {
                stem
            }
            _ => rest,
        };
    }
    let Some(stem) = name.strip_prefix('_') else {
        return name;
    };
    match stem.rsplit_once('@') {
        Some((plain, digits))
            if !plain.is_empty()
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            plain
        }
        _ => stem,
    }
}

/// The role an undecorated name plays at `width`, from [`ROLE_NAMES`].
pub fn role_of_name(name: &str, width: Width) -> Option<Role> {
    ROLE_NAMES
        .iter()
        .find(|(_, w, n, _)| *w == width && *n == name)
        .map(|(role, ..)| *role)
}

/// The role of a fixture body named in [`FIXTURE_ROLE_INSTANCES`].
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn fixture_role_of_name(name: &str, width: Width) -> Option<Role> {
    FIXTURE_ROLE_INSTANCES
        .iter()
        .find(|(_, w, n)| *w == width && *n == name)
        .map(|(role, ..)| *role)
}

/// The role a PDB name plays, read both undecorated and as written: a full
/// PDB gives an x86 body its decorated public (`@__security_check_cookie@4`)
/// and its procedure's plain name (`__security_check_cookie`), and only the
/// first may be undecorated.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn role_of_pdb_name(name: &str, width: Width) -> Option<Role> {
    let plain = undecorate(name, width);
    role_of_name(plain, width)
        .or_else(|| fixture_role_of_name(plain, width))
        .or_else(|| role_of_name(name, width))
        .or_else(|| fixture_role_of_name(name, width))
}

#[test]
fn the_role_name_table_reads_every_spelling() {
    // x86 decorations, as a SysWOW64 PDB writes them.
    for (decorated, role) in [
        ("__chkstk", Role::AllocaProbe),
        ("__alloca_probe", Role::AllocaProbe),
        ("__alloca_probe_8", Role::AllocaProbe8),
        ("__alloca_probe_16", Role::AllocaProbe16),
        ("@__security_check_cookie@4", Role::SecurityCheckCookie),
        ("___report_gsfailure", Role::ReportGsFailure),
    ] {
        assert_eq!(
            role_of_name(undecorate(decorated, Width::X86), Width::X86),
            Some(role),
            "{decorated}"
        );
    }
    // x64 names are not undecorated: `__chkstk` is the x64 balanced probe,
    // not the x86 alloca probe it would be at the other width.
    assert_eq!(
        role_of_name(undecorate("__chkstk", Width::X64), Width::X64),
        Some(Role::StackProbe)
    );
    assert_eq!(undecorate("_name@12", Width::X86), "name");
    assert_eq!(undecorate("?f@@YAXXZ", Width::X86), "?f@@YAXXZ");
    // A name that is not a role's is none, and the CRT's neighbours of the
    // roles are not roles.
    for name in [
        "__GSHandlerCheckCommon",
        "__report_securityfailure",
        "__security_init_cookie",
        "__C_specific_handler",
    ] {
        assert_eq!(role_of_name(name, Width::X64), None, "{name}");
    }
    // Every role at every width where it exists has a spelling, and none
    // has one where it does not exist.
    for role in Role::ALL {
        for width in [Width::X64, Width::X86] {
            let named = ROLE_NAMES
                .iter()
                .any(|(r, w, ..)| *r == role && *w == width)
                || FIXTURE_ROLE_INSTANCES
                    .iter()
                    .any(|(r, w, _)| *r == role && *w == width);
            assert_eq!(named, role.exists_at(width), "{role:?} at {width:?}");
        }
        assert_eq!(Role::of_kind(&role.kind()), Some(role));
    }
}

// ---------------------------------------------------------------------------
// Legs, passes and floors
// ---------------------------------------------------------------------------

/// Which leg.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Leg {
    L1,
    L2,
}

/// Which pass.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Pass {
    Named,
    Blind,
}

/// The recall every (leg, pass, width, role) row is held to. **Not a
/// measurement**: the design's target (§3.3), which slice S4 replaces with
/// the ratchets it measures. On L2 it is expected to stay 1.0.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const RECALL_FLOOR: f64 = 1.0;

/// The fewest instances each row's recall is computed over: the counts
/// measured at landing, so a row that loses an instance is red (a fixture
/// that stopped calling a helper, a Windows build that dropped one, or an
/// oracle change that stopped seeing it). Named: every PDB-named body
/// outside `kernel-contract`, `folded` and `import-thunk`, plus the role
/// imports; blind: the `anchored` bodies. Per toolchain (slice S0c): L1's
/// is [`L1_TOOLCHAIN`], L2's each of [`L2_TOOLCHAINS`], so a toolchain
/// that loses an instance is red even when another gains one. The test
/// prints the measured rows in this table's form.
///
/// clang-cl x64 has 2 of each GS handler where MSVC has 8, 6, 3 and 1: its
/// own `/GS` frames name no `__GSHandlerCheck*` in their `UNWIND_INFO`
/// (the epilogue's cookie check alone), so the only handlers in its builds
/// are the static CRT's own, in the `/MT` and `/MTd` rows, and never the
/// `_EH4` one (clang-cl emits no `__CxxFrameHandler4`).
///
/// measured: on 2026-10-23 by RDEX_REQUIRE_CRT_HELPERS_ORACLE=1 cargo test -p rdex --test crt_helpers_oracle -- --nocapture (L1 on the RSDS keys in crt_helpers_l1.recorded; L2 on MSVC 14.44.35207 (cl 19.44.35229), 14.51.36231 (19.51.36260) and 14.52.36725 (19.52.36725), and clang-cl 22.1.8 on MSVC 14.51.36231's libraries; the three MSVC toolsets measured the same counts)
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const MIN_DENOMINATORS: &[(Leg, &str, Pass, Width, Role, usize)] = &[
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        16,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        15,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        15,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        15,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        12,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        2,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh4,
        7,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        7,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        4,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        4,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        6,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        6,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        11,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        14,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        14,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        15,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        12,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        2,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh4,
        7,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        3,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        2,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        6,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        6,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        9,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        9,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        11,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        11,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        9,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        9,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        8,
    ),
];

/// The (leg, toolchain, pass, width, role) rows with no instance at all:
/// exactly these, both ways. L1 has no x86 balanced probe (MSVC x86 has
/// none, and no MinGW image is in the leg), and SysWOW64's four
/// `_alloca_probe_8` bodies are never called, so the blind pass has no
/// anchored one. clang-cl has no `__GSHandlerCheck_EH4`: it emits no
/// `__CxxFrameHandler4`, and the static CRT objects its `/MT` builds link
/// do not carry that handler either ([`MIN_DENOMINATORS`]).
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const NOT_COVERED_BY_LEG: &[(Leg, &str, Pass, Width, Role)] = &[
    (
        Leg::L1,
        "windows",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
    ),
    (
        Leg::L1,
        "windows",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh4,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh4,
    ),
];

/// The fewest PDB-named bodies (outside the kernel images, the folded
/// bodies, the `jmp [IAT]` stubs and the language handlers) each (leg,
/// width, role) row answers, then the fewest of those with an observed
/// effect (task R22 S0b, and the fix round under ruling C). Every row with
/// a body run has one, and a row with none run is red.
///
/// "Answered" is observed, or inferred by name: a failure report judged by
/// its certified check's mismatch run at a stop off the closed list (the
/// Windows build's own `gs_report` captures the context into `.data` and
/// through `RtlCaptureContext`, which no run models), or a probe whose
/// runs all leave by a tail `jmp` through an import (SysWOW64 kernelbase's
/// `_alloca_probe_8`/`_16`). The second column is what keeps that from
/// growing silently: a body that falls from observed to inferred is red
/// there. The bodies no certificate answers are [`NOT_CERTIFIABLE`].
///
/// Per toolchain (slice S0c), as [`MIN_DENOMINATORS`]: on L2 every body of
/// every toolchain certified with an observed effect, the same counts on
/// each. The test prints the measured rows in this table's form.
///
/// measured: on 2026-10-23 by RDEX_REQUIRE_CRT_HELPERS_ORACLE=1 cargo test -p rdex --test crt_helpers_oracle certifies -- --nocapture (L1 on the RSDS keys in crt_helpers_l1.recorded; L2 on MSVC 14.44.35207, 14.51.36231 and 14.52.36725, and clang-cl 22.1.8 on MSVC 14.51.36231's libraries)
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const MIN_CERTIFIED: &[(Leg, &str, Width, Role, usize, usize)] = &[
    (Leg::L1, "windows", Width::X64, Role::StackProbe, 12, 12),
    (
        Leg::L1,
        "windows",
        Width::X64,
        Role::SecurityCheckCookie,
        14,
        14,
    ),
    (Leg::L1, "windows", Width::X64, Role::ReportGsFailure, 14, 6),
    (Leg::L1, "windows", Width::X86, Role::AllocaProbe, 3, 3),
    (Leg::L1, "windows", Width::X86, Role::AllocaProbe8, 4, 3),
    (Leg::L1, "windows", Width::X86, Role::AllocaProbe16, 4, 3),
    (
        Leg::L1,
        "windows",
        Width::X86,
        Role::SecurityCheckCookie,
        6,
        6,
    ),
    (Leg::L1, "windows", Width::X86, Role::ReportGsFailure, 6, 2),
    (Leg::L2, "clang-cl-22", Width::X64, Role::StackProbe, 9, 9),
    (
        Leg::L2,
        "clang-cl-22",
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (Leg::L2, "clang-cl-22", Width::X86, Role::StackProbe, 2, 2),
    (Leg::L2, "clang-cl-22", Width::X86, Role::AllocaProbe, 9, 9),
    (Leg::L2, "clang-cl-22", Width::X86, Role::AllocaProbe8, 7, 7),
    (
        Leg::L2,
        "clang-cl-22",
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Width::X86,
        Role::SecurityCheckCookie,
        11,
        11,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Width::X86,
        Role::ReportGsFailure,
        11,
        11,
    ),
    (Leg::L2, "msvc-14.44", Width::X64, Role::StackProbe, 9, 9),
    (
        Leg::L2,
        "msvc-14.44",
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (Leg::L2, "msvc-14.44", Width::X86, Role::StackProbe, 2, 2),
    (Leg::L2, "msvc-14.44", Width::X86, Role::AllocaProbe, 9, 9),
    (Leg::L2, "msvc-14.44", Width::X86, Role::AllocaProbe8, 7, 7),
    (Leg::L2, "msvc-14.44", Width::X86, Role::AllocaProbe16, 7, 7),
    (
        Leg::L2,
        "msvc-14.44",
        Width::X86,
        Role::SecurityCheckCookie,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Width::X86,
        Role::ReportGsFailure,
        11,
        11,
    ),
    (Leg::L2, "msvc-14.51", Width::X64, Role::StackProbe, 9, 9),
    (
        Leg::L2,
        "msvc-14.51",
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (Leg::L2, "msvc-14.51", Width::X86, Role::StackProbe, 2, 2),
    (Leg::L2, "msvc-14.51", Width::X86, Role::AllocaProbe, 9, 9),
    (Leg::L2, "msvc-14.51", Width::X86, Role::AllocaProbe8, 7, 7),
    (Leg::L2, "msvc-14.51", Width::X86, Role::AllocaProbe16, 7, 7),
    (
        Leg::L2,
        "msvc-14.51",
        Width::X86,
        Role::SecurityCheckCookie,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Width::X86,
        Role::ReportGsFailure,
        11,
        11,
    ),
    (Leg::L2, "msvc-14.52", Width::X64, Role::StackProbe, 9, 9),
    (
        Leg::L2,
        "msvc-14.52",
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (Leg::L2, "msvc-14.52", Width::X86, Role::StackProbe, 2, 2),
    (Leg::L2, "msvc-14.52", Width::X86, Role::AllocaProbe, 9, 9),
    (Leg::L2, "msvc-14.52", Width::X86, Role::AllocaProbe8, 7, 7),
    (Leg::L2, "msvc-14.52", Width::X86, Role::AllocaProbe16, 7, 7),
    (
        Leg::L2,
        "msvc-14.52",
        Width::X86,
        Role::SecurityCheckCookie,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Width::X86,
        Role::ReportGsFailure,
        11,
        11,
    ),
];

/// The fewest PDB-named bodies each (leg, toolchain, pass, width, role) row
/// of `crt_helpers` answers as their role, then the fewest of those with an
/// observed effect (task R22 S2): the denominators of [`MIN_DENOMINATORS`],
/// less what [`NOT_CERTIFIABLE`], [`BLIND_HANDLER_SHAPE_GAPS`] and
/// [`BLIND_ANCHOR_WINDOW_GAPS`] excuse,
/// plus the role imports on the named pass. Each floor is the measurement:
/// `both_passes` checks every floor raised by one is red on the same run,
/// so a floor left below a gain is red too. Handlers and imports are never
/// run (their effect is by name), so their observed floor is 0; a failure
/// report judged by its check's run at an unlisted stop is answered, not
/// observed. The test prints the measured rows in this table's form.
///
/// **L2 only** (fix round 1, review I5): L2's keys are the fixtures'
/// banners, so its sums are exact. L1's builds move with every Windows
/// update, so its floors are per image, under the image's `RSDS` key, in
/// `crt_helpers_l1.recorded`'s `answered` lines (`per_image_findings`): an
/// image whose build the record does not hold is named and judged by the
/// build-independent rules alone.
///
/// measured: on 2026-10-23 by RDEX_REQUIRE_CRT_HELPERS_ORACLE=1 cargo test -p rdex --test crt_helpers_oracle both_passes -- --nocapture (L2 on MSVC 14.44.35207, 14.51.36231 and 14.52.36725, and clang-cl 22.1.8 on MSVC 14.51.36231's libraries)
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const MIN_ANSWERED: &[(Leg, &str, Pass, Width, Role, usize, usize)] = &[
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        2,
        0,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        2,
        0,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        2,
        0,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
        2,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        7,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        11,
        11,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        11,
        11,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        1,
        0,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        1,
        0,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        1,
        0,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
        2,
        2,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
        7,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "clang-cl-22",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        8,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
        2,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        5,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        5,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        2,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
        2,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.44",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        8,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
        2,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        5,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        5,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        2,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
        2,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.51",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::StackProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheck,
        8,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckSeh,
        6,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh,
        3,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::StackProbe,
        2,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe8,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::SecurityCheckCookie,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Named,
        Width::X86,
        Role::ReportGsFailure,
        11,
        11,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::StackProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::ReportGsFailure,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheck,
        5,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckSeh,
        5,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh,
        2,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X64,
        Role::GsHandlerCheckEh4,
        1,
        0,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::StackProbe,
        2,
        2,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe,
        9,
        9,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe8,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::AllocaProbe16,
        7,
        7,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::SecurityCheckCookie,
        8,
        8,
    ),
    (
        Leg::L2,
        "msvc-14.52",
        Pass::Blind,
        Width::X86,
        Role::ReportGsFailure,
        8,
        8,
    ),
];

/// How each L2 toolchain's failure report ends at each width, as its cookie
/// check's mismatch run judged it (ruling C): exactly these, both ways, so
/// a toolset whose report changes its ending is red by name rather than
/// still green under another exit. A difference between toolchains is
/// recorded here, not papered over: MSVC 14.44's `__report_gsfailure`
/// tests `IsProcessorFeaturePresent(PF_FASTFAIL_AVAILABLE)` first (E2, the
/// exit stays unresolved), while 14.51's and 14.52's, and clang-cl's on
/// 14.51's libraries, fast-fail at once (E1, `int 29h` with code 2).
///
/// measured: on 2026-10-23 by RDEX_REQUIRE_CRT_HELPERS_ORACLE=1 cargo test -p rdex --test crt_helpers_oracle l2_every -- --nocapture
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const L2_REPORT_EXITS: &[(&str, Width, &str)] = &[
    (
        "clang-cl-22",
        Width::X64,
        "no return at int 29h with code 2",
    ),
    (
        "clang-cl-22",
        Width::X86,
        "no return at int 29h with code 2",
    ),
    (
        "msvc-14.44",
        Width::X64,
        "unresolved at KERNEL32.dll!IsProcessorFeaturePresent",
    ),
    (
        "msvc-14.44",
        Width::X86,
        "unresolved at KERNEL32.dll!IsProcessorFeaturePresent",
    ),
    ("msvc-14.51", Width::X64, "no return at int 29h with code 2"),
    ("msvc-14.51", Width::X86, "no return at int 29h with code 2"),
    ("msvc-14.52", Width::X64, "no return at int 29h with code 2"),
    ("msvc-14.52", Width::X86, "no return at int 29h with code 2"),
];

/// The user-mode PDB-named bodies no certificate can answer, each with a
/// fragment of why, exactly these, both ways: a listed body that is
/// answered, or unanswered for another reason, is red.
///
/// mscories.dll's load config states no `SecurityCookie`, so the check's
/// runs cannot lay the cookie (finding the global from the check's own
/// bytes would be an input chosen per layout: the design's falsifier), and
/// with no certified check nothing infers its failure report, which alone
/// stops at `RtlCaptureContext` (R22 S0b report; fix round of 2026-10-23).
///
/// `both_passes` holds the same pins both ways (ruling 3 of 2026-10-23): a
/// pinned body answered on the blind pass is red, and on the named pass it
/// must be answered by its name with no observed effect and a `PE0335`
/// naming it (the missing load-config field).
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const NOT_CERTIFIABLE: &[(Leg, &str, Role, &str)] = &[
    (
        Leg::L1,
        "System32\\mscories.dll",
        Role::SecurityCheckCookie,
        "the image states no SecurityCookie",
    ),
    (
        Leg::L1,
        "System32\\mscories.dll",
        Role::ReportGsFailure,
        "RtlCaptureContext",
    ),
];

/// The builds whose GS language handlers the blind pass cannot answer, by
/// leg and a fragment of the build's label, exactly these, both ways: a
/// handler of such a build answered on the blind pass is red, and so is a
/// pin no handler needs. The debug CRT's handlers (`/MTd`) are `/Od` bodies
/// that spill their four arguments first; the handler-shape seam has no
/// row for them, and R22 adds none (design §2.5: shape rows are K7a's).
/// The named pass answers them by name. mscories.dll's `__GSHandlerCheck`
/// is another layout (`sub rsp,28h; mov rcx,[r9+38h]; mov r10,r9; ...`, an
/// older toolset's), equally without a row.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const BLIND_HANDLER_SHAPE_GAPS: &[(Leg, &str)] = &[
    (Leg::L1, "System32\\mscories.dll"),
    (Leg::L2, " x64 /Od /MTd /RTC1"),
];

/// The bodies the blind pass lost when the x86 prologue window was
/// narrowed to function entries (fix round 1, review I6, by the
/// controller's ruling: measure, and report the bodies lost rather than
/// widen again), by leg, image and role, exactly these, both ways: such a
/// body answered on the blind pass is red, and so is a pin no body needs.
/// Every anchor these probes have is a constant-size `_alloca` in the
/// middle of a function (after a join, or more than 32 bytes into a
/// `__SEH_prolog4` frame), or (until task X86-SUITE) in a function the map
/// held no start for (SysWOW64 ntdll `0x10bef7`, after `int3` padding): the old window
/// opened after every `jmp`, `ret`, `int3` and `nop`, which the review
/// judged a hole. The named pass answers them by name.
///
/// Each pin holds for the build it was measured on, by its `RSDS` key, as
/// the answered floors do (review N4): on another build of the image the
/// pin judges nothing and is listed instead (the body excused when not
/// answered, a note when answered, and an unused pin a note), so a Windows
/// update alone is not red.
///
/// Task X86-SUITE (2026-10-30): SysWOW64 ntdll's pin is gone. X86-RECALL's
/// discovery makes `0x10bef7` a start (a direct call's target, the PDB's
/// `_EtwpCheckForEnoughStackSpace@4`), so the `_alloca` there is in an
/// entry window and anchors `__alloca_probe_16` at `0x7ce00`, which the
/// blind pass now answers and observes: a new `answered` row, 1, 1, in
/// `crt_helpers_l1.recorded` by `RDEX_CRT_HELPERS_BLESS=1`.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const BLIND_ANCHOR_WINDOW_GAPS: &[WindowGap] = &[WindowGap {
    leg: Leg::L1,
    label: "SysWOW64\\combase.dll",
    key: "2C29122008AF470ACB01C6575DE3623D1",
    role: Role::AllocaProbe16,
}];

/// One [`BLIND_ANCHOR_WINDOW_GAPS`] pin.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowGap {
    leg: Leg,
    label: &'static str,
    /// The build it was measured on: the image's `RSDS` GUID and age.
    key: &'static str,
    role: Role,
}

/// The pin a blind body of `label`, build `key` and `role` falls under on
/// `leg`, and whether it is the pin's own build.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn window_pin<'p>(
    pins: &'p [WindowGap],
    leg: Leg,
    label: &str,
    key: &str,
    role: Role,
) -> Option<(&'p WindowGap, bool)> {
    pins.iter()
        .find(|p| p.leg == leg && p.label == label && p.role == role)
        .map(|p| (p, p.key == key))
}

/// The pins of `leg` against the blind bodies `seen` (label, key, role)
/// that fell under one: (red, notes). A pin whose build was seen is used;
/// one whose image was seen only under another build is a note; one whose
/// image and role were not seen at all is red.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn window_gap_findings(
    pins: &[WindowGap],
    leg: Leg,
    seen: &std::collections::BTreeSet<(String, String, Role)>,
) -> (Vec<String>, Vec<String>) {
    let (mut red, mut notes) = (Vec::new(), Vec::new());
    for pin in pins.iter().filter(|p| p.leg == leg) {
        let builds: Vec<&String> = seen
            .iter()
            .filter(|(label, _, role)| label == pin.label && *role == pin.role)
            .map(|(_, key, _)| key)
            .collect();
        if builds.iter().any(|k| k.as_str() == pin.key) {
            continue;
        }
        if builds.is_empty() {
            red.push(format!(
                "{leg:?}: BLIND_ANCHOR_WINDOW_GAPS pins {} {:?}, and no such body was in the blind denominator: take it out",
                pin.label, pin.role
            ));
        } else {
            notes.push(format!(
                "{leg:?}: BLIND_ANCHOR_WINDOW_GAPS pins {} {:?} for build {}, and this run has build {}: the pin judges nothing here; re-measure",
                pin.label,
                pin.role,
                pin.key,
                builds.iter().map(|k| k.as_str()).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    (red, notes)
}

/// ntdll's exports whose names are roles, pinned from the export tables of
/// this host's ntdll (x64 and x86). The x64 ntdll exports `__chkstk` only;
/// the x86 one exports `_chkstk` and `_alloca_probe` at one address.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const NTDLL_REFERENCE_EXPORTS: &[(Width, &str)] = &[
    (Width::X64, "__chkstk"),
    (Width::X86, "_alloca_probe"),
    (Width::X86, "_alloca_probe_16"),
    (Width::X86, "_alloca_probe_8"),
    (Width::X86, "_chkstk"),
];

/// The toolchain of every L1 image: the Windows build's own.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const L1_TOOLCHAIN: &str = "windows";

/// The L2 toolchains (slice S0c): every MSVC toolset of
/// `cxx_fixture::MSVC_TOOLSETS` through the direct path builder, and the
/// pinned clang-cl (LLVM 22, on the MSVC libraries of
/// `cxx_fixture::CLANG_CL_MSVC_TOOLSET`, linked by `lld-link`): the tag,
/// the x64 base and the x86 base. A host without one is refused by name
/// under the strict variable.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
const L2_TOOLCHAINS: [(&str, cxx_fixture::Target, cxx_fixture::Target); 4] = {
    use cxx_fixture::{MSVC_TOOLSETS, Target};
    [
        (
            "msvc-14.44",
            Target::MSVC_X64.with_msvc_toolset(MSVC_TOOLSETS[0]),
            Target::MSVC_X86.with_msvc_toolset(MSVC_TOOLSETS[0]),
        ),
        (
            "msvc-14.51",
            Target::MSVC_X64.with_msvc_toolset(MSVC_TOOLSETS[1]),
            Target::MSVC_X86.with_msvc_toolset(MSVC_TOOLSETS[1]),
        ),
        (
            "msvc-14.52",
            Target::MSVC_X64.with_msvc_toolset(MSVC_TOOLSETS[2]),
            Target::MSVC_X86.with_msvc_toolset(MSVC_TOOLSETS[2]),
        ),
        ("clang-cl-22", Target::CLANG_CL_X64, Target::CLANG_CL_X86),
    ]
};

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn the_l2_toolchains_are_the_listed_toolsets_and_the_clang_cl_pin() {
    let msvc: Vec<String> = L2_TOOLCHAINS
        .iter()
        .filter_map(|(tag, x64, x86)| {
            assert_eq!(x64.msvc_toolset, x86.msvc_toolset, "{tag}");
            tag.strip_prefix("msvc-").map(|toolset| {
                assert_eq!(x64.msvc_toolset, Some(toolset), "{tag}");
                toolset.to_string()
            })
        })
        .collect();
    assert_eq!(msvc, cxx_fixture::MSVC_TOOLSETS);
    let clang = L2_TOOLCHAINS
        .iter()
        .find(|(tag, ..)| tag.starts_with("clang-cl-"))
        .expect("a clang-cl row");
    assert!(
        cxx_fixture::CLANG_CL_MAJOR.ends_with(&format!(" {}.", &clang.0["clang-cl-".len()..])),
        "the clang-cl tag names the pinned major"
    );
}

/// Probe every pinned compiler at both widths before deciding whether to
/// build any fixtures. A partially removed toolset can affect both the MSVC
/// compiler and the MSVC libraries used by clang-cl.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn l2_compiler_report(
    mut probe: impl FnMut(cxx_fixture::Target) -> Result<String, cxx_fixture::Skip>,
) -> (Vec<String>, Vec<String>) {
    let mut ready = Vec::new();
    let mut missing = Vec::new();
    for &(tag, x64, x86) in &L2_TOOLCHAINS {
        for (width, target) in [("x64", x64), ("x86", x86)] {
            match probe(target) {
                Ok(compiler) => ready.push(format!("{tag} {width}: {compiler}")),
                Err(why) => missing.push(format!("{tag} {width}: {}", why.reason)),
            }
        }
    }
    (ready, missing)
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn l2_compilers_ready() -> bool {
    let (ready, missing) = l2_compiler_report(cxx_fixture::probe);
    for row in &ready {
        eprintln!("L2 toolchain {row}");
    }
    if missing.is_empty() {
        return true;
    }
    cxx_fixture::Skip {
        reason: format!(
            "{} of {} L2 compiler targets unavailable:\n  {}",
            missing.len(),
            ready.len() + missing.len(),
            missing.join("\n  "),
        ),
    }
    .require(STRICT);
    false
}

/// To check a host without building the C/C++ fixture matrix, run only this
/// test with RDEX_REQUIRE_CRT_HELPERS_ORACLE=1. This is a discovery check;
/// only the full oracle compiles and compares the fixtures.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn l2_fixture_compiler_inventory() {
    l2_compilers_ready();
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn l2_compiler_report_checks_all_widths_after_a_missing_row() {
    let n = 2 * L2_TOOLCHAINS.len();
    let mut calls = 0;
    let (ready, missing) = l2_compiler_report(|_| {
        calls += 1;
        if calls == 1 || calls == n {
            Err(cxx_fixture::Skip {
                reason: "unavailable for this test".into(),
            })
        } else {
            Ok("present".into())
        }
    });
    assert_eq!(calls, n);
    assert_eq!(ready.len(), n - 2);
    assert_eq!(missing.len(), 2);
    assert!(missing[0].starts_with(&format!("{} x64:", L2_TOOLCHAINS[0].0)));
    assert!(missing[1].starts_with(&format!("{} x86:", L2_TOOLCHAINS.last().unwrap().0)));

    let (ready, missing) = l2_compiler_report(|_| Ok("present".into()));
    assert_eq!(ready.len(), n);
    assert!(missing.is_empty());
}

/// The L2 matrix: every toolchain of [`L2_TOOLCHAINS`] over the same
/// sources and flags: (source, build, label, toolchain tag). The label
/// leads with the tag.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn l2_matrix() -> Vec<(&'static str, cxx_fixture::Target, String, &'static str)> {
    let mut matrix = Vec::new();
    for &(tag, x64, x86) in &L2_TOOLCHAINS {
        for (source, target, label) in l2_builds(x64, x86) {
            matrix.push((source, target, format!("{tag} {label}"), tag));
        }
    }
    matrix
}

/// One toolchain's builds: (source, build, label without the toolchain).
///
/// The same rows for every toolchain, with one spelling difference: on
/// clang-cl the `/INCREMENTAL` row turns the guard off at the link only,
/// because clang-cl hands a compile-side `/guard:cf-` to `lld-link` as
/// `-guard:cf-`, which `lld-link` refuses (measured, LLVM 22.1.8).
/// `lld-link` builds no incremental-link thunks, so on clang-cl that row
/// is an `/Od` build without the guard, not an ILT one; and clang-cl has
/// no `__CxxFrameHandler4`, so its `/d2FH4-` row is its default.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
fn l2_builds(
    x64: cxx_fixture::Target,
    x86: cxx_fixture::Target,
) -> Vec<(&'static str, cxx_fixture::Target, String)> {
    use cxx_fixture::{Target, Toolchain};
    let mut matrix = Vec::new();
    for (base, width) in [(x64, "x64"), (x86, "x86")] {
        let clang_cl = matches!(
            base.toolchain,
            Toolchain::ClangClX64 | Toolchain::ClangClX86
        );
        let unguarded: &'static [&'static str] = if clang_cl { &[] } else { &["/guard:cf-"] };
        let c: [(Target, &str); 7] = [
            (base, "/Od"),
            (base.optimized(), "/O2"),
            (base.optimized().with_flags(&["/MT"], &[]), "/O2 /MT"),
            (base.with_flags(&["/MTd", "/RTC1"], &[]), "/Od /MTd /RTC1"),
            (base.optimized().with_flags(&["/GS-"], &[]), "/O2 /GS-"),
            (base.with_flags(&["/Gs0"], &[]), "/Od /Gs0"),
            (
                base.with_flags(unguarded, &["/GUARD:NO", "/INCREMENTAL"]),
                "/Od /INCREMENTAL",
            ),
        ];
        for (target, flags) in c {
            matrix.push((
                "crt_helpers.c",
                target,
                format!("crt_helpers.c {width} {flags}"),
            ));
        }
        for (target, flags) in [
            (base.optimized(), "/O2"),
            (
                base.optimized().with_flags(&["/d2FH4-"], &[]),
                "/O2 /d2FH4-",
            ),
        ] {
            matrix.push((
                "crt_helpers.cpp",
                target,
                format!("crt_helpers.cpp {width} {flags}"),
            ));
        }
        for (target, flags) in [(base, "/Od"), (base.optimized(), "/O2")] {
            matrix.push((
                "crt_lookalikes.c",
                target,
                format!("crt_lookalikes.c {width} {flags}"),
            ));
        }
    }
    matrix
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
mod oracle {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, OnceLock};

    use pdb::FallibleIterator;
    use rdex::FunctionMap;
    use rdex::crt_helpers::{
        self, CertificateOutcome, CertificateRun, CrtHelperOptions, CrtHelpers, Effect,
        FailureReport, GprSet, HelperBody, HelperExit, IdentitySource, MismatchPath, RunEnding,
    };
    use rdex::parsed_image::ParsedImage;
    use rdex::pe_image::PeImage;
    use remu64::memory::MemoryTrait;
    use sha2::{Digest, Sha256};

    // ----- the PDB -----

    /// What a PDB says about code: every name at each RVA (publics and
    /// procedures), procedure lengths, and section contributions by start.
    pub(super) struct Pdb {
        names: BTreeMap<u32, Vec<String>>,
        procs: BTreeMap<u32, u32>,
        contributions: BTreeMap<u32, u32>,
    }

    /// The function-map oracle's reader, trimmed to names and extents.
    fn read_pdb(path: &Path) -> Result<Pdb, String> {
        let at = |e: pdb::Error| format!("{}: {e}", path.display());
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut pdb = pdb::PDB::open(file).map_err(at)?;
        let address_map = pdb.address_map().map_err(at)?;
        let mut names: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        let globals = pdb.global_symbols().map_err(at)?;
        let mut iter = globals.iter();
        while let Some(symbol) = iter.next().map_err(at)? {
            if let Ok(pdb::SymbolData::Public(data)) = symbol.parse()
                && let Some(rva) = data.offset.to_rva(&address_map)
            {
                names
                    .entry(rva.0)
                    .or_default()
                    .push(data.name.to_string().into_owned());
            }
        }
        let dbi = pdb.debug_information().map_err(at)?;
        let mut modules = dbi.modules().map_err(at)?;
        let mut procs = BTreeMap::new();
        while let Some(module) = modules.next().map_err(at)? {
            if let Some(info) = pdb.module_info(&module).map_err(at)? {
                let mut symbols = info.symbols().map_err(at)?;
                while let Some(symbol) = symbols.next().map_err(at)? {
                    if let Ok(pdb::SymbolData::Procedure(data)) = symbol.parse()
                        && let Some(rva) = data.offset.to_rva(&address_map)
                    {
                        procs.entry(rva.0).or_insert(data.len);
                        let name = data.name.to_string().into_owned();
                        let here = names.entry(rva.0).or_default();
                        if !here.contains(&name) {
                            here.push(name);
                        }
                    }
                }
            }
        }
        let mut contributions = BTreeMap::new();
        let mut list = dbi.section_contributions().map_err(at)?;
        while let Some(contribution) = list.next().map_err(at)? {
            if let Some(rva) = contribution.offset.to_rva(&address_map) {
                contributions.entry(rva.0).or_insert(contribution.size);
            }
        }
        Ok(Pdb {
            names,
            procs,
            contributions,
        })
    }

    // ----- subjects -----

    /// One image of a leg, with its PDB.
    pub(super) struct Subject {
        label: String,
        /// The image's `RSDS` GUID and age, or a fixture's build key.
        key: String,
        width: Width,
        kernel: bool,
        /// Which fixture source, for L2 (`None` on L1).
        source: Option<&'static str>,
        /// The toolchain that built it: an [`L2_TOOLCHAINS`] tag, or
        /// [`L1_TOOLCHAIN`] for the Windows build's own images.
        toolchain: &'static str,
        image: PeImage,
        /// The same file with its export and debug directories removed:
        /// what the blind pass is given, so it cannot read a name the image
        /// gives a helper itself, nor find its PDB, whatever it reports
        /// ([`scrub_names`]).
        blind: PeImage,
        pdb: Pdb,
    }

    /// `bytes` with the data directories that name a helper itself zeroed:
    /// export (0) and debug (6, the `RSDS` record that leads to the PDB).
    /// **The import directories stay** (ruling of 2026-10-23): blind means
    /// no name of the helper itself; what a body calls is its environment,
    /// not its identity, and without the imports no run could reach a
    /// listed ending through `IsProcessorFeaturePresent`. The answer is
    /// still held to reading no import name as a helper's
    /// ([`judge`]'s `blind-import`). The code, the exception directory, the
    /// load config and the relocations stay, so every RVA means what it
    /// meant. Checked after loading: no export, no debug directory, and
    /// every import of the original.
    pub(super) fn scrub_names(label: &str, bytes: &[u8]) -> PeImage {
        let mut bytes = bytes.to_vec();
        let at = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let pe = at(&bytes, 0x3C) as usize;
        let optional = pe + 24;
        let magic = u16::from_le_bytes([bytes[optional], bytes[optional + 1]]);
        let (count_at, dirs_at) = match magic {
            0x10B => (optional + 92, optional + 96),
            0x20B => (optional + 108, optional + 112),
            other => panic!("{label}: optional header magic {other:#x}"),
        };
        let count = at(&bytes, count_at) as usize;
        let original = PeImage::load(&bytes)
            .unwrap_or_else(|e| panic!("{label}: the image does not load: {e:#}"));
        let imports_of = |image: &PeImage| {
            (
                rdex::read_pe_imports(image).unwrap_or_default().len(),
                rdex::read_pe_delay_imports(image).unwrap_or_default().len(),
            )
        };
        let kept = imports_of(&original);
        for index in [0usize, DEBUG_DIRECTORY] {
            if index < count {
                let entry = dirs_at + 8 * index;
                bytes[entry..entry + 8].fill(0);
            }
        }
        let image = PeImage::load(&bytes)
            .unwrap_or_else(|e| panic!("{label}: the scrubbed image does not load: {e:#}"));
        let exports = rdex::read_pe_exports(&image).unwrap_or_default().len();
        let debug = image.data_directory_rva(DEBUG_DIRECTORY);
        assert_eq!(
            (exports, debug),
            (0, None),
            "{label}: the scrubbed image still names its helpers or its PDB"
        );
        assert_eq!(
            imports_of(&image),
            kept,
            "{label}: the scrubbed image lost imports, the environment its bodies call into"
        );
        image
    }

    /// `IMAGE_DIRECTORY_ENTRY_DEBUG`.
    const DEBUG_DIRECTORY: usize = 6;

    fn width_of(image: &PeImage) -> Width {
        if image.is_64_bit() {
            Width::X64
        } else {
            Width::X86
        }
    }

    /// `IMAGE_SUBSYSTEM_NATIVE`.
    const SUBSYSTEM_NATIVE: u16 = 1;

    /// The L1 subjects, and whether the leg is whole: `false` after a
    /// lenient skip (a strict run has panicked by then).
    fn l1_subjects() -> (Vec<Subject>, bool) {
        let mut subjects = Vec::new();
        let mut not_compared = Vec::new();
        for path in symbol_store::GATE_IMAGES {
            let bytes = match host_files::read(path) {
                Ok(bytes) => bytes,
                Err(failure) => {
                    not_compared.push(failure.to_string());
                    continue;
                }
            };
            let image = match PeImage::load(&bytes) {
                Ok(image) => image,
                Err(error) => {
                    not_compared.push(format!("{path}: {error:#}"));
                    continue;
                }
            };
            let pdb = symbol_store::pdb_key(&image)
                .and_then(|(_, key)| Ok((key, symbol_store::store_pdb(&image)?)))
                .and_then(|(key, pdb)| Ok((key, read_pdb(&pdb)?)));
            match pdb {
                Ok((key, pdb)) => subjects.push(Subject {
                    label: path.trim_start_matches("C:\\Windows\\").to_string(),
                    key,
                    width: width_of(&image),
                    kernel: image.subsystem() == SUBSYSTEM_NATIVE,
                    source: None,
                    toolchain: L1_TOOLCHAIN,
                    blind: scrub_names(path, &bytes),
                    image,
                    pdb,
                }),
                Err(why) => not_compared.push(format!("{path} ({why})")),
            }
        }
        let whole = not_compared.is_empty();
        if !whole {
            skip(&format!(
                "L1 did not compare {} of the {} images: {}",
                not_compared.len(),
                symbol_store::GATE_IMAGES.len(),
                not_compared.join("; ")
            ));
        }
        (subjects, whole)
    }

    /// A fixture's key: the source's bytes, the build's label (its flags)
    /// and the compiler's version banner, never the compiler's path, so
    /// the same toolset on another host keys the same build.
    fn fixture_key(source: &str, label: &str, compiler: &str) -> String {
        let banner = compiler.rsplit(" — ").next().unwrap_or(compiler);
        let mut hasher = Sha256::new();
        hasher.update(host_files::read_or_panic(cxx_fixture::source_path(source)));
        hasher.update(b"\0");
        hasher.update(label.as_bytes());
        hasher.update(b"\0");
        hasher.update(banner.as_bytes());
        hasher.finalize()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The L2 subjects, and whether the matrix is whole. Every toolchain is
    /// probed first, so a host without one is refused by name before any
    /// build; then the matrix is built (one compile at a time, under the
    /// fixture's build lock), and the time each toolchain's builds took,
    /// cold and cached, is printed.
    fn l2_subjects() -> (Vec<Subject>, bool) {
        let mut subjects = Vec::new();
        let mut whole = l2_compilers_ready();
        if !whole {
            return (subjects, whole);
        }
        // (tag) -> (builds compiled, seconds compiling, builds cached).
        let mut timing: BTreeMap<&str, (usize, f64, usize)> = BTreeMap::new();
        let started = std::time::Instant::now();
        for (source, target, label, tag) in l2_matrix() {
            let clock = std::time::Instant::now();
            let built = match cxx_fixture::build(source, target) {
                Ok(built) => built,
                Err(why) => {
                    why.require(STRICT);
                    whole = false;
                    continue;
                }
            };
            let row = timing.entry(tag).or_default();
            if built.cached {
                row.2 += 1;
            } else {
                row.0 += 1;
                row.1 += clock.elapsed().as_secs_f64();
            }
            let key = fixture_key(source, &label, &built.compiler);
            let bytes = built.bytes();
            let image = PeImage::load(&bytes)
                .unwrap_or_else(|e| panic!("{label}: the fixture does not load: {e:#}"));
            let Some(pdb_path) = &built.pdb else {
                panic!("{label}: the fixture built no PDB ({})", built.command);
            };
            let pdb = read_pdb(pdb_path).unwrap_or_else(|e| panic!("{label}: {e}"));
            let blind = scrub_names(&label, &bytes);
            subjects.push(Subject {
                label,
                key,
                width: width_of(&image),
                kernel: false,
                source: Some(source),
                toolchain: tag,
                blind,
                image,
                pdb,
            });
        }
        eprintln!(
            "L2 matrix: {} builds read in {:.1}s",
            subjects.len(),
            started.elapsed().as_secs_f64()
        );
        for (tag, (compiled, seconds, cached)) in &timing {
            eprintln!(
                "  {tag}: {compiled} compiled in {seconds:.1}s ({:.2}s each), {cached} cached",
                if *compiled > 0 {
                    seconds / *compiled as f64
                } else {
                    0.0
                }
            );
        }
        (subjects, whole)
    }

    // ----- ground truth -----

    /// The bucket of a PDB-named body (module doc).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub(super) enum Bucket {
        KernelContract,
        /// The PDB's name is on a `jmp [IAT]` stub: the helper is the
        /// import, counted with the imports; the stub is no body.
        ImportThunk,
        Folded,
        Uncalled,
        CalledNotAnchored,
        Anchored,
    }

    /// One PDB-named helper body.
    pub(super) struct Instance {
        rva: u32,
        role: Role,
        names: Vec<String>,
        extent: u32,
        bucket: Bucket,
        sites: usize,
        anchored_sites: usize,
        thunks: Vec<u32>,
        layout: String,
        /// The masked bytes, in hex: printed, never recorded.
        bytes: String,
    }

    /// One import whose name is a role's.
    pub(super) struct Import {
        slot_rva: u32,
        library: String,
        name: String,
        role: Role,
    }

    pub(super) struct Truth {
        subject: Subject,
        instances: Vec<Instance>,
        imports: Vec<Import>,
    }

    /// The executable sections' bytes.
    fn code_sections(image: &PeImage) -> Vec<(u32, Vec<u8>)> {
        let memory = image.as_memory();
        image
            .sections()
            .iter()
            .filter(|s| image.is_code_rva(s.rva))
            .filter_map(|s| {
                let mut bytes = vec![0u8; s.virtual_size.min(s.mapped_size) as usize];
                memory
                    .read(image.base() + u64::from(s.rva), &mut bytes)
                    .ok()
                    .map(|()| (s.rva, bytes))
            })
            .collect()
    }

    /// A `call rel32` (`E8`) or `jmp rel32` (`E9`) found by a byte scan, with
    /// the five bytes before it.
    struct Site {
        at: u32,
        op: u8,
        target: u32,
        before: [u8; 5],
    }

    /// Every `E8`/`E9` whose target is in `targets`. A byte scan, not a
    /// decode: a stray match needs four more bytes to hit a target exactly.
    fn sites_to(code: &[(u32, Vec<u8>)], targets: &HashSet<u32>, ops: &[u8]) -> Vec<Site> {
        let mut sites = Vec::new();
        for (base, bytes) in code {
            for i in 0..bytes.len().saturating_sub(4) {
                let op = bytes[i];
                if !ops.contains(&op) || i + 5 > bytes.len() {
                    continue;
                }
                let rel =
                    i32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
                let at = base.wrapping_add(i as u32);
                let target = at.wrapping_add(5).wrapping_add(rel as u32);
                if targets.contains(&target) {
                    let mut before = [0u8; 5];
                    for (k, slot) in before.iter_mut().enumerate() {
                        if let Some(j) = (i + k).checked_sub(5) {
                            *slot = bytes[j];
                        }
                    }
                    sites.push(Site {
                        at,
                        op,
                        target,
                        before,
                    });
                }
            }
        }
        sites
    }

    /// The anchor shapes this file tests, independent of rdex's: a probe
    /// called as `mov eax,imm32; call X`; the cookie check called right
    /// after `xor ecx/rcx, esp/ebp/rsp/rbp`. `ReportGsFailure` and the GS
    /// handlers are judged by the caller of this function.
    fn anchored(role: Role, width: Width, site: &Site) -> bool {
        if site.op != 0xE8 {
            return false;
        }
        if role.is_probe() {
            return site.before[0] == 0xB8;
        }
        if role == Role::SecurityCheckCookie {
            let xor: [[u8; 2]; 4] = [[0x33, 0xCC], [0x33, 0xCD], [0x31, 0xE1], [0x31, 0xE9]];
            let last2 = [site.before[3], site.before[4]];
            return match width {
                Width::X64 => site.before[2] == 0x48 && xor.contains(&last2),
                Width::X86 => xor.contains(&last2),
            };
        }
        false
    }

    /// The names the PDB gives `rva`, each with the role it plays (a role
    /// name, or a pinned fixture instance).
    fn roles_at(pdb: &Pdb, rva: u32, width: Width) -> Vec<(String, Option<Role>)> {
        pdb.names
            .get(&rva)
            .map(|names| {
                names
                    .iter()
                    .map(|n| (n.clone(), role_of_pdb_name(n, width)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The IAT slot a `jmp [slot]` stub at `rva` goes through (`FF 25`, or
    /// `48 FF 25`; RIP-relative on x64, absolute on x86), when the slot is
    /// one of the image's imports.
    fn import_thunk_slot(
        image: &PeImage,
        rva: u32,
        width: Width,
        slots: &HashSet<u32>,
    ) -> Option<u32> {
        let mut bytes = [0u8; 7];
        image
            .as_memory()
            .read(image.base() + u64::from(rva), &mut bytes)
            .ok()?;
        let (prefix, length) = match bytes {
            [0xFF, 0x25, ..] => (0usize, 6u32),
            [0x48, 0xFF, 0x25, ..] => (1, 7),
            _ => return None,
        };
        let field = &bytes[prefix + 2..prefix + 6];
        let value = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
        let slot = match width {
            Width::X64 => rva.wrapping_add(length).wrapping_add(value),
            Width::X86 => u32::try_from(u64::from(value).checked_sub(image.base())?).ok()?,
        };
        slots.contains(&slot).then_some(slot)
    }

    fn extent(pdb: &Pdb, rva: u32) -> u32 {
        let next = pdb
            .names
            .range(rva + 1..)
            .next()
            .map(|(&next, _)| next - rva);
        pdb.procs
            .get(&rva)
            .or_else(|| pdb.contributions.get(&rva))
            .copied()
            .or(next)
            .unwrap_or(1)
            .clamp(1, 0x1000)
    }

    /// The body's bytes with branch and RIP-relative displacements and
    /// relocated words masked, as a SHA-256 prefix: a layout, comparable
    /// across images that link the same object.
    ///
    /// The body is the PDB's extent with its trailing `int3` padding
    /// dropped (a label with no procedure of its own, `_alloca_probe_8`,
    /// gets the distance to the next name, padding included), and is
    /// decoded to the end of its last instruction (an x86 `__fastcall`
    /// procedure's length stops inside its final `jmp`).
    ///
    /// Returns the digest, which the record keeps, and the masked bytes in
    /// hex, which the run prints and the record does not (they are another
    /// vendor's code).
    fn layout(
        image: &PeImage,
        rva: u32,
        len: u32,
        width: Width,
        relocs: &BTreeMap<u32, u32>,
    ) -> (String, String) {
        use iced_x86::{Decoder, DecoderOptions};
        const SLACK: u32 = 15;
        let mut bytes = vec![0u8; (len + SLACK) as usize];
        let base = image.base() + u64::from(rva);
        if image.as_memory().read(base, &mut bytes).is_err() {
            bytes.truncate(len as usize);
            if image.as_memory().read(base, &mut bytes).is_err() {
                return ("unreadable".to_string(), String::new());
            }
        }
        let mut body = len as usize;
        while body > 1 && bytes[body - 1] == 0xCC {
            body -= 1;
        }
        let bitness = if width == Width::X64 { 64 } else { 32 };
        let mut end = body;
        {
            let mut decoder = Decoder::with_ip(bitness, &bytes, base, DecoderOptions::NONE);
            while decoder.can_decode() && ((decoder.ip() - base) as usize) < body {
                let instruction = decoder.decode();
                if !instruction.is_invalid() {
                    end = end.max((instruction.ip() - base) as usize + instruction.len());
                }
            }
        }
        bytes.truncate(end);
        let len = end as u32;
        let mut masked = bytes.clone();
        let mut decoder = Decoder::with_ip(bitness, &bytes, base, DecoderOptions::NONE);
        while decoder.can_decode() {
            let instruction = decoder.decode();
            let offset = (instruction.ip() - base) as usize;
            let length = instruction.len();
            if instruction.is_invalid() {
                continue;
            }
            let offsets = decoder.get_constant_offsets(&instruction);
            if instruction.is_ip_rel_memory_operand() && offsets.has_displacement() {
                let from = offset + offsets.displacement_offset();
                for byte in masked
                    .iter_mut()
                    .skip(from)
                    .take(offsets.displacement_size())
                {
                    *byte = 0;
                }
            }
            let near = instruction.is_call_near()
                || instruction.is_jmp_near()
                || instruction.is_jcc_near();
            if near && length >= 5 && format!("{:?}", instruction.code()).contains("rel32") {
                for byte in masked.iter_mut().skip(offset + length - 4).take(4) {
                    *byte = 0;
                }
            }
        }
        for (&at, &size) in relocs.range(rva.saturating_sub(8)..rva.saturating_add(len)) {
            for k in 0..size {
                if let Some(i) = (at + k).checked_sub(rva).filter(|&i| i < len) {
                    masked[i as usize] = 0;
                }
            }
        }
        let digest = Sha256::digest(&masked);
        let shown: String = masked.iter().map(|b| format!("{b:02x}")).collect();
        (
            digest[..8].iter().map(|b| format!("{b:02x}")).collect(),
            shown,
        )
    }

    fn truth(subject: Subject) -> Truth {
        let image = &subject.image;
        let width = subject.width;
        // Every role-named body in code.
        let mut found: Vec<(u32, Role, Vec<String>, bool)> = Vec::new();
        for &rva in subject.pdb.names.keys() {
            if !image.is_code_rva(rva) {
                continue;
            }
            let named = roles_at(&subject.pdb, rva, width);
            let roles: BTreeSet<Role> = named.iter().filter_map(|(_, r)| *r).collect();
            let Some(&role) = roles.iter().next() else {
                continue;
            };
            let folded = roles.len() > 1 || named.iter().any(|(_, r)| r.is_none());
            found.push((
                rva,
                role,
                named.into_iter().map(|(n, _)| n).collect(),
                folded,
            ));
        }
        let every_import = rdex::read_pe_imports(image).unwrap_or_default();
        let all_slots: HashSet<u32> = every_import.iter().map(|i| i.iat_rva).collect();
        let code = code_sections(image);
        let bodies: HashSet<u32> = found.iter().map(|(rva, ..)| *rva).collect();
        // A thunk is a `jmp rel32` to a body that is itself the target of a
        // `call`/`jmp rel32` (an ILT stub); a `jmp` inside another body (the
        // cookie check's tail to `__report_gsfailure`) is a call site.
        let jumps = sites_to(&code, &bodies, &[0xE9]);
        let candidates: HashMap<u32, u32> = jumps.iter().map(|s| (s.at, s.target)).collect();
        let mut targets = bodies.clone();
        targets.extend(candidates.keys().copied());
        let sites = sites_to(&code, &targets, &[0xE8, 0xE9]);
        let handlers: HashSet<u32> = if width == Width::X64 {
            rdex::pe_seh::read_pe_seh_targets(image)
                .map(|t| t.functions.iter().map(|f| f.handler_rva).collect())
                .unwrap_or_default()
        } else {
            HashSet::new()
        };
        // An `UNWIND_INFO` naming the stub is a reference too: under
        // `/INCREMENTAL` the handler RVA is the ILT stub's.
        let thunks: HashMap<u32, u32> = candidates
            .iter()
            .filter(|(at, _)| handlers.contains(at) || sites.iter().any(|s| s.target == **at))
            .map(|(&at, &body)| (at, body))
            .collect();
        // The failure reports last: a report is anchored only through a
        // site inside a cookie check that is itself anchored (ruling 1 of
        // 2026-10-23), so the checks' buckets come first.
        found.sort_by_key(|(rva, role, ..)| (*role == Role::ReportGsFailure, *rva));
        let mut anchored_checks: Vec<(u32, u32)> = Vec::new();
        // Every relocated word the directory lists (`HIGHLOW` 4 bytes,
        // `DIR64` 8): `image.relocations()` holds only the fixups applied,
        // none at the preferred base.
        const HIGHLOW: u16 = 3;
        const DIR64: u16 = 10;
        let relocs: BTreeMap<u32, u32> = rdex::relocation_blocks(image)
            .map(|(blocks, _)| blocks)
            .unwrap_or_default()
            .iter()
            .flat_map(|block| {
                block
                    .entries
                    .iter()
                    .filter_map(move |&(kind, offset)| match kind {
                        HIGHLOW => Some((block.page_rva + u32::from(offset), 4)),
                        DIR64 => Some((block.page_rva + u32::from(offset), 8)),
                        _ => None,
                    })
            })
            .collect();
        let mut instances = Vec::new();
        for (rva, role, names, folded) in found {
            // Ascending: `thunks` is a `HashMap`, whose order changed the
            // printed ground truth from run to run (ORACLE-PRINT-ORDER).
            let mut my_thunks: Vec<u32> = thunks
                .iter()
                .filter(|(_, body)| **body == rva)
                .map(|(at, _)| *at)
                .collect();
            my_thunks.sort_unstable();
            let reaching: Vec<&Site> = sites
                .iter()
                .filter(|s| {
                    (s.target == rva && !my_thunks.contains(&s.at)) || my_thunks.contains(&s.target)
                })
                .collect();
            let handled = handlers.contains(&rva) || my_thunks.iter().any(|t| handlers.contains(t));
            let anchored_sites = if role.is_handler() {
                usize::from(handled)
            } else if role == Role::ReportGsFailure {
                reaching
                    .iter()
                    .filter(|s| {
                        anchored_checks
                            .iter()
                            .any(|&(b, n)| s.at >= b && s.at < b + n)
                    })
                    .count()
            } else {
                reaching.iter().filter(|s| anchored(role, width, s)).count()
            };
            // Ruling 1: a failure report no anchored check reaches is
            // `uncalled` on the blind pass's terms.
            let called = if role == Role::ReportGsFailure {
                anchored_sites > 0
            } else {
                !reaching.is_empty() || handled
            };
            let bucket = if subject.kernel {
                Bucket::KernelContract
            } else if import_thunk_slot(image, rva, width, &all_slots).is_some() {
                Bucket::ImportThunk
            } else if folded {
                Bucket::Folded
            } else if !called {
                Bucket::Uncalled
            } else if anchored_sites == 0 {
                Bucket::CalledNotAnchored
            } else {
                Bucket::Anchored
            };
            let len = extent(&subject.pdb, rva);
            if role == Role::SecurityCheckCookie && bucket == Bucket::Anchored {
                anchored_checks.push((rva, len));
            }
            let shape = layout(image, rva, len, width, &relocs);
            instances.push(Instance {
                rva,
                role,
                names,
                extent: len,
                bucket,
                sites: reaching.len(),
                anchored_sites,
                thunks: my_thunks,
                layout: shape.0,
                bytes: shape.1,
            });
        }
        let imports = every_import
            .into_iter()
            .filter_map(|import| match &import.name {
                rdex::ImportName::Named(name) => role_of_name(name, width).map(|role| Import {
                    slot_rva: import.iat_rva,
                    library: import.library.clone(),
                    name: name.clone(),
                    role,
                }),
                rdex::ImportName::Ordinal(_) => None,
            })
            .collect();
        Truth {
            subject,
            instances,
            imports,
        }
    }

    /// A leg's ground truth, or `None` when a lenient run skipped part of
    /// it: the skip is printed and the test returns, as the skip convention
    /// says, rather than turning red on the denominators of a partial leg.
    fn truths(leg: Leg) -> Option<&'static [Truth]> {
        static L1: OnceLock<(Vec<Truth>, bool)> = OnceLock::new();
        static L2: OnceLock<(Vec<Truth>, bool)> = OnceLock::new();
        let build = |(subjects, whole): (Vec<Subject>, bool)| {
            (subjects.into_iter().map(truth).collect(), whole)
        };
        let (truths, whole) = match leg {
            Leg::L1 => L1.get_or_init(|| build(l1_subjects())),
            Leg::L2 => L2.get_or_init(|| build(l2_subjects())),
        };
        whole.then_some(truths.as_slice())
    }

    // ----- denominators -----

    fn in_named_denominator(instance: &Instance) -> bool {
        !matches!(
            instance.bucket,
            Bucket::KernelContract | Bucket::Folded | Bucket::ImportThunk
        )
    }

    fn in_blind_denominator(instance: &Instance) -> bool {
        instance.bucket == Bucket::Anchored
    }

    /// A denominator row: (toolchain, pass, width, role).
    type DenominatorRow = (&'static str, Pass, Width, Role);

    /// Every (toolchain, pass, width, role) row of a leg and its instance
    /// count, over every toolchain the leg's subjects were built by.
    fn denominators(truths: &[Truth]) -> BTreeMap<DenominatorRow, usize> {
        let mut rows = BTreeMap::new();
        let toolchains: BTreeSet<&'static str> =
            truths.iter().map(|t| t.subject.toolchain).collect();
        for &toolchain in &toolchains {
            for pass in [Pass::Named, Pass::Blind] {
                for width in [Width::X64, Width::X86] {
                    for role in Role::ALL.into_iter().filter(|r| r.exists_at(width)) {
                        rows.insert((toolchain, pass, width, role), 0usize);
                    }
                }
            }
        }
        for t in truths {
            let w = t.subject.width;
            let c = t.subject.toolchain;
            for i in &t.instances {
                if in_named_denominator(i) {
                    *rows.entry((c, Pass::Named, w, i.role)).or_default() += 1;
                }
                if in_blind_denominator(i) {
                    *rows.entry((c, Pass::Blind, w, i.role)).or_default() += 1;
                }
            }
            for import in &t.imports {
                *rows.entry((c, Pass::Named, w, import.role)).or_default() += 1;
            }
        }
        rows
    }

    // ----- the record -----

    fn record_path(leg: Leg) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(match leg {
                Leg::L1 => "crt_helpers_l1.recorded",
                Leg::L2 => "crt_helpers_l2.recorded",
            })
    }

    #[derive(Default)]
    struct Record {
        caps: BTreeMap<(String, String), Vec<usize>>,
        layouts: BTreeMap<(String, String), BTreeSet<String>>,
        /// L1's answered floors per image and build (review I5), written
        /// by `both_passes` under the bless.
        answered: PerImage,
    }

    /// The capped buckets, in the record's column order.
    const CAPPED: [Bucket; 5] = [
        Bucket::Uncalled,
        Bucket::CalledNotAnchored,
        Bucket::Folded,
        Bucket::KernelContract,
        Bucket::ImportThunk,
    ];

    fn measured_caps(t: &Truth) -> Vec<usize> {
        CAPPED
            .iter()
            .map(|b| t.instances.iter().filter(|i| i.bucket == *b).count())
            .collect()
    }

    fn layout_lines(t: &Truth) -> BTreeSet<String> {
        t.instances
            .iter()
            .map(|i| format!("{:?}\t{:#x}\t{}\t{}", i.role, i.rva, i.extent, i.layout))
            .collect()
    }

    fn read_record(leg: Leg) -> Record {
        read_record_at(&record_path(leg))
    }

    fn read_record_at(path: &Path) -> Record {
        let mut record = Record::default();
        let text = host_files::read_to_string(path).unwrap_or_else(|failure| {
            panic!(
                "the record cannot be read ({failure}): a missing record gates nothing, so it is red; only {BLESS}=1 may start without one"
            )
        });
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["caps", label, key, counts @ ..] if counts.len() == CAPPED.len() => {
                    let counts = counts
                        .iter()
                        .map(|s| s.parse::<usize>().expect("a cap is a count"))
                        .collect();
                    record
                        .caps
                        .insert((label.to_string(), key.to_string()), counts);
                }
                ["layout", label, key, rest @ ..] => {
                    record
                        .layouts
                        .entry((label.to_string(), key.to_string()))
                        .or_default()
                        .insert(rest.join("\t"));
                }
                ["answered", label, key, pass, width, role, a, o] => {
                    let count = |s: &str| s.parse::<usize>().expect("an answered count");
                    record
                        .answered
                        .entry((label.to_string(), key.to_string()))
                        .or_default()
                        .insert(format!("{pass}\t{width}\t{role}"), (count(a), count(o)));
                }
                _ => panic!(
                    "{}: a line this file does not write: {line}",
                    path.display()
                ),
            }
        }
        record
    }

    /// A record that is not there gates nothing, so it is red: only a
    /// bless run may start without one.
    /// Review I5: a monthly update that moves one L1 image's counts by one
    /// is not red by itself.
    pub(super) fn an_update_of_one_image_alone_is_not_red() {
        let label = "System32\\example.dll".to_string();
        let id = (label.clone(), "KEY-BEFORE".to_string());
        let row = answered_row(Pass::Named, Width::X64, Role::StackProbe);
        let mut record = Record::default();
        record.caps.insert(id.clone(), vec![0; CAPPED.len()]);
        record
            .answered
            .entry(id.clone())
            .or_default()
            .insert(row.clone(), (1, 1));
        let measured = |key: &str, counts: (usize, usize)| {
            let mut m = PerImage::new();
            m.entry((label.clone(), key.to_string()))
                .or_default()
                .insert(row.clone(), counts);
            m
        };
        // The update: another build, one probe fewer. Named, not red.
        let (red, unmeasured) = per_image_findings(&record, &measured("KEY-AFTER", (0, 0)));
        assert!(red.is_empty(), "{red:#?}");
        assert_eq!(unmeasured, vec![label.clone()]);
        // The same loss under the recorded build is red; the pin holds and
        // can fail.
        let (red, _) = per_image_findings(&record, &measured("KEY-BEFORE", (0, 0)));
        assert_eq!(red.len(), 1, "{red:#?}");
        let held = measured("KEY-BEFORE", (1, 1));
        assert!(per_image_findings(&record, &held).0.is_empty());
        assert!(per_image_floors_can_fail(&record, &held).is_empty());
    }

    pub(super) fn a_missing_record_is_red() {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("crt_helpers_no_such.recorded");
        let _ = std::fs::remove_file(&path);
        let read = std::panic::catch_unwind(|| read_record_at(&path));
        assert!(
            read.is_err(),
            "a missing record was read as an empty one: every image would be `caps not measured` and nothing would gate"
        );
    }

    fn write_record(leg: Leg, truths: &[Truth]) {
        let mut text = String::from(
            "# The PDB-named CRT helper bodies of each image, and its bucket caps (task R22).\n\
             # Written by RDEX_CRT_HELPERS_BLESS=1 cargo test -p rdex --test crt_helpers_oracle -- --nocapture\n\
             # caps<TAB>label<TAB>key<TAB>uncalled<TAB>called-not-anchored<TAB>folded<TAB>kernel-contract<TAB>import-thunk\n\
             # layout<TAB>label<TAB>key<TAB>role<TAB>rva<TAB>extent<TAB>masked-bytes-sha256-prefix\n\
             # answered<TAB>label<TAB>key<TAB>pass<TAB>width<TAB>role<TAB>answered<TAB>observed (L1, by both_passes)\n\
             # A key is the image's RSDS GUID and age, or a fixture's: its source, its\n\
             # flags and the compiler's version banner, never the compiler's path. A\n\
             # record for another key does not gate (a Windows update, another toolset).\n",
        );
        // The answered rows are both_passes': kept for the builds still here.
        let kept = std::panic::catch_unwind(|| read_record(leg).answered).unwrap_or_default();
        for t in truths {
            let caps = measured_caps(t);
            let counts: Vec<String> = caps.iter().map(usize::to_string).collect();
            text.push_str(&format!(
                "caps\t{}\t{}\t{}\n",
                t.subject.label,
                t.subject.key,
                counts.join("\t")
            ));
            for line in layout_lines(t) {
                text.push_str(&format!(
                    "layout\t{}\t{}\t{line}\n",
                    t.subject.label, t.subject.key
                ));
            }
            let id = (t.subject.label.clone(), t.subject.key.clone());
            text.push_str(&answered_lines(&id, kept.get(&id)));
        }
        std::fs::write(record_path(leg), text).expect("writing the record");
    }

    fn answered_lines(
        id: &(String, String),
        rows: Option<&BTreeMap<String, (usize, usize)>>,
    ) -> String {
        rows.into_iter()
            .flatten()
            .map(|(row, (a, o))| format!("answered\t{}\t{}\t{row}\t{a}\t{o}\n", id.0, id.1))
            .collect()
    }

    /// The bless of the L1 answered rows: every `answered` line of the
    /// record replaced by this run's, each after its image's other lines.
    fn write_answered(leg: Leg, measured: &PerImage) {
        let path = record_path(leg);
        let text = host_files::read_to_string(&path).unwrap_or_else(|failure| {
            panic!("the record cannot be read ({failure}): bless the ground truth first")
        });
        let mut out = String::new();
        let mut current: Option<(String, String)> = None;
        let flush = |out: &mut String, id: &Option<(String, String)>| {
            if let Some(id) = id {
                out.push_str(&answered_lines(id, measured.get(id)));
            }
        };
        for line in text.lines() {
            if line.starts_with("answered\t") {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if let ["caps", label, key, ..] = fields.as_slice() {
                flush(&mut out, &current);
                current = Some((label.to_string(), key.to_string()));
            }
            out.push_str(line);
            out.push('\n');
        }
        flush(&mut out, &current);
        std::fs::write(&path, out).expect("writing the record");
    }

    // ----- the ground-truth test -----

    pub(super) fn ground_truth_is_the_recorded_one(leg: Leg) {
        let Some(truths) = truths(leg) else {
            return;
        };
        let mut red = Vec::new();
        for t in truths {
            let mut by_bucket: BTreeMap<String, usize> = BTreeMap::new();
            for i in &t.instances {
                *by_bucket.entry(format!("{:?}", i.bucket)).or_default() += 1;
            }
            eprintln!(
                "{} [{}] {:?}{}: {} PDB-named bodies {by_bucket:?}, {} role imports",
                t.subject.label,
                t.subject.key,
                t.subject.width,
                if t.subject.kernel { " native" } else { "" },
                t.instances.len(),
                t.imports.len()
            );
            for i in &t.instances {
                eprintln!(
                    "  {:?} {:#x} {:?} {:?} sites {} anchored {} thunks {:x?} extent {} layout {} bytes {}",
                    i.role,
                    i.rva,
                    i.names,
                    i.bucket,
                    i.sites,
                    i.anchored_sites,
                    i.thunks,
                    i.extent,
                    i.layout,
                    i.bytes
                );
            }
            for import in &t.imports {
                eprintln!(
                    "  import {:?} {}!{} slot {:#x}",
                    import.role, import.library, import.name, import.slot_rva
                );
            }
        }
        let rows = denominators(truths);
        eprintln!("{leg:?} denominators (toolchain, pass, width, role):");
        for (row, count) in &rows {
            eprintln!("  {row:?}: {count}");
        }
        // The same, as the rows of the two tables, for a re-take by hand.
        eprintln!("{leg:?} measured MIN_DENOMINATORS / NOT_COVERED_BY_LEG rows:");
        for (&(c, p, w, r), count) in &rows {
            if *count > 0 {
                eprintln!(
                    "  (Leg::{leg:?}, {c:?}, Pass::{p:?}, Width::{w:?}, Role::{r:?}, {count}),"
                );
            } else {
                eprintln!("  (Leg::{leg:?}, {c:?}, Pass::{p:?}, Width::{w:?}, Role::{r:?}),");
            }
        }
        // A bless writes the record and then goes on: the floors below are
        // not the record's, and a bless must not pass them unchecked.
        if std::env::var(BLESS).as_deref() == Ok("1") {
            write_record(leg, truths);
            eprintln!("{leg:?}: wrote {}", record_path(leg).display());
        }
        // The caps and layouts, under a key the record holds.
        let record = read_record(leg);
        let mut unmeasured = Vec::new();
        for t in truths {
            let id = (t.subject.label.clone(), t.subject.key.clone());
            let Some(caps) = record.caps.get(&id) else {
                unmeasured.push(t.subject.label.clone());
                continue;
            };
            let measured = measured_caps(t);
            for (k, bucket) in CAPPED.iter().enumerate() {
                if measured[k] > caps[k] {
                    red.push(format!(
                        "{}: {} {bucket:?} bodies, above its cap of {} for this build",
                        t.subject.label, measured[k], caps[k]
                    ));
                }
            }
            let want = record.layouts.get(&id).cloned().unwrap_or_default();
            let have = layout_lines(t);
            for line in want.symmetric_difference(&have) {
                red.push(format!(
                    "{}: the layout `{line}` is {} the record for this build: a CRT body changed under the same key, or the oracle's reading of it did",
                    t.subject.label,
                    if have.contains(line) { "not in" } else { "missing from what was measured against" }
                ));
            }
        }
        if !unmeasured.is_empty() {
            eprintln!(
                "{leg:?}: caps not measured for this build of {}; re-take with {BLESS}=1",
                unmeasured.join(", ")
            );
        }
        // Minimum denominators, and the empty rows pinned exactly.
        let empty: BTreeSet<DenominatorRow> = rows
            .iter()
            .filter(|(_, n)| **n == 0)
            .map(|(row, _)| *row)
            .collect();
        let pinned: BTreeSet<DenominatorRow> = NOT_COVERED_BY_LEG
            .iter()
            .filter(|(l, ..)| *l == leg)
            .map(|&(_, c, p, w, r)| (c, p, w, r))
            .collect();
        for row in empty.difference(&pinned) {
            red.push(format!(
                "{leg:?} {row:?} has no instance and is not in NOT_COVERED_BY_LEG: its recall would be 0/0"
            ));
        }
        for row in pinned.difference(&empty) {
            red.push(format!(
                "{leg:?} {row:?} is in NOT_COVERED_BY_LEG and has {} instances: take it out and give it a minimum",
                rows.get(row).copied().unwrap_or(0)
            ));
        }
        for &(l, toolchain, pass, width, role, minimum) in MIN_DENOMINATORS {
            let have = rows
                .get(&(toolchain, pass, width, role))
                .copied()
                .unwrap_or(0);
            if l == leg && have < minimum {
                red.push(format!(
                    "{leg:?} {toolchain} {pass:?} {width:?} {role:?}: {have} instances, below its minimum denominator {minimum}"
                ));
            }
        }
        for (row, count) in &rows {
            let has_minimum = MIN_DENOMINATORS
                .iter()
                .any(|&(l, c, p, w, r, _)| l == leg && (c, p, w, r) == *row);
            if *count > 0 && !has_minimum {
                red.push(format!(
                    "{leg:?} {row:?}: {count} instances and no MIN_DENOMINATORS row"
                ));
            }
        }
        assert!(
            red.is_empty(),
            "{} disagreement(s) with the {leg:?} record and floors:\n{}",
            red.len(),
            red.join("\n")
        );
    }

    // ----- the answer -----

    /// The one name a symbol resolver gives an address several symbols
    /// start at (ICF folding; review M8): the PDB's first, in a fixed order
    /// that knows nothing of roles — the public symbols in the global
    /// stream's order, then the procedures in module order ([`read_pdb`]
    /// builds each list so). Only symbols that **start** at the address are
    /// listed; no nearest-preceding name is ever given. A role name folded
    /// behind another name is not preferred: that would be kinder to the
    /// answer than a consumer's resolver is.
    pub(super) fn symbol_at(names: &[String]) -> Option<&String> {
        names.first()
    }

    /// The named pass's options: the PDB's names as the caller's symbols,
    /// listed with the addresses they start at (task R22 S4b follow-up):
    /// the resolver's own answers, so the two cannot disagree.
    fn named_options(t: &Truth) -> CrtHelperOptions {
        let base = t.subject.image.base();
        let list: Arc<[(u64, String)]> = t
            .subject
            .pdb
            .names
            .iter()
            .filter_map(|(&rva, names)| Some((base + u64::from(rva), symbol_at(names)?.clone())))
            .collect();
        CrtHelperOptions::new()
            .with_symbols(symbols_of(t))
            .with_symbol_list(list)
    }

    fn symbols_of(t: &Truth) -> Arc<dyn Fn(u64) -> Option<String> + Send + Sync> {
        let base = t.subject.image.base();
        let names: HashMap<u32, String> = t
            .subject
            .pdb
            .names
            .iter()
            .filter_map(|(&rva, names)| Some((rva, symbol_at(names)?.clone())))
            .collect();
        Arc::new(move |va: u64| {
            va.checked_sub(base)
                .and_then(|rva| u32::try_from(rva).ok())
                .and_then(|rva| names.get(&rva).cloned())
        })
    }

    /// One pass's answer. The blind pass is given the scrubbed image, a
    /// function map built from it and no symbols: blind by construction,
    /// whatever `ignore_image_names` does or the answer reports.
    fn answer(t: &Truth, pass: Pass) -> CrtHelpers {
        let (image, options) = match pass {
            Pass::Named => (&t.subject.image, named_options(t)),
            Pass::Blind => (
                &t.subject.blind,
                CrtHelperOptions::new().ignore_image_names(true),
            ),
        };
        let parsed = ParsedImage::new(image);
        let map = FunctionMap::of_parsed(&parsed, None);
        crt_helpers::crt_helpers(&parsed, &map, &options)
            .unwrap_or_else(|_| panic!("{}: cancelled without a cancel probe", t.subject.label))
    }

    fn found(answer: &CrtHelpers, rva: u32, role: Role) -> Option<&crt_helpers::CrtHelper> {
        answer
            .at(rva)
            .filter(|h| Role::of_kind(&h.kind) == Some(role))
    }

    /// What judging a leg's answers accumulates.
    #[derive(Default)]
    struct Judged {
        /// (pass, width, role) -> (found, denominator).
        recall: BTreeMap<(Pass, Width, Role), (usize, usize)>,
        /// The (width, role) rows with an answered instance and a usable
        /// effect.
        presence: BTreeSet<(Width, Role)>,
        /// Answers by pass, width, kind, tier and source.
        tallies: BTreeMap<String, usize>,
        /// The [`BLIND_HANDLER_SHAPE_GAPS`] pins that excused a body.
        gaps_used: BTreeSet<&'static str>,
        /// The [`BLIND_ANCHOR_WINDOW_GAPS`] pins that excused a body.
        window_gaps_used: BTreeSet<(String, String, Role)>,
        /// (toolchain, pass, width, role) -> (answered, observed): the
        /// denominator's instances answered as their role, and those of
        /// them with an observed effect ([`MIN_ANSWERED`]).
        answered: BTreeMap<DenominatorRow, (usize, usize)>,
        /// The same per image, keyed by (label, build key), then by
        /// [`answered_row`]: the L1 floors, which hold per build (review
        /// I5).
        per_image: PerImage,
    }

    /// (label, build key) -> ("pass\twidth\trole" -> (answered, observed)).
    type PerImage = BTreeMap<(String, String), BTreeMap<String, (usize, usize)>>;

    /// One per-image row's key, as the record spells it.
    fn answered_row(pass: Pass, width: Width, role: Role) -> String {
        format!("{pass:?}\t{width:?}\t{role:?}")
    }

    /// The L1 answered floors, per image and build (review I5). An image
    /// whose build key the record holds (its `caps` line) is pinned
    /// exactly, both ways, row by row: a row measured and not recorded, or
    /// recorded and not measured, or differing, is red. An image whose
    /// build the record does not hold (a Windows update) is reported by
    /// name and judged by the build-independent rules alone: recall 1.0 on
    /// every row ([`RECALL_FLOOR`]), precision, and `partial` and `PE0333`
    /// at 0, which `judge` applies to every image whatever its build.
    /// Returns the red lines and the images not measured.
    fn per_image_findings(record: &Record, measured: &PerImage) -> (Vec<String>, Vec<String>) {
        let mut red = Vec::new();
        let mut unmeasured = Vec::new();
        for (id, rows) in measured {
            if !record.caps.contains_key(id) {
                unmeasured.push(id.0.clone());
                continue;
            }
            let recorded = record.answered.get(id).cloned().unwrap_or_default();
            let keys: BTreeSet<&String> = rows.keys().chain(recorded.keys()).collect();
            for key in keys {
                let have = rows.get(key).copied().unwrap_or((0, 0));
                let want = recorded.get(key).copied().unwrap_or((0, 0));
                if have != want {
                    red.push(format!(
                        "{} {}: {} answered, {} observed; the record for this build ({}) says {}, {} (MIN_ANSWERED per image)",
                        id.0,
                        key.replace('\t', " "),
                        have.0,
                        have.1,
                        id.1,
                        want.0,
                        want.1
                    ));
                }
            }
        }
        (red, unmeasured)
    }

    /// Each recorded per-image row raised by one (answered, then observed)
    /// must be red on this run's measurement: the pin can fail.
    fn per_image_floors_can_fail(record: &Record, measured: &PerImage) -> Vec<String> {
        let mut red = Vec::new();
        for (id, rows) in &record.answered {
            if !measured.contains_key(id) {
                continue;
            }
            for (key, &(a, o)) in rows {
                for (which, raised) in [("answered", (a + 1, o)), ("observed", (a, o + 1))] {
                    let mut moved = Record {
                        caps: record.caps.clone(),
                        layouts: BTreeMap::new(),
                        answered: record.answered.clone(),
                    };
                    moved
                        .answered
                        .get_mut(id)
                        .expect("the row's image")
                        .insert(key.clone(), raised);
                    let mark = format!("{} {}:", id.0, key.replace('\t', " "));
                    let fires = per_image_findings(&moved, measured)
                        .0
                        .iter()
                        .any(|line| line.starts_with(&mark));
                    if !fires {
                        red.push(format!(
                            "{mark} its MIN_ANSWERED per-image {which} row raised by one is not red: the pin cannot fail"
                        ));
                    }
                }
            }
        }
        red
    }

    /// The floors of [`MIN_ANSWERED`] over a leg's measured
    /// (answered, observed) rows: a row below either floor is red, and so
    /// is a measured row with no floor.
    fn answered_floor_findings(
        leg: Leg,
        measured: &BTreeMap<DenominatorRow, (usize, usize)>,
        floors: &[(Leg, &'static str, Pass, Width, Role, usize, usize)],
    ) -> Vec<String> {
        let mut red = Vec::new();
        for &(l, c, p, w, r, answered, observed) in floors {
            if l != leg {
                continue;
            }
            let (a, o) = measured.get(&(c, p, w, r)).copied().unwrap_or((0, 0));
            if a < answered {
                red.push(format!(
                    "{leg:?} {c} {p:?} {w:?} {r:?}: {a} answered, below its MIN_ANSWERED floor {answered}"
                ));
            }
            if o < observed {
                red.push(format!(
                    "{leg:?} {c} {p:?} {w:?} {r:?}: {o} observed, below its MIN_ANSWERED observed floor {observed}"
                ));
            }
        }
        for (&(c, p, w, r), &(a, o)) in measured {
            let floored = floors
                .iter()
                .any(|&(l, fc, fp, fw, fr, ..)| (l, fc, fp, fw, fr) == (leg, c, p, w, r));
            if !floored {
                red.push(format!(
                    "{leg:?} {c} {p:?} {w:?} {r:?}: {a} answered, {o} observed, and no MIN_ANSWERED floor"
                ));
            }
        }
        red
    }

    /// Each [`MIN_ANSWERED`] floor of the leg, raised by one (answered, then
    /// observed), must be red on this run's measurement: a floor below what
    /// is measured is slack that could hide a loss, and a check that cannot
    /// fail checks nothing.
    fn answered_floors_can_fail(
        leg: Leg,
        measured: &BTreeMap<DenominatorRow, (usize, usize)>,
    ) -> Vec<String> {
        let mut red = Vec::new();
        for (k, row) in MIN_ANSWERED.iter().enumerate() {
            if row.0 != leg {
                continue;
            }
            for (which, raise) in [("answered", (1, 0)), ("observed", (0, 1))] {
                let mut raised = MIN_ANSWERED.to_vec();
                raised[k].5 += raise.0;
                raised[k].6 += raise.1;
                let (_, c, p, w, r, ..) = raised[k];
                let mark = format!("{leg:?} {c} {p:?} {w:?} {r:?}: ");
                let fires = answered_floor_findings(leg, measured, &raised)
                    .iter()
                    .any(|line| line.starts_with(&mark) && line.contains(which));
                if !fires {
                    red.push(format!(
                        "{mark}its MIN_ANSWERED {which} floor raised by one is not red: the floor is below the measurement (re-take it)"
                    ));
                }
            }
        }
        red
    }

    /// Judge one answer: precision, the cap-0 buckets, partial, and the
    /// recall rows. Returns the red lines; the tallies go to `judged`.
    fn judge(
        leg: Leg,
        t: &Truth,
        pass: Pass,
        answer: &CrtHelpers,
        judged: &mut Judged,
    ) -> Vec<String> {
        let Judged {
            recall,
            presence,
            tallies,
            gaps_used,
            window_gaps_used,
            answered,
            per_image,
        } = judged;
        let label = &t.subject.label;
        let width = t.subject.width;
        let mut red = Vec::new();
        if !answer.partial.is_empty() {
            red.push(format!(
                "{label} {pass:?}: partial {:?} (cap 0)",
                answer.partial
            ));
        }
        let disagree = answer.diagnostics.by_code("PE0333").len();
        if disagree > 0 {
            red.push(format!(
                "{label} {pass:?}: {disagree} PE0333 name-disagrees (cap 0)"
            ));
        }
        let named_roles: BTreeMap<u32, Role> =
            t.instances.iter().map(|i| (i.rva, i.role)).collect();
        for helper in &answer.helpers {
            let kind_role = Role::of_kind(&helper.kind);
            let source = match &helper.identity.decided_by {
                IdentitySource::Name { source, .. } => format!("name:{source:?}"),
                IdentitySource::Anchor { shape, .. } => format!("anchor:{shape:?}"),
                IdentitySource::HandlerShape(_) => "shape".to_string(),
                other => format!("{other:?}"),
            };
            *tallies
                .entry(format!(
                    "{pass:?} {width:?} {} {} {source}",
                    helper.kind,
                    helper.identity.tier.name()
                ))
                .or_default() += 1;
            if pass == Pass::Blind
                && matches!(helper.identity.decided_by, IdentitySource::Name { .. })
            {
                red.push(format!(
                    "{label} Blind: {} decided by a name ({source}): the blind pass must not read names",
                    helper.kind
                ));
            }
            match &helper.body {
                HelperBody::InImage { rva, .. } => {
                    let names = roles_at(&t.subject.pdb, *rva, width);
                    let roles: BTreeSet<Role> = names.iter().filter_map(|(_, r)| *r).collect();
                    let stub = t
                        .instances
                        .iter()
                        .any(|i| i.rva == *rva && i.bucket == Bucket::ImportThunk);
                    if stub {
                        red.push(format!(
                            "{label} {pass:?}: {} at {rva:#x}, a `jmp [IAT]` stub answered as an in-image body: the helper is the import",
                            helper.kind
                        ));
                    }
                    if names.is_empty() {
                        red.push(format!(
                            "{label} {pass:?}: {} at {rva:#x}, which the PDB does not name (unjudged, cap 0)",
                            helper.kind
                        ));
                    } else if kind_role.is_none_or(|r| !roles.contains(&r)) {
                        red.push(format!(
                            "{label} {pass:?}: precision: {} at {rva:#x}, which the PDB names {:?}",
                            helper.kind,
                            names.iter().map(|(n, _)| n).collect::<Vec<_>>()
                        ));
                    }
                    if matches!(helper.effect, Effect::Refuted { .. }) && !roles.is_empty() {
                        red.push(format!(
                            "{label} {pass:?}: refused-but-named: {} at {rva:#x} {:?} has a refuted effect (cap 0)",
                            helper.kind,
                            names.iter().map(|(n, _)| n).collect::<Vec<_>>()
                        ));
                    }
                }
                HelperBody::Imported { slot_rva, name, .. } => {
                    if pass == Pass::Blind {
                        red.push(format!(
                            "{label} Blind: an imported {} at slot {slot_rva:#x} ({name}): the blind pass reads no import name",
                            helper.kind
                        ));
                    }
                    let right = t
                        .imports
                        .iter()
                        .any(|i| i.slot_rva == *slot_rva && Some(i.role) == kind_role);
                    if !right {
                        red.push(format!(
                            "{label} {pass:?}: precision: an imported {} at slot {slot_rva:#x} ({name}), not an import of that role",
                            helper.kind
                        ));
                    }
                }
                other => red.push(format!(
                    "{label} {pass:?}: a body this oracle does not know: {other:?}"
                )),
            }
        }
        for candidate in &answer.candidates {
            // The decoys: anchored bodies refused, by the role proposed and
            // the code (printed with the answers, not gated).
            *tallies
                .entry(format!(
                    "{pass:?} {width:?} candidate {} {:?} {}",
                    candidate.proposed, candidate.shape, candidate.refusal.code
                ))
                .or_default() += 1;
            if let Some(role) = named_roles.get(&candidate.rva) {
                red.push(format!(
                    "{label} {pass:?}: refused-but-named: the PDB's {role:?} at {:#x} is a refused candidate ({}) (cap 0)",
                    candidate.rva, candidate.refusal
                ));
            }
        }
        // Recall, and presence.
        for i in &t.instances {
            let counted = match pass {
                Pass::Named => in_named_denominator(i),
                Pass::Blind => in_blind_denominator(i),
            };
            let hit = found(answer, i.rva, i.role);
            // A body no certificate can answer (`NOT_CERTIFIABLE`, ruling 3
            // of 2026-10-23), both ways: on the blind pass it must not be
            // answered; on the named pass it must be answered by name, not
            // observed, with a PE0335 naming it.
            let pinned = NOT_CERTIFIABLE.iter().find(|&&(l, label, role, _)| {
                (l, label, role) == (leg, t.subject.label.as_str(), i.role)
            });
            if let Some(&(_, _, _, why)) = pinned
                && in_named_denominator(i)
            {
                match (pass, hit) {
                    (Pass::Blind, None) => continue,
                    (Pass::Blind, Some(helper)) => red.push(format!(
                        "{label} Blind: {:?} at {:#x} is pinned in NOT_CERTIFIABLE (\"{why}\") and was answered ({:?}): take it out",
                        i.role, i.rva, helper.identity.decided_by
                    )),
                    (Pass::Named, Some(helper)) => {
                        let coded = answer
                            .diagnostics
                            .by_code("PE0335")
                            .iter()
                            .any(|f| f.subject.ends_with(&format!("{:#x}", i.rva)));
                        if matches!(helper.effect, Effect::Observed { .. }) || !coded {
                            red.push(format!(
                                "{label} Named: {:?} at {:#x} is pinned in NOT_CERTIFIABLE (\"{why}\"), and was answered with {} and {} PE0335: take it out, or code it",
                                i.role,
                                i.rva,
                                if matches!(helper.effect, Effect::Observed { .. }) { "an observed effect" } else { "no observed effect" },
                                if coded { "a" } else { "no" }
                            ));
                        }
                    }
                    (Pass::Named, None) => {}
                }
            }
            if pass == Pass::Blind
                && i.role.is_handler()
                && in_blind_denominator(i)
                && let Some(&(_, fragment)) = BLIND_HANDLER_SHAPE_GAPS
                    .iter()
                    .find(|&&(l, fragment)| l == leg && label.contains(fragment))
            {
                gaps_used.insert(fragment);
                match hit {
                    None => continue,
                    Some(_) => red.push(format!(
                        "{label} Blind: {:?} at {:#x} was answered, and the build is pinned in BLIND_HANDLER_SHAPE_GAPS (\"{fragment}\"): take it out",
                        i.role, i.rva
                    )),
                }
            }
            if pass == Pass::Blind
                && in_blind_denominator(i)
                && let Some((pin, own_build)) = window_pin(
                    BLIND_ANCHOR_WINDOW_GAPS,
                    leg,
                    label.as_str(),
                    &t.subject.key,
                    i.role,
                )
            {
                window_gaps_used.insert((label.clone(), t.subject.key.clone(), pin.role));
                match (hit, own_build) {
                    (None, true) => continue,
                    (None, false) => {
                        eprintln!(
                            "{label} Blind: {:?} at {:#x} not answered; BLIND_ANCHOR_WINDOW_GAPS pins it for build {}, not this one ({}): excused, re-measure",
                            i.role, i.rva, pin.key, t.subject.key
                        );
                        continue;
                    }
                    (Some(_), true) => red.push(format!(
                        "{label} Blind: {:?} at {:#x} was answered, and it is pinned in BLIND_ANCHOR_WINDOW_GAPS: take it out",
                        i.role, i.rva
                    )),
                    (Some(_), false) => eprintln!(
                        "{label} Blind: {:?} at {:#x} answered on build {}; BLIND_ANCHOR_WINDOW_GAPS pins it for build {}: re-measure",
                        i.role, i.rva, t.subject.key, pin.key
                    ),
                }
            }
            if let Some(helper) = hit {
                let usable = if i.role.is_handler() {
                    helper.effect.is_usable()
                } else {
                    matches!(helper.effect, Effect::Observed { .. })
                };
                if usable {
                    presence.insert((width, i.role));
                }
            }
            if counted {
                let row = recall.entry((pass, width, i.role)).or_default();
                row.1 += 1;
                let tally = answered
                    .entry((t.subject.toolchain, pass, width, i.role))
                    .or_default();
                let mine = per_image
                    .entry((t.subject.label.clone(), t.subject.key.clone()))
                    .or_default()
                    .entry(answered_row(pass, width, i.role))
                    .or_default();
                if let Some(helper) = hit {
                    row.0 += 1;
                    tally.0 += 1;
                    mine.0 += 1;
                    if matches!(helper.effect, Effect::Observed { .. }) {
                        tally.1 += 1;
                        mine.1 += 1;
                    }
                } else {
                    red.push(format!(
                        "{label} {pass:?}: recall: {:?} {:?} at {:#x} ({:?}) not answered",
                        i.role, i.names, i.rva, i.bucket
                    ));
                }
            }
        }
        if pass == Pass::Named {
            for import in &t.imports {
                let row = recall.entry((pass, width, import.role)).or_default();
                row.1 += 1;
                let tally = answered
                    .entry((t.subject.toolchain, pass, width, import.role))
                    .or_default();
                let mine = per_image
                    .entry((t.subject.label.clone(), t.subject.key.clone()))
                    .or_default()
                    .entry(answered_row(pass, width, import.role))
                    .or_default();
                if found(answer, import.slot_rva, import.role).is_some() {
                    row.0 += 1;
                    tally.0 += 1;
                    mine.0 += 1;
                } else {
                    red.push(format!(
                        "{label} Named: recall: the import {}!{} ({:?}) at slot {:#x} not answered",
                        import.library, import.name, import.role, import.slot_rva
                    ));
                }
            }
        }
        red
    }

    /// The lookalikes and the hand probe of `crt_lookalikes.c`, certified at
    /// their PDB addresses.
    fn lookalikes(t: &Truth) -> Vec<String> {
        let mut red = Vec::new();
        if t.subject.source != Some("crt_lookalikes.c") {
            return red;
        }
        let width = t.subject.width;
        let rva_of = |wanted: &str| {
            t.subject
                .pdb
                .names
                .iter()
                .find(|(_, names)| names.iter().any(|n| undecorate(n, width) == wanted))
                .map(|(&rva, _)| rva)
        };
        // Certified on the scrubbed image: the lookalikes' exported names
        // must not be what refuses them. The refusal must be `PE0332`, on
        // the run and for the reason the row states.
        let parsed = ParsedImage::new(&t.subject.blind);
        let options = CrtHelperOptions::new().ignore_image_names(true);
        for row in LOOKALIKES.iter().filter(|l| l.width == width) {
            let (name, role) = (row.name, row.role);
            let Some(rva) = rva_of(name) else {
                red.push(format!("{}: the PDB names no {name}", t.subject.label));
                continue;
            };
            match crt_helpers::certify_at(&parsed, rva, role.kind(), &options) {
                Ok(outcome @ CertificateOutcome::Refused { .. }) => {
                    let CertificateOutcome::Refused { refusal, .. } = &outcome else {
                        unreachable!()
                    };
                    let code = outcome.finding(name).map(|f| f.code);
                    eprintln!(
                        "  {} lookalike {name} as {role:?}: {code:?} {refusal}",
                        t.subject.label
                    );
                    if code != Some(row.code)
                        || refusal.run != row.run
                        || !refusal.why.contains(row.why)
                    {
                        red.push(format!(
                            "{}: the lookalike {name} at {rva:#x}, certified as {role:?}, was refused as {code:?} {refusal}, not {} on the run `{}` for \"{}\"",
                            t.subject.label, row.code, row.run, row.why
                        ));
                    }
                }
                Ok(other) => red.push(format!(
                    "{}: the lookalike {name} at {rva:#x}, certified as {role:?}, answered {other:?}, not a coded refusal",
                    t.subject.label
                )),
                Err(_) => red.push(format!("{}: {name}: cancelled", t.subject.label)),
            }
        }
        for &(role, _, name) in FIXTURE_ROLE_INSTANCES
            .iter()
            .filter(|(_, w, _)| *w == width)
        {
            let Some(rva) = rva_of(name) else {
                red.push(format!("{}: the PDB names no {name}", t.subject.label));
                continue;
            };
            match crt_helpers::certify_at(&parsed, rva, role.kind(), &options) {
                Ok(CertificateOutcome::Certified { kind, .. }) if kind == role.kind() => {}
                other => red.push(format!(
                    "{}: the hand-written {name} at {rva:#x}, certified as {role:?}, answered {other:?}",
                    t.subject.label
                )),
            }
        }
        red
    }

    /// Design §6, falsifier 3: the certificates' cost beside the function
    /// map's own build, per L1 image (the map and each pass timed apart,
    /// the fastest of three, and the counted work). Prints; red when the
    /// named pass costs more than the map on any image whose map takes at
    /// least [`TINY_MAP`] (ruling S4: `wow64cpu` and `mscories`, whose maps
    /// take 0.1 and 0.6 ms, are exempt; the pass's fixed cost, about
    /// 0.2 ms, is not what the falsifier asks about).
    pub(super) fn cost_beside_the_function_map() {
        const TINY_MAP: std::time::Duration = std::time::Duration::from_millis(1);
        let Some(truths) = truths(Leg::L1) else {
            return;
        };
        let fastest = |f: &dyn Fn()| {
            (0..3)
                .map(|_| {
                    let at = std::time::Instant::now();
                    f();
                    at.elapsed()
                })
                .min()
                .unwrap_or_default()
        };
        let mut red = Vec::new();
        for t in truths {
            let parsed = ParsedImage::new(&t.subject.image);
            let map_time = fastest(&|| drop(FunctionMap::of_parsed(&parsed, None)));
            let map = FunctionMap::of_parsed(&parsed, None);
            let options = named_options(t);
            let named = || drop(crt_helpers::crt_helpers(&parsed, &map, &options));
            let named_time = fastest(&named);
            let (_, work) = rdex::work_meter::measure(named);
            eprintln!(
                "{}: map {:.1} ms; named pass {:.1} ms ({:.2} of the map): read {} decoded {} emulated {}",
                t.subject.label,
                map_time.as_secs_f64() * 1e3,
                named_time.as_secs_f64() * 1e3,
                named_time.as_secs_f64() / map_time.as_secs_f64().max(1e-9),
                work.bytes_read,
                work.decoded,
                work.emulated
            );
            if named_time > map_time && map_time >= TINY_MAP {
                red.push(format!(
                    "{}: the named pass took {named_time:?}, more than the function map's {map_time:?}",
                    t.subject.label
                ));
            }
        }
        assert!(red.is_empty(), "falsifier 3:\n{}", red.join("\n"));
    }

    /// Review I-3 (task R22 fix round 2): the named pass with the resolver
    /// alone, which decodes every run for its entries, answered beside the
    /// listed one on the same image. Every helper, candidate, partial
    /// reason and finding it gives, the listed pass gives too; what only the
    /// listed pass gives is printed, never red. A difference the other way
    /// is red.
    fn resolver_alone_answers_within_the_list(t: &Truth, listed: &CrtHelpers) -> Vec<String> {
        let parsed = ParsedImage::new(&t.subject.image);
        let map = FunctionMap::of_parsed(&parsed, None);
        let options = CrtHelperOptions::new().with_symbols(symbols_of(t));
        let alone = crt_helpers::crt_helpers(&parsed, &map, &options)
            .unwrap_or_else(|_| panic!("{}: cancelled without a cancel probe", t.subject.label));
        let lines = |a: &CrtHelpers| -> BTreeSet<String> {
            a.helpers
                .iter()
                .map(|h| format!("helper {h:?}"))
                .chain(a.candidates.iter().map(|c| format!("candidate {c:?}")))
                .chain(a.partial.iter().map(|p| format!("partial {p:?}")))
                .chain(a.diagnostics.iter().map(|d| format!("finding {d:?}")))
                .collect()
        };
        let (alone, listed) = (lines(&alone), lines(listed));
        for extra in listed.difference(&alone) {
            eprintln!(
                "{}: the listed named pass alone gives {extra}",
                t.subject.label
            );
        }
        alone
            .difference(&listed)
            .map(|missing| {
                format!(
                    "{}: the resolver-only named pass gives what the listed one does not: {missing}",
                    t.subject.label
                )
            })
            .collect()
    }

    pub(super) fn both_passes_answer(leg: Leg) {
        let Some(truths) = truths(leg) else {
            return;
        };
        let mut red = Vec::new();
        let mut judged = Judged::default();
        for t in truths {
            let started = std::time::Instant::now();
            for pass in [Pass::Named, Pass::Blind] {
                let answer = answer(t, pass);
                if pass == Pass::Named {
                    red.extend(resolver_alone_answers_within_the_list(t, &answer));
                }
                red.extend(judge(leg, t, pass, &answer, &mut judged));
            }
            eprintln!(
                "{}: both passes, maps included, in {:.1}s",
                t.subject.label,
                started.elapsed().as_secs_f64()
            );
        }
        let Judged {
            recall,
            presence,
            tallies,
            gaps_used,
            window_gaps_used,
            answered,
            per_image,
        } = judged;
        eprintln!("{leg:?} recall (found/denominator):");
        for (row, (hit, of)) in &recall {
            eprintln!("  {row:?}: {hit}/{of}");
            if *of > 0 && (*hit as f64) / (*of as f64) < RECALL_FLOOR {
                red.push(format!(
                    "{leg:?} {row:?}: recall {hit}/{of}, below RECALL_FLOOR {RECALL_FLOOR}"
                ));
            }
        }
        for &(l, fragment) in BLIND_HANDLER_SHAPE_GAPS {
            if l == leg && !gaps_used.contains(fragment) {
                red.push(format!(
                    "{leg:?}: BLIND_HANDLER_SHAPE_GAPS pins \"{fragment}\", and no handler of such a build was in the blind denominator: take it out"
                ));
            }
        }
        let (gap_red, gap_notes) =
            window_gap_findings(BLIND_ANCHOR_WINDOW_GAPS, leg, &window_gaps_used);
        red.extend(gap_red);
        for note in gap_notes {
            eprintln!("{note}");
        }
        eprintln!("{leg:?} answers by pass, width, kind, tier and source: {tallies:#?}");
        if leg == Leg::L2 {
            for width in [Width::X64, Width::X86] {
                for role in Role::ALL.into_iter().filter(|r| r.exists_at(width)) {
                    if !presence.contains(&(width, role)) {
                        red.push(format!(
                            "L2 presence floor: no answered {role:?} with a usable effect at {width:?} across the matrix"
                        ));
                    }
                }
            }
        }
        // The answered and observed floors, and the proof that each can
        // fail: every floor of the leg raised by one is red.
        eprintln!(
            "{leg:?} answered/observed (toolchain, pass, width, role), as MIN_ANSWERED rows:"
        );
        for (&(c, p, w, r), &(a, o)) in &answered {
            eprintln!("  (Leg::{leg:?}, {c:?}, Pass::{p:?}, Width::{w:?}, Role::{r:?}, {a}, {o}),");
        }
        match leg {
            // L2's keys are the fixtures' banners: exact sums per toolchain.
            Leg::L2 => {
                red.extend(answered_floor_findings(leg, &answered, MIN_ANSWERED));
                red.extend(answered_floors_can_fail(leg, &answered));
            }
            // L1's builds move with every Windows update: per image, under
            // the build key the record holds (review I5).
            Leg::L1 => {
                if std::env::var(BLESS).as_deref() == Ok("1") {
                    write_answered(leg, &per_image);
                    eprintln!(
                        "{leg:?}: wrote the answered rows to {}",
                        record_path(leg).display()
                    );
                }
                let record = read_record(leg);
                let (lines, unmeasured) = per_image_findings(&record, &per_image);
                red.extend(lines);
                red.extend(per_image_floors_can_fail(&record, &per_image));
                if !unmeasured.is_empty() {
                    eprintln!(
                        "{leg:?}: answered floors not measured for this build of {}: judged by the build-independent rules alone (RECALL_FLOOR on every row, precision, partial and PE0333 at 0); re-take with {BLESS}=1",
                        unmeasured.join(", ")
                    );
                }
                if MIN_ANSWERED.iter().any(|row| row.0 == Leg::L1) {
                    red.push("L1 has MIN_ANSWERED rows: its floors are per image in the record (review I5), take them out".to_string());
                }
            }
        }
        assert!(red.is_empty(), "{}", findings_message(leg, red));
    }

    /// The classes of finding, worst first: a blind pass that read a name
    /// is the design's falsifier, so it heads the message. Every line falls
    /// in exactly one class (the first whose mark it carries, else
    /// `other`), every class is counted in the header, and what the
    /// message cuts is counted by class at its end, so nothing is
    /// invisible.
    pub(super) const CLASSES: [(&str, &str); 19] = [
        ("blind-name", "the blind pass must not read names"),
        ("blind-import", "the blind pass reads no import name"),
        ("certificate", ": certificate: "),
        ("cookie-transfer", "the cookie check's mismatch"),
        ("certificate-floor", "MIN_CERTIFIED"),
        ("answered-floor", "MIN_ANSWERED"),
        ("report-exit", "L2_REPORT_EXITS"),
        ("recall-row", "RECALL_FLOOR"),
        ("presence", "presence floor"),
        ("lookalike", "the lookalike "),
        ("hand-probe", "the hand-written "),
        ("partial", ": partial "),
        ("precision", "precision"),
        ("refused-but-named", "refused-but-named"),
        ("pe0333", "PE0333"),
        ("unjudged", "(unjudged, cap 0)"),
        ("import-stub", "stub answered as an in-image body"),
        ("unknown-body", "a body this oracle does not know"),
        ("recall", "recall: "),
    ];

    /// Shown in full up to this many lines; the rest are counted by class.
    const SHOWN: usize = 120;

    pub(super) fn findings_message(leg: Leg, mut red: Vec<String>) -> String {
        let class = |line: &String| {
            CLASSES
                .iter()
                .position(|(_, mark)| line.contains(mark))
                .unwrap_or(CLASSES.len())
        };
        let name = |k: usize| CLASSES.get(k).map_or("other", |(name, _)| *name);
        red.sort_by_key(class);
        let count = |lines: &[String]| {
            let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
            for line in lines {
                *counts.entry(class(line)).or_default() += 1;
            }
            counts
                .into_iter()
                .map(|(k, n)| format!("{n} {}", name(k)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let shown = red.len().min(SHOWN);
        let mut message = format!(
            "{} finding(s) on {leg:?} ({}):\n{}",
            red.len(),
            count(&red),
            red[..shown].join("\n")
        );
        if shown < red.len() {
            message.push_str(&format!(
                "\n... and {} more not shown: {}",
                red.len() - shown,
                count(&red[shown..])
            ));
        }
        message
    }

    /// The blind pass's image has no name of a helper itself left for rdex
    /// to read: neither it nor a function map built from it carries any
    /// export name of the original, while the original's map does (so this
    /// check can fail). Over both ntdlls, the images whose exports name the
    /// roles. The imports, which stay, are the environment ([`scrub_names`]
    /// checks every one is kept).
    pub(super) fn the_blind_pass_is_given_an_image_with_no_name_to_read() {
        for (path, _) in NTDLL {
            let bytes = match host_files::read(path) {
                Ok(bytes) => bytes,
                Err(failure) => {
                    skip(&failure.to_string());
                    return;
                }
            };
            let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{path}: {e:#}"));
            let exported: HashSet<String> = rdex::read_pe_exports(&image)
                .unwrap_or_default()
                .into_iter()
                .flat_map(|e| e.name.into_iter().chain(e.aliases))
                .collect();
            let named = |image: &PeImage| {
                let map = FunctionMap::of_parsed(&ParsedImage::new(image), None);
                map.functions()
                    .iter()
                    .flat_map(|f| f.names_at(map.base()))
                    .filter(|n| exported.contains(n))
                    .count()
            };
            assert!(
                named(&image) > 0,
                "{path}: the map of the original names no export, so this check could not fail"
            );
            let blind = scrub_names(path, &bytes);
            assert_eq!(
                named(&blind),
                0,
                "{path}: the blind pass's function map still carries export names"
            );
        }
    }

    /// Every class of finding the oracle writes is counted under its own
    /// name, the blind breach heads the message, and what is cut is counted.
    pub(super) fn every_finding_is_counted_and_the_blind_breach_leads() {
        let mut red: Vec<String> = (0..SHOWN)
            .map(|k| format!("x Named: recall: StackProbe at {k:#x} not answered"))
            .collect();
        red.push("x Blind: precision: AllocaProbe at 0x10, which the PDB names [\"f\"]".into());
        red.push("x Blind: unjudged at 0x20, which the PDB does not name (unjudged, cap 0)".into());
        red.push("x Named: StackProbe at 0x30, a `jmp [IAT]` stub answered as an in-image body: the helper is the import".into());
        red.push("x Named: a body this oracle does not know: Other".into());
        red.push(
            "x Blind: an imported StackProbe at slot 0x40 (n): the blind pass reads no import name"
                .into(),
        );
        red.push("something nobody classified".into());
        red.push("x Blind: StackProbe decided by a name (name:Symbols): the blind pass must not read names".into());
        let message = findings_message(Leg::L1, red);
        let first = message.lines().nth(1).unwrap_or_default();
        assert!(first.contains("decided by a name"), "{message}");
        for class in [
            "1 blind-name",
            "1 blind-import",
            "1 precision",
            "1 unjudged",
            "1 import-stub",
            "1 unknown-body",
            "120 recall",
            "1 other",
        ] {
            assert!(
                message.lines().next().unwrap().contains(class),
                "{class}: {message}"
            );
        }
        assert!(
            message.contains("... and 7 more not shown: 6 recall, 1 other"),
            "{message}"
        );
    }

    // ----- the certificates (task R22 S0b) -----

    /// One PDB-named body, certified at its address as the role its name
    /// gives, with no anchor (`crt_helpers::certify_at`).
    pub(super) struct BodyCertificate {
        label: String,
        /// The toolchain that built the image (slice S0c).
        toolchain: &'static str,
        width: Width,
        kernel: bool,
        /// Identical code folded under a non-role name too: could not
        /// compare, reported outside the floors like a kernel image's.
        folded: bool,
        role: Role,
        rva: u32,
        names: Vec<String>,
        outcome: CertificateOutcome,
        /// For a failure report a certified cookie check's mismatch run
        /// went to (ruling C): the check, and the report as that run judged
        /// it. `outcome` is then the report's own certificate, run alone,
        /// printed and not judged.
        via_check: Option<(u32, FailureReport)>,
        /// For a cookie check: the PDB's failure reports in the image, with
        /// their thunks, which a mismatch must go to.
        reports: Vec<u32>,
    }

    impl BodyCertificate {
        /// `kernel`, `folded` (both reported, outside the floors) or `user`.
        fn scope(&self) -> &'static str {
            if self.kernel {
                "kernel"
            } else if self.folded {
                "folded"
            } else {
                "user"
            }
        }

        fn runs(&self) -> &[CertificateRun] {
            if let Some((_, report)) = &self.via_check {
                return match &report.effect {
                    Effect::Observed { runs, .. } => runs,
                    _ => &[],
                };
            }
            match &self.outcome {
                CertificateOutcome::Certified {
                    effect: Effect::Observed { runs, .. } | Effect::Refuted { runs, .. },
                    ..
                }
                | CertificateOutcome::Inferred { runs, .. } => runs,
                CertificateOutcome::Refused { refusal, .. } => &refusal.runs,
                _ => &[],
            }
        }

        /// `observed` (certified, an observed effect), `inferred` (by name:
        /// a probe that leaves through an import, or a failure report
        /// judged by its check's run at an unlisted stop), or why neither.
        fn verdict(&self) -> &'static str {
            if let Some((_, report)) = &self.via_check {
                return match &report.effect {
                    Effect::Observed { .. } => "observed",
                    Effect::ByName { .. } => "inferred",
                    _ => "other-effect",
                };
            }
            match &self.outcome {
                CertificateOutcome::Certified { kind, effect, .. } if *kind == self.role.kind() => {
                    match effect {
                        Effect::Observed { .. } => "observed",
                        Effect::Refuted { .. } => "refuted",
                        _ => "other-effect",
                    }
                }
                CertificateOutcome::Inferred {
                    kind,
                    effect: Effect::ByName { .. },
                    ..
                } if *kind == self.role.kind() => "inferred",
                CertificateOutcome::Certified { .. } | CertificateOutcome::Inferred { .. } => {
                    "another-role"
                }
                CertificateOutcome::Refused { .. } => "refused",
                CertificateOutcome::NotRun { .. } => "not-run",
                _ => "other",
            }
        }

        /// Whether the body counts as answered: observed or inferred.
        fn accepted(&self) -> bool {
            matches!(self.verdict(), "observed" | "inferred")
        }
    }

    /// Every PDB-named body of a leg that is run: not a `jmp [IAT]` stub
    /// (the helper is the import) and not a language handler (slice S3:
    /// its kind comes through the handler shape). Kernel images are run
    /// and reported, outside the floors.
    ///
    /// The body is run in the image the blind pass gets (no export, no
    /// debug directory), with no symbols and `ignore_image_names`:
    /// `certify_at` reads no name, and uses the import directory, which the
    /// scrub keeps, only to tell a listed ending when a run calls through
    /// it (`IsProcessorFeaturePresent`, `RaiseFailFastException`).
    ///
    /// A failure report that a certified cookie check of the image left for
    /// on its mismatch run (at its address or a thunk of it) is judged by
    /// that run (ruling C, `via_check`); one no check reaches is judged by
    /// its own certificate.
    fn certify_all(truths: &[Truth]) -> Vec<BodyCertificate> {
        let mut out = Vec::new();
        for t in truths {
            let first = out.len();
            let parsed = ParsedImage::new(&t.subject.blind);
            let options = CrtHelperOptions::new().ignore_image_names(true);
            let reports: Vec<u32> = t
                .instances
                .iter()
                .filter(|i| i.role == Role::ReportGsFailure)
                .flat_map(|i| std::iter::once(i.rva).chain(i.thunks.iter().copied()))
                .collect();
            for i in &t.instances {
                if i.bucket == Bucket::ImportThunk || i.role.is_handler() {
                    continue;
                }
                let outcome = crt_helpers::certify_at(&parsed, i.rva, i.role.kind(), &options)
                    .unwrap_or_else(|_| panic!("{}: cancelled without a probe", t.subject.label));
                out.push(BodyCertificate {
                    label: t.subject.label.clone(),
                    toolchain: t.subject.toolchain,
                    width: t.subject.width,
                    kernel: t.subject.kernel,
                    folded: i.bucket == Bucket::Folded,
                    role: i.role,
                    rva: i.rva,
                    names: i.names.clone(),
                    outcome,
                    via_check: None,
                    reports: reports.clone(),
                });
            }
            let judged: Vec<(u32, u32, FailureReport)> = out[first..]
                .iter()
                .filter_map(|c| match &c.outcome {
                    CertificateOutcome::Certified {
                        kind,
                        effect: Effect::Observed { abi, .. },
                        ..
                    } if *kind == Role::SecurityCheckCookie.kind() => match &abi.exit {
                        HelperExit::ReturnsUnlessCookieMismatch {
                            on_mismatch: MismatchPath::TransfersTo { rva, report, .. },
                            ..
                        } => Some((c.rva, *rva, (**report).clone())),
                        _ => None,
                    },
                    _ => None,
                })
                .collect();
            for c in out[first..]
                .iter_mut()
                .filter(|c| c.role == Role::ReportGsFailure)
            {
                let thunks: Vec<u32> = t
                    .instances
                    .iter()
                    .filter(|i| i.rva == c.rva)
                    .flat_map(|i| i.thunks.iter().copied())
                    .collect();
                c.via_check = judged
                    .iter()
                    .find(|(_, to, _)| *to == c.rva || thunks.contains(to))
                    .map(|(check, _, report)| (*check, report.clone()));
            }
        }
        out
    }

    fn certificates(leg: Leg) -> Option<&'static [BodyCertificate]> {
        static L1: OnceLock<Vec<BodyCertificate>> = OnceLock::new();
        static L2: OnceLock<Vec<BodyCertificate>> = OnceLock::new();
        let truths = truths(leg)?;
        let cell = match leg {
            Leg::L1 => &L1,
            Leg::L2 => &L2,
        };
        Some(cell.get_or_init(|| certify_all(truths)).as_slice())
    }

    /// What the runs of one certified body showed, in a line.
    fn certificate_detail(c: &BodyCertificate) -> String {
        if let Some((check, report)) = &c.via_check {
            let exit = match &report.effect {
                Effect::Observed { abi, .. } | Effect::ByName { abi, .. } => {
                    format!("{:?}", abi.exit)
                }
                other => format!("{other:?}"),
            };
            let alone = match &c.outcome {
                CertificateOutcome::Certified { .. } => "certified".to_string(),
                CertificateOutcome::Refused { refusal, .. } => format!("refused: {refusal}"),
                other => format!("{other:?}"),
            };
            return format!(
                "judged by the mismatch run of the check at {check:#x}: identity {:?}, exit {exit}; alone: {alone}",
                report.identity.decided_by
            );
        }
        if let CertificateOutcome::Inferred { reached, runs, .. } = &c.outcome {
            return format!(
                "inferred: every run left by a tail jmp through {reached}; runs {}",
                runs.iter()
                    .map(|r| format!("[{}: {}, {} steps]", r.inputs.label, r.ending, r.steps))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
        match &c.outcome {
            CertificateOutcome::Certified { effect, .. } => match effect {
                Effect::Observed { abi, runs, .. } => {
                    let clobbered = runs
                        .iter()
                        .fold(0u16, |acc, r| acc | r.observed.clobbered.0);
                    format!(
                        "exit {:?}; clobbered {:?} (contract {:?}); runs {}",
                        abi.exit,
                        GprSet(clobbered).names(c.width == Width::X64),
                        abi.may_clobber.names(c.width == Width::X64),
                        runs.iter()
                            .map(|r| format!(
                                "[{}: {}, {} steps, sp {:?}, pages {:?}]",
                                r.inputs.label,
                                r.ending,
                                r.steps,
                                r.observed.sp_delta,
                                r.observed.pages_below
                            ))
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                }
                Effect::Refuted { why, .. } => format!("refuted: {why}"),
                other => format!("{other:?}"),
            },
            CertificateOutcome::Refused { refusal, .. } => format!(
                "refused: {refusal}; runs {}",
                refusal
                    .runs
                    .iter()
                    .map(|r| format!(
                        "[{}: {}, {} steps, sp {:?}, pages {:?}]",
                        r.inputs.label,
                        r.ending,
                        r.steps,
                        r.observed.sp_delta,
                        r.observed.pages_below
                    ))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            other => format!("{other:?}"),
        }
    }

    /// How `rcx` after the matching cookie run relates to the cookie.
    fn rcx_relation(run: &CertificateRun, width: Width) -> String {
        let Some((_, k, _)) = run.inputs.cookie else {
            return "no cookie".to_string();
        };
        let rcx = run.observed.rcx_after;
        if rcx == k {
            "rcx = K (kept)".to_string()
        } else if width == Width::X64 && rcx == k.rotate_left(16) {
            "rcx = rol(K, 16)".to_string()
        } else {
            format!("rcx = {rcx:#x}, K = {k:#x}")
        }
    }

    /// Every PDB-named body of the leg (outside the kernel images) certifies
    /// as its role with an observed effect; a cookie check's mismatch goes
    /// to a PDB-named failure report. On L2, the lookalikes are refused and
    /// the hand probe certifies. Prints, per width and role, the verdicts,
    /// the union of the registers the runs changed, `rcx` after the
    /// matching cookie, and the endings.
    pub(super) fn every_pdb_named_body_certifies_as_its_role(leg: Leg) {
        let Some(truths) = truths(leg) else {
            return;
        };
        let Some(all) = certificates(leg) else {
            return;
        };
        let mut red = Vec::new();
        // Every tally is per toolchain (slice S0c): what one toolchain's
        // bodies do is recorded beside another's, never merged into it.
        type Row = (&'static str, Width, Role);
        let mut verdicts: BTreeMap<(&str, Width, Role, &str), BTreeMap<&str, usize>> =
            BTreeMap::new();
        let mut clobbers: BTreeMap<Row, u16> = BTreeMap::new();
        let mut observations: BTreeMap<(&str, Width, Role, String), usize> = BTreeMap::new();
        // (accepted, observed) per toolchain, width and role.
        let mut certified: BTreeMap<Row, (usize, usize)> = BTreeMap::new();
        // L2: how each toolchain's failure report ended, by width.
        let mut report_exits: BTreeSet<(&str, Width, String)> = BTreeSet::new();
        let mut pinned: BTreeSet<(&str, Role)> = BTreeSet::new();
        for c in all {
            let scope = c.scope();
            eprintln!(
                "  {} {:?} {:?} {:#x} {:?} [{scope}] {}: {}",
                c.label,
                c.width,
                c.role,
                c.rva,
                c.names,
                c.verdict(),
                certificate_detail(c)
            );
            *verdicts
                .entry((c.toolchain, c.width, c.role, scope))
                .or_default()
                .entry(c.verdict())
                .or_default() += 1;
            for run in c.runs() {
                if run.ending == RunEnding::Returned {
                    *clobbers.entry((c.toolchain, c.width, c.role)).or_default() |=
                        run.observed.clobbered.0;
                }
                let what = match run.inputs.label.as_str() {
                    "cookie matches" => {
                        format!("A: {}; {}", run.ending, rcx_relation(run, c.width))
                    }
                    "cookie mismatches" => format!("B: {}", run.ending),
                    label if label.starts_with("cookie with") => format!("C: {}", run.ending),
                    "failure reported" => format!("report: {}", run.ending),
                    _ => continue,
                };
                *observations
                    .entry((c.toolchain, c.width, c.role, what))
                    .or_default() += 1;
            }
            if let Some((_, report)) = &c.via_check {
                let reached = match &report.effect {
                    Effect::Observed { abi, .. } | Effect::ByName { abi, .. } => match &abi.exit {
                        HelperExit::NoReturnObserved { ending } => format!("no return at {ending}"),
                        HelperExit::Unresolved { reached } => format!("unresolved at {reached}"),
                        other => format!("{other:?}"),
                    },
                    other => format!("{other:?}"),
                };
                if leg == Leg::L2 && c.scope() == "user" {
                    report_exits.insert((c.toolchain, c.width, reached.clone()));
                }
                *observations
                    .entry((
                        c.toolchain,
                        c.width,
                        c.role,
                        format!("via the check: {reached}"),
                    ))
                    .or_default() += 1;
            }
            if c.scope() != "user" {
                continue;
            }
            if !c.accepted()
                && let Some(pin) = NOT_CERTIFIABLE.iter().find(|&&(l, label, role, _)| {
                    (l, label, role) == (leg, c.label.as_str(), c.role)
                })
            {
                let detail = certificate_detail(c);
                if detail.contains(pin.3) {
                    pinned.insert((pin.1, pin.2));
                    continue;
                }
            }
            if !c.accepted() {
                red.push(format!(
                    "{} {:?} {:?} {:#x} {:?}: certificate: {}: {}",
                    c.label,
                    c.width,
                    c.role,
                    c.rva,
                    c.names,
                    c.verdict(),
                    certificate_detail(c)
                ));
                continue;
            }
            let row = certified.entry((c.toolchain, c.width, c.role)).or_default();
            row.0 += 1;
            if c.verdict() == "observed" {
                row.1 += 1;
            }
            if let CertificateOutcome::Certified {
                effect: Effect::Observed { abi, .. },
                ..
            } = &c.outcome
                && let HelperExit::ReturnsUnlessCookieMismatch {
                    on_mismatch: MismatchPath::TransfersTo { rva, .. },
                    ..
                } = &abi.exit
                && !c.reports.contains(rva)
            {
                red.push(format!(
                    "{} {:?} {:#x}: the cookie check's mismatch went to {rva:#x}, which the PDB does not name a failure report (they are at {:x?})",
                    c.label, c.width, c.rva, c.reports
                ));
            }
        }
        eprintln!("{leg:?} certificates (toolchain, width, role, scope): verdicts");
        for (row, counts) in &verdicts {
            eprintln!("  {row:?}: {counts:?}");
        }
        eprintln!(
            "{leg:?} registers changed on the runs that returned, by toolchain, width and role:"
        );
        for ((toolchain, width, role), set) in &clobbers {
            eprintln!(
                "  {toolchain} {width:?} {role:?}: {:?}",
                GprSet(*set).names(*width == Width::X64)
            );
        }
        eprintln!("{leg:?} cookie and report observations:");
        for (row, count) in &observations {
            eprintln!("  {row:?}: {count}");
        }
        // The floors: every row's certified count at least its minimum,
        // and every row with a body has a minimum.
        let mut rows: BTreeMap<Row, usize> = BTreeMap::new();
        for c in all.iter().filter(|c| c.scope() == "user") {
            *rows.entry((c.toolchain, c.width, c.role)).or_default() += 1;
        }
        let mut measured_rows = Vec::new();
        for (&(toolchain, width, role), &count) in &rows {
            let (have, seen) = certified
                .get(&(toolchain, width, role))
                .copied()
                .unwrap_or((0, 0));
            measured_rows.push(format!(
                "  (Leg::{leg:?}, {toolchain:?}, Width::{width:?}, Role::{role:?}, {have}, {seen}),"
            ));
            match MIN_CERTIFIED
                .iter()
                .find(|&&(l, c, w, r, ..)| (l, c, w, r) == (leg, toolchain, width, role))
            {
                Some(&(.., accepted, observed)) => {
                    eprintln!(
                        "  {leg:?} {toolchain} {width:?} {role:?}: {have} of {count} answered, {seen} observed (MIN_CERTIFIED {accepted}, {observed})"
                    );
                    if have < accepted {
                        red.push(format!(
                            "{leg:?} {toolchain} {width:?} {role:?}: {have} bodies answered, below its MIN_CERTIFIED floor {accepted}"
                        ));
                    }
                    if seen < observed {
                        red.push(format!(
                            "{leg:?} {toolchain} {width:?} {role:?}: {seen} bodies observed, below its MIN_CERTIFIED observed floor {observed}"
                        ));
                    }
                }
                None => red.push(format!(
                    "{leg:?} {toolchain} {width:?} {role:?}: {count} bodies run and no MIN_CERTIFIED floor"
                )),
            }
        }
        eprintln!("{leg:?} measured MIN_CERTIFIED rows:");
        for line in &measured_rows {
            eprintln!("{line}");
        }
        for &(l, label, role, why) in NOT_CERTIFIABLE {
            if l == leg && !pinned.contains(&(label, role)) {
                red.push(format!(
                    "{leg:?} {label} {role:?}: pinned in NOT_CERTIFIABLE (\"{why}\"), and not a user body left unanswered for that reason: take it out"
                ));
            }
        }
        for &(l, toolchain, width, role, accepted, _) in MIN_CERTIFIED {
            if l == leg && !rows.contains_key(&(toolchain, width, role)) {
                red.push(format!(
                    "{leg:?} {toolchain} {width:?} {role:?}: no body run, below its MIN_CERTIFIED floor {accepted}"
                ));
            }
        }
        if leg == Leg::L2 {
            let pinned: BTreeSet<(&str, Width, String)> = L2_REPORT_EXITS
                .iter()
                .map(|&(c, w, exit)| (c, w, exit.to_string()))
                .collect();
            for (c, w, exit) in report_exits.difference(&pinned) {
                red.push(format!(
                    "L2 {c} {w:?}: a failure report ended `{exit}`, which L2_REPORT_EXITS does not pin for that toolchain and width"
                ));
            }
            for (c, w, exit) in pinned.difference(&report_exits) {
                red.push(format!(
                    "L2 {c} {w:?}: L2_REPORT_EXITS pins the failure report's ending `{exit}`, and no report of that toolchain and width ended so"
                ));
            }
            for t in truths {
                red.extend(lookalikes(t));
            }
        }
        assert!(red.is_empty(), "{}", findings_message(leg, red));
    }

    fn encodings_record_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("crt_helpers_encodings.recorded")
    }

    /// `CODE64<TAB>Retnq<TAB>f2`: a run's encoding as a record line.
    fn encoding_line(width: Width, encoding: &str) -> String {
        let mode = match width {
            Width::X64 => "CODE64",
            Width::X86 => "CODE32",
        };
        let mut parts = encoding.split('+');
        let code = parts.next().unwrap_or_default();
        let prefixes: Vec<&str> = parts.collect();
        let prefixes = if prefixes.is_empty() {
            "-".to_string()
        } else {
            prefixes.join(",")
        };
        format!("{mode}\t{code}\t{prefixes}")
    }

    /// Every encoding a certified run executed, over L1, L2 and the ntdll
    /// reference, is in `crt_helpers_encodings.recorded`, which remu64's
    /// differential census holds to its cases (task R22 §3.5). An encoding
    /// the record lacks is red: it has not been put before the census. A
    /// recorded one no run executes any more is named, not red: the census
    /// still checks it.
    pub(super) fn the_certificates_execute_only_recorded_encodings() {
        let mut measured: BTreeSet<String> = BTreeSet::new();
        for leg in [Leg::L1, Leg::L2] {
            let Some(all) = certificates(leg) else {
                return;
            };
            for c in all {
                if !matches!(
                    c.outcome,
                    CertificateOutcome::Certified { .. } | CertificateOutcome::Inferred { .. }
                ) {
                    continue;
                }
                for run in c.runs() {
                    for e in &run.encodings {
                        measured.insert(encoding_line(c.width, e));
                    }
                }
            }
        }
        let Some(reference) = ntdll_reference() else {
            return;
        };
        for (width, name, rva, image) in &reference {
            let role = role_of_name(name, *width).expect("filtered on a role name");
            let parsed = ParsedImage::new(image);
            let options = CrtHelperOptions::new().ignore_image_names(true);
            if let Ok(CertificateOutcome::Certified {
                effect: Effect::Observed { runs, .. },
                ..
            }) = crt_helpers::certify_at(&parsed, *rva, role.kind(), &options)
            {
                for run in &runs {
                    for e in &run.encodings {
                        measured.insert(encoding_line(*width, e));
                    }
                }
            }
        }
        eprintln!("{} encodings executed by certified runs:", measured.len());
        for line in &measured {
            eprintln!("  {line}");
        }
        let path = encodings_record_path();
        if std::env::var(BLESS).as_deref() == Ok("1") {
            let mut text = String::from(
                "# Every encoding a certified CRT helper run executed (task R22 S0b, design §3.5),\n\
                 # over L1 (System32, SysWOW64 and the kernel images), L2 (the fixtures) and the\n\
                 # ntdll reference. remu64's differential census holds each line to its cases:\n\
                 # covered in its mode, twin-covered, or named as a gap there\n\
                 # (remu64/tests/differential/census.rs, CRT_HELPER_ENCODING_GAPS).\n\
                 # Written by RDEX_CRT_HELPERS_BLESS=1 cargo test -p rdex --test crt_helpers_oracle -- --nocapture\n\
                 # mode<TAB>iced_x86::Code<TAB>prefixes (f2, f3, seg; - for none)\n",
            );
            for line in &measured {
                text.push_str(line);
                text.push('\n');
            }
            std::fs::write(&path, text).expect("writing the encodings record");
            eprintln!("wrote {}", path.display());
        }
        let text = host_files::read_to_string(&path).unwrap_or_else(|failure| {
            panic!(
                "the encodings record cannot be read ({failure}): a missing record gates nothing, so it is red; only {BLESS}=1 may start without one"
            )
        });
        let recorded: BTreeSet<String> = text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(str::to_string)
            .collect();
        let missing: Vec<&String> = measured.difference(&recorded).collect();
        for gone in recorded.difference(&measured) {
            eprintln!("recorded, no longer executed (still census-checked): {gone}");
        }
        assert!(
            missing.is_empty(),
            "{} encoding(s) executed by a certified run are not in {}, so remu64's census has not been asked about them; re-take with {BLESS}=1 and run the census:\n{}",
            missing.len(),
            path.display(),
            missing
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    // ----- L1-ref -----

    const NTDLL: [(&str, Width); 2] = [
        ("C:\\Windows\\System32\\ntdll.dll", Width::X64),
        ("C:\\Windows\\SysWOW64\\ntdll.dll", Width::X86),
    ];

    /// ntdll's role-named exports, each with ntdll scrubbed of its names
    /// (the export answers the oracle's question, never rdex's); `None`
    /// after a lenient skip.
    fn ntdll_reference() -> Option<Vec<(Width, String, u32, PeImage)>> {
        let mut out = Vec::new();
        for (path, width) in NTDLL {
            let bytes = match host_files::read(path) {
                Ok(bytes) => bytes,
                Err(failure) => {
                    skip(&failure.to_string());
                    return None;
                }
            };
            let image = PeImage::load(&bytes).unwrap_or_else(|e| panic!("{path}: {e:#}"));
            for export in rdex::read_pe_exports(&image).unwrap_or_default() {
                let rdex::PeExportTarget::Address { rva } = export.target else {
                    continue;
                };
                for name in export.name.iter().chain(export.aliases.iter()) {
                    if role_of_name(name, width).is_some() {
                        out.push((width, name.clone(), rva, scrub_names(path, &bytes)));
                    }
                }
            }
        }
        Some(out)
    }

    pub(super) fn ntdll_exports_the_pinned_reference_helpers() {
        let Some(reference) = ntdll_reference() else {
            return;
        };
        let have: BTreeSet<(Width, String)> = reference
            .into_iter()
            .map(|(w, n, rva, _)| {
                eprintln!("ntdll {w:?} exports {n} at {rva:#x}");
                (w, n)
            })
            .collect();
        let want: BTreeSet<(Width, String)> = NTDLL_REFERENCE_EXPORTS
            .iter()
            .map(|(w, n)| (*w, n.to_string()))
            .collect();
        assert_eq!(
            have, want,
            "ntdll's role-named exports are not NTDLL_REFERENCE_EXPORTS (measured left, pinned right)"
        );
    }

    pub(super) fn the_ntdll_reference_exports_certify_as_the_role_they_name() {
        let mut red = Vec::new();
        let Some(reference) = ntdll_reference() else {
            return;
        };
        assert!(!reference.is_empty(), "no ntdll reference export was read");
        for (width, name, rva, image) in &reference {
            let role = role_of_name(name, *width).expect("filtered on a role name");
            let parsed = ParsedImage::new(image);
            let options = CrtHelperOptions::new().ignore_image_names(true);
            match crt_helpers::certify_at(&parsed, *rva, role.kind(), &options) {
                Ok(CertificateOutcome::Certified { kind, effect, .. })
                    if kind == role.kind() && matches!(effect, Effect::Observed { .. }) => {}
                other => red.push(format!(
                    "L1-ref: ntdll {width:?} {name} at {rva:#x}, certified as {role:?}, answered {other:?}"
                )),
            }
        }
        assert!(
            red.is_empty(),
            "{} finding(s):\n{}",
            red.len(),
            red.join("\n")
        );
    }
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn ntdll_exports_the_pinned_reference_helpers() {
    oracle::ntdll_exports_the_pinned_reference_helpers();
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn the_ntdll_reference_exports_certify_as_the_role_they_name() {
    oracle::the_ntdll_reference_exports_certify_as_the_role_they_name();
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn l1_ground_truth_is_the_recorded_one() {
    oracle::ground_truth_is_the_recorded_one(Leg::L1);
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn l2_ground_truth_is_the_recorded_one() {
    oracle::ground_truth_is_the_recorded_one(Leg::L2);
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn l1_both_passes_answer_every_pdb_named_helper_and_no_other() {
    oracle::both_passes_answer(Leg::L1);
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn every_finding_is_counted_and_the_blind_breach_leads() {
    oracle::every_finding_is_counted_and_the_blind_breach_leads();
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn the_blind_pass_is_given_an_image_with_no_name_to_read() {
    oracle::the_blind_pass_is_given_an_image_with_no_name_to_read();
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn an_update_of_one_l1_image_alone_is_not_red() {
    oracle::an_update_of_one_image_alone_is_not_red();
}

/// Off-line (it measures time): `cargo xtask host-lock -- cargo test -p
/// rdex --release --test crt_helpers_oracle the_certificates_cost_less_than_the_function_map -- --ignored --nocapture`.
/// It stays ignored (ruling S4): the x64 images sit near the map (one run
/// on `ddd6ddea` read win32kbase_rs at 1.20 and ole32 at 1.43, the others
/// under 1), so in the gate it would be a flake. The x86 images read 0.50
/// to 0.72, medians of three runs (0.44 to 0.73 per run) on `ddd6ddea`,
/// 2026-10-23.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
#[ignore = "off-line: it measures time; run under cargo xtask host-lock"]
fn the_certificates_cost_less_than_the_function_map() {
    oracle::cost_beside_the_function_map();
}

/// Review M8: of the symbols that start at one address, the resolver
/// gives the first in the PDB's order, never the role's name for being a
/// role's.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn a_folded_address_is_named_by_the_first_symbol_not_the_role() {
    let folded = ["memcpy_folded".to_string(), "__chkstk".to_string()];
    assert_eq!(
        oracle::symbol_at(&folded).map(String::as_str),
        Some("memcpy_folded")
    );
    let role_first = ["__chkstk".to_string(), "memcpy_folded".to_string()];
    assert_eq!(
        oracle::symbol_at(&role_first).map(String::as_str),
        Some("__chkstk")
    );
    assert_eq!(oracle::symbol_at(&[]), None);
}

/// Review N4: a window-gap pin holds for its own build only. Another
/// build of the image is a note, not red; its own build is judged both
/// ways.
#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn a_window_gap_pin_judges_only_the_build_it_was_measured_on() {
    let pins = [WindowGap {
        leg: Leg::L1,
        label: "SysWOW64\\example.dll",
        key: "KEY-BEFORE",
        role: Role::AllocaProbe16,
    }];
    let seen = |key: &str| {
        std::collections::BTreeSet::from([(
            "SysWOW64\\example.dll".to_string(),
            key.to_string(),
            Role::AllocaProbe16,
        )])
    };
    // The body under its own build: the pin is used, both ways.
    assert_eq!(
        window_pin(
            &pins,
            Leg::L1,
            "SysWOW64\\example.dll",
            "KEY-BEFORE",
            Role::AllocaProbe16
        )
        .map(|(_, own)| own),
        Some(true)
    );
    let (red, notes) = window_gap_findings(&pins, Leg::L1, &seen("KEY-BEFORE"));
    assert!(red.is_empty() && notes.is_empty(), "{red:?} {notes:?}");
    // An update: another build. The pin judges nothing, and says so.
    assert_eq!(
        window_pin(
            &pins,
            Leg::L1,
            "SysWOW64\\example.dll",
            "KEY-AFTER",
            Role::AllocaProbe16
        )
        .map(|(_, own)| own),
        Some(false)
    );
    let (red, notes) = window_gap_findings(&pins, Leg::L1, &seen("KEY-AFTER"));
    assert!(red.is_empty(), "{red:?}");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("KEY-AFTER"), "{notes:?}");
    // No body of the image and role at all: the pin is stale, red.
    let (red, _) = window_gap_findings(&pins, Leg::L1, &std::collections::BTreeSet::new());
    assert_eq!(red.len(), 1, "{red:?}");
    // Another leg's pins are not this leg's.
    let (red, notes) = window_gap_findings(&pins, Leg::L2, &std::collections::BTreeSet::new());
    assert!(red.is_empty() && notes.is_empty());
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn a_missing_record_is_red_not_unmeasured() {
    oracle::a_missing_record_is_red();
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn l2_both_passes_answer_every_pdb_named_helper_and_no_other() {
    oracle::both_passes_answer(Leg::L2);
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn l1_every_pdb_named_body_certifies_as_its_role() {
    oracle::every_pdb_named_body_certifies_as_its_role(Leg::L1);
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn l2_every_pdb_named_body_certifies_and_every_lookalike_is_refused() {
    oracle::every_pdb_named_body_certifies_as_its_role(Leg::L2);
}

#[cfg(all(windows, target_arch = "x86_64", feature = "pdb-symbols"))]
#[test]
fn the_certificates_execute_only_recorded_encodings() {
    oracle::the_certificates_execute_only_recorded_encodings();
}

#[cfg(not(all(windows, target_arch = "x86_64", feature = "pdb-symbols")))]
#[test]
fn the_oracle_needs_windows_x86_64_with_pdb_symbols() {
    assert!(!host_can_run_the_oracle());
}
