//! The CRT tables (task K3c, design D2): `__xi`, `__xc`, `__xp`, `__xt`,
//! `__xd` and the TLS callbacks' `__xl`, each found by the sources that
//! agree on its bounds, never by its shape alone.
//!
//! # The three sources
//!
//! * **T3, the linker's record:** the POGO groups `.CRT$X?A` and `.CRT$X?Z`
//!   give a table's two brackets, `__x?_a` and `__x?_z`.
//! * **T1, the consumer:** a call that reaches the CRT's `_initterm` or
//!   `_initterm_e` import (from `msvcr*`, `ucrtbase` or
//!   `api-ms-win-crt-runtime-l1-1-0`), directly through the import slot or
//!   through a `jmp [slot]` stub, with two constant arguments: x64 `lea
//!   rcx`/`lea rdx`, x86 two `push imm` (each relocated, on an image with
//!   relocations). The arguments are read on the straight line since the
//!   last unconditional transfer; anything that writes an argument
//!   register without a constant clears it.
//! * **The bracket bytes:** a null word at `__x?_a` and at `__x?_z`, both in
//!   one non-executable section, a whole number of words apart.
//!
//! # The tier
//!
//! The bounds the POGO groups and the consumer state are compared first:
//!
//! * the two state different bounds: `PE0248`, every source listed, and the
//!   table is **refused**, not picked;
//! * all three agree: `Proven`; two of them (no consumer, or no POGO
//!   record, and the brackets hold): `Inferred`;
//! * the brackets fail where the POGO record and the consumer agree: still
//!   two of three, `Inferred`, with a `PE0248`; where only one source gives
//!   the bounds: refused, with a `PE0248`;
//! * `__xd` is held at `Candidate` (its consumer is `__dyn_tls_init`, a TLS
//!   callback, which only task K3d's emulation certificate can vouch for);
//! * **the bracket alone** (design T4): a run of function entries the
//!   pointer-table scan found in read-only data, framed by null words, that
//!   no source names, and whose two brackets the code names (task K3h-g;
//!   the shape alone listed thousands of vtables on a large image):
//!   `Candidate` and [`CrtTableKind::Unclassified`]. It cannot tell `__xc`
//!   from `__xp` or from any other null-terminated callback list walked
//!   from bracket to bracket.
//!
//! A kind no source reaches is a [`CrtSearch`] naming every method tried,
//! with a `PE0247`. A found table's non-null slot that is not a function
//! entry by evidence is a `PE0249`: the evidence is the function map's
//! start, a run of function entries the pointer-table scan proved, or, for
//! a table two sources agree on, the CRT's own contract (it calls every
//! non-null slot) with a target in an executable section.
//!
//! The TLS callbacks (`__xl`) are tied to the TLS directory: its array
//! starts one word past `.CRT$XLA` and ends at `.CRT$XLZ`, both null. A
//! disagreement is a `PE0256`.
//!
//! # Bounds
//!
//! The decode that finds the consumer calls reads each function of the
//! function map once, up to the next one, under
//! [`MAX_CODE_SCAN_BYTES_PER_IMAGE`]; at most [`MAX_CRT_CONSUMER_CALLS`] are
//! read; a table holds at most [`MAX_CRT_TABLE_SLOTS`] slots; the shape
//! check on a local call's two constant arguments reads at most
//! [`MAX_CRT_SHAPE_WORDS_PER_IMAGE`] words over the image. Each ceiling
//! reached is a `PE0259` naming the count and a partial map. The probe is
//! asked every 256 KiB decoded and every 1024 slots or words.
//!
//! # Arithmetic (task K3e-R1)
//!
//! Every sum over the image's values is checked: `base + rva` (an import
//! slot, a decode's first byte, the `__xd` bounds, an initializer), a
//! slot past a bracket, a relocated operand's offset. The loader holds
//! `base + SizeOfImage` inside the address space, so none overflows on an
//! image it accepted; one that would is a coded refusal, never a panic: a
//! table whose bounds do not fit is a `PE0248`, a TLS array a `PE0256`, a
//! certificate's address a `PE0250` note, and a consumer-search address a
//! `PE0244` with a partial map.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use object::pe;

use super::arbiter::Claim;
use super::certificate::{self, Role, Verdict};
use super::{
    CrtEntry, CrtSearch, CrtTable, CrtTableKind, CrtTables, CrtWrapper, CrtWrapperRole, ItemExtent,
    ItemKind, PartialReason,
};
use crate::cancel::{Cancelled, Checkpoint, PER_DECODED_KIB, PER_ITEM, Stride};
use crate::diagnostics::{
    CRT_ENTRY_NOT_FUNCTION, CRT_TABLE_BOUNDS_DISAGREE, CRT_TABLE_NOT_FOUND,
    CRT_WRAPPER_UNCERTIFIED, DATA_MAP_CEILING, DATA_MAP_SOURCE_REFUSED, Refusal,
    TLS_CALLBACKS_DISAGREE,
};
use crate::evidence::{ProofStep, Tier};
use crate::function_map::FunctionMap;
use crate::limits::{
    MAX_CODE_SCAN_BYTES_PER_IMAGE, MAX_CRT_CERTIFICATES, MAX_CRT_CONSUMER_CALLS,
    MAX_CRT_SHAPE_WORDS_PER_IMAGE, MAX_CRT_TABLE_SLOTS, MAX_INITIALIZER_BYTES,
};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport};
use crate::pointer_tables::{PtrTable, TableShape};
use crate::sandbox::Sandbox;

/// The PE0249 findings one table lists slot by slot; the rest are counted.
const LISTED: usize = 8;

/// What the CRT search found.
#[derive(Default)]
pub(super) struct Found {
    pub(super) tables: CrtTables,
    pub(super) claims: Vec<Claim>,
    pub(super) diagnostics: Vec<Refusal>,
    pub(super) partial: Vec<PartialReason>,
    /// The calls that hand the CRT's `_register_onexit_function` import a
    /// constant table (task K3g): where a module-local onexit table lives.
    pub(super) onexit: Vec<OnexitCall>,
}

/// A call (or tail jump) that reaches the CRT's `_register_onexit_function`
/// import with a constant first argument inside the image (task K3g): the
/// module-local onexit table it registers in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OnexitCall {
    /// The calling instruction's VA.
    pub(crate) site: u64,
    /// The table's RVA.
    pub(crate) table: u32,
    /// The import address table slot's RVA the call goes through.
    pub(crate) slot: u32,
}

/// The CRT import whose first argument locates a module-local onexit table.
const REGISTER_ONEXIT: &str = "_register_onexit_function";

/// What the search reads.
pub(super) struct Inputs<'a> {
    pub(super) image: &'a PeImage,
    pub(super) functions: &'a FunctionMap,
    /// The image's imports, or `None` when the import directory refused.
    pub(super) imports: Option<&'a [PeImport]>,
    /// The valid POGO groups, `(rva, size, name)`.
    pub(super) groups: &'a [(u32, u32, String)],
    /// Whether the image carries a POGO record at all.
    pub(super) pogo: bool,
    pub(super) tables: &'a [PtrTable],
    pub(super) width: u32,
    /// The relocation table's `HIGHLOW` sites, sorted, for an x86 image
    /// (empty otherwise): read once by `sources::relocation_sites`.
    pub(super) relocated: &'a [u32],
    /// Whether emulation certificates may run (task K3d).
    pub(super) certificates: bool,
    /// The RVAs the code names at all, accessed or taken, ascending (task
    /// K3h-g): a table found by its bracket shape alone is one only where
    /// the code names both its brackets.
    pub(super) named: &'a [u32],
}

/// One consumer call with constant arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Call {
    /// The import's name, or (for a certified local function) the role it
    /// was certified as.
    pub(super) import: &'static str,
    pub(super) site: u64,
    pub(super) first: u32,
    pub(super) last: u32,
    /// The certified local function the call reaches, with the
    /// instructions its certificate took; `None` for an import call.
    pub(super) certified: Option<(u64, u64)>,
}

impl Call {
    /// The proof the call gives a table: the import it reaches, or the
    /// certificate of the local function it reaches.
    fn proof(&self) -> ProofStep {
        match self.certified {
            None => ProofStep::CrtConsumer {
                import: self.import.to_string(),
                site: self.site,
                first: self.first,
                last: self.last,
            },
            Some((function, steps)) => ProofStep::CrtEmulationCertificate {
                function,
                role: self.import.to_string(),
                site: Some(self.site),
                table: Some((self.first, self.last)),
                steps,
            },
        }
    }

    /// The call in a sentence.
    fn describe(&self) -> String {
        match self.certified {
            None => format!(
                "`{}` at {:#x} with {:#x}..{:#x}",
                self.import, self.site, self.first, self.last
            ),
            Some((function, _)) => format!(
                "the function at {function:#x}, certified as `{}`, at {:#x} with {:#x}..{:#x}",
                self.import, self.site, self.first, self.last
            ),
        }
    }
}

/// A direct call of a local function with two constant arguments that
/// frame a null-bracketed run of code pointers: a candidate for the
/// `_initterm` certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalCall {
    target: u64,
    site: u64,
    first: u32,
    last: u32,
}

/// The table kinds `_initterm` and `_initterm_e` walk, with their letters.
const KINDS: [(CrtTableKind, char); 5] = [
    (CrtTableKind::CInit, 'I'),
    (CrtTableKind::CxxInit, 'C'),
    (CrtTableKind::PreTerminators, 'P'),
    (CrtTableKind::Terminators, 'T'),
    (CrtTableKind::TlsDynamicInit, 'D'),
];

/// `base + rva` as a VA of `image`, or `None` past the top of the address
/// space (task K3e-R1: checked, never wrapped).
pub(super) fn va_of(image: &PeImage, rva: u32) -> Option<u64> {
    image.base().checked_add(u64::from(rva))
}

/// A `PE0244` for an address of the consumer search that does not fit
/// above the image's base (task K3e-R1), and the partial map it leaves.
fn unaddressable(found: &mut Found, what: String) {
    found.diagnostics.push(Refusal::degraded(
        "CRT consumer search",
        format!(
            "the CRT table search does not read {what}: its address lies past the top of the address space above the base, and the search goes on without it"
        ),
        DATA_MAP_SOURCE_REFUSED,
    ));
    found.partial.push(PartialReason::SourceRefused {
        source: "CRT consumer search",
    });
}

/// `va` as an RVA of `image`, when it lies inside it.
fn rva_in(image: &PeImage, va: u64) -> Option<u32> {
    let rva = va.checked_sub(image.base())?;
    (rva < image.size_of_image())
        .then(|| u32::try_from(rva).ok())
        .flatten()
}

/// Whether `library` is a CRT DLL whose `_initterm` T1 trusts.
pub(super) fn is_crt_library(library: &str) -> bool {
    let lower = library.to_ascii_lowercase();
    let stem = lower.strip_suffix(".dll").unwrap_or(&lower);
    stem.starts_with("msvcr") || stem == "ucrtbase" || stem == "api-ms-win-crt-runtime-l1-1-0"
}

/// Every source's tables for the image.
pub(super) fn find(inputs: &Inputs<'_>, checkpoint: &Checkpoint<'_>) -> Result<Found, Cancelled> {
    let mut found = Found::default();
    let (mut calls, mut consumer_note, local) = consumer_calls(inputs, &mut found, checkpoint)?;
    let mut certifier = Certifier::new(inputs);
    if inputs.certificates {
        // Task K3d: a local function the calls pass a table to, certified
        // as `_initterm` or `_initterm_e`, makes them consumer calls.
        let certified = certifier.local_consumers(&mut found, &local, checkpoint)?;
        if !local.is_empty() {
            consumer_note.push_str(&format!(
                "; {} call(s) of a local function with a table's constant bounds, {} of them to a function certified by emulation",
                local.len(),
                certified.len()
            ));
        }
        calls.extend(certified);
    }
    let evidence = FunctionEvidence::of(inputs);
    let width = inputs.width;

    // Each consumer call's kind: the POGO letter whose brackets it names,
    // else its import's (`_initterm_e` walks `__xi`; a lone `_initterm`
    // pair walks `__xc`), else unclassified.
    let pogo_bounds = |letter: char| -> Option<(u32, u32)> {
        let group = |suffix: char| {
            let name = format!(".CRT$X{letter}{suffix}");
            inputs
                .groups
                .iter()
                .find(|(_, _, n)| *n == name)
                .map(|(rva, _, _)| *rva)
        };
        Some((group('A')?, group('Z')?))
    };
    //
    // A certified local function is the CRT's by its behaviour alone, and
    // an image's own walker of its own callback table behaves the same: on
    // an image with a POGO record, a certified call whose bounds no `.CRT$`
    // group names is unclassified, so it can neither take a kind's name nor
    // make the linker's bounds for that kind look disputed (task K3d).
    let guessable = |call: &Call| call.certified.is_none() || !inputs.pogo;
    let distinct_initterm: BTreeSet<(u32, u32)> = calls
        .iter()
        .filter(|c| c.import == "_initterm" && guessable(c))
        .map(|c| (c.first, c.last))
        .filter(|b| !KINDS.iter().any(|(_, l)| pogo_bounds(*l) == Some(*b)))
        .collect();
    let mut by_kind: BTreeMap<CrtTableKindKey, Vec<&Call>> = BTreeMap::new();
    for call in &calls {
        let bounds = (call.first, call.last);
        let kind = KINDS
            .iter()
            .find(|(_, l)| pogo_bounds(*l) == Some(bounds))
            .map(|(k, _)| *k)
            .unwrap_or(match call.import {
                _ if !guessable(call) => CrtTableKind::Unclassified,
                "_initterm_e" => CrtTableKind::CInit,
                _ if distinct_initterm.len() == 1 => CrtTableKind::CxxInit,
                _ => CrtTableKind::Unclassified,
            });
        by_kind.entry(CrtTableKindKey(kind)).or_default().push(call);
    }

    for (kind, letter) in KINDS {
        checkpoint.check()?;
        let pogo = pogo_bounds(letter);
        let consumers = by_kind.remove(&CrtTableKindKey(kind)).unwrap_or_default();
        let named: BTreeSet<(u32, u32)> = consumers.iter().map(|c| (c.first, c.last)).collect();
        let mut bounds: BTreeSet<(u32, u32)> = named.clone();
        bounds.extend(pogo);
        let pogo_why = || match pogo {
            Some((a, z)) => format!(
                "the POGO groups `.CRT$X{letter}A` and `.CRT$X{letter}Z` state {a:#x}..{z:#x}"
            ),
            None if inputs.pogo => {
                format!("the POGO record names no valid `.CRT$X{letter}A` and `.CRT$X{letter}Z`")
            }
            None => "the image carries no POGO record".to_string(),
        };
        let consumer_why = || {
            if named.is_empty() {
                format!("no consumer call names the table ({consumer_note})")
            } else {
                let listed: Vec<String> = consumers.iter().map(|c| c.describe()).collect();
                format!("the consumer calls {}", listed.join(" and "))
            }
        };
        let (a, z) = match bounds.len() {
            0 => {
                let reasons = vec![
                    pogo_why(),
                    consumer_why(),
                    "the bracket bytes: no source gave bounds to check".to_string(),
                ];
                not_found(&mut found, kind, reasons);
                continue;
            }
            1 => bounds.into_iter().next().expect("one pair"),
            _ => {
                let reasons = vec![
                    pogo_why(),
                    consumer_why(),
                    "the sources state different bounds: the table is refused, not picked"
                        .to_string(),
                ];
                disagree(&mut found, kind, reasons);
                continue;
            }
        };
        let bracket = bracket(inputs.image, a, z, width);
        let stated = usize::from(pogo.is_some()) + usize::from(!named.is_empty());
        if let Err(why) = &bracket {
            let reasons = vec![
                pogo_why(),
                consumer_why(),
                format!("the bracket bytes: {why}"),
            ];
            if stated < 2 {
                disagree(&mut found, kind, reasons);
                continue;
            }
            // The POGO record and the consumer agree: two of three, and the
            // finding names the third.
            found.diagnostics.push(Refusal::degraded(
                format!("CRT table __x{}", letter.to_ascii_lowercase()),
                format!(
                    "the sources disagree on the bounds of the CRT table __x{}: {}; two of the three agree, so the table is Inferred, not Proven",
                    letter.to_ascii_lowercase(),
                    reasons.join("; ")
                ),
                CRT_TABLE_BOUNDS_DISAGREE,
            ));
        }
        let mut agreeing = stated + usize::from(bracket.is_ok());
        // `__xd`'s consumer is a TLS callback that takes no table argument:
        // only an emulation certificate (task K3d) can vouch for it, by
        // running the callbacks with the table's slots holding sentinels.
        let mut xd_certificate = None;
        if kind == CrtTableKind::TlsDynamicInit && inputs.certificates && bracket.is_ok() {
            xd_certificate = certifier.dyn_tls_init(&mut found, (a, z), checkpoint)?;
            agreeing += usize::from(xd_certificate.is_some());
        }
        let mut tier = if agreeing >= 3 {
            Tier::Proven
        } else {
            Tier::Inferred
        };
        if kind == CrtTableKind::TlsDynamicInit && xd_certificate.is_none() {
            tier = Tier::Candidate;
        }
        let mut proofs = Vec::new();
        if let Some((a, z)) = pogo {
            for (suffix, rva) in [('A', a), ('Z', z)] {
                let name = format!(".CRT$X{letter}{suffix}");
                let size = inputs
                    .groups
                    .iter()
                    .find(|(_, _, n)| *n == name)
                    .map_or(0, |(_, s, _)| *s);
                proofs.push(ProofStep::PogoGroup { name, rva, size });
            }
        }
        for call in &consumers {
            proofs.push(call.proof());
        }
        if bracket.is_ok() {
            proofs.push(ProofStep::CrtBracket { start: a, end: z });
        }
        if let Some((function, steps)) = xd_certificate {
            proofs.push(ProofStep::CrtEmulationCertificate {
                function,
                role: Role::DynTlsInit.name().to_string(),
                site: None,
                table: Some((a, z)),
                steps,
            });
        }
        table(
            &mut found,
            inputs,
            &evidence,
            kind,
            (a, z),
            tier,
            proofs,
            checkpoint,
        )?;
    }

    // What no kind took: a consumer call whose table is unclassified.
    for (kind, consumers) in by_kind {
        for call in consumers {
            let (a, z) = (call.first, call.last);
            if found
                .tables
                .found
                .iter()
                .any(|t| t.start == a && t.end == z)
            {
                continue;
            }
            let proofs = vec![call.proof()];
            match bracket(inputs.image, a, z, width) {
                Ok(()) => {
                    let mut proofs = proofs;
                    proofs.push(ProofStep::CrtBracket { start: a, end: z });
                    table(
                        &mut found,
                        inputs,
                        &evidence,
                        kind.0,
                        (a, z),
                        Tier::Inferred,
                        proofs,
                        checkpoint,
                    )?;
                }
                Err(why) => disagree(
                    &mut found,
                    kind.0,
                    vec![
                        match call.certified {
                            None => format!(
                                "the consumer call `{}` at {:#x} states {a:#x}..{z:#x}",
                                call.import, call.site
                            ),
                            Some(_) => format!(
                                "the consumer call {} states {a:#x}..{z:#x}",
                                call.describe()
                            ),
                        },
                        format!("the bracket bytes: {why}"),
                    ],
                ),
            }
        }
    }

    if inputs.certificates {
        certifier.atexit(&mut found, checkpoint)?;
    }
    certifier.finish(&mut found);

    bracket_shapes(&mut found, inputs, checkpoint)?;
    tls(&mut found, inputs);
    Ok(found)
}

/// `CrtTableKind` ordered, for the map of calls by kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CrtTableKindKey(CrtTableKind);

impl CrtTableKindKey {
    fn order(self) -> u8 {
        match self.0 {
            CrtTableKind::CInit => 0,
            CrtTableKind::CxxInit => 1,
            CrtTableKind::PreTerminators => 2,
            CrtTableKind::Terminators => 3,
            CrtTableKind::TlsCallbacks => 4,
            CrtTableKind::TlsDynamicInit => 5,
            CrtTableKind::Unclassified => 6,
        }
    }
}

impl PartialOrd for CrtTableKindKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CrtTableKindKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.order().cmp(&other.order())
    }
}

/// The table's name in a message: `__xc`, or `the unclassified table`.
fn label(kind: CrtTableKind) -> String {
    match kind.letter() {
        Some(letter) => format!("__x{letter}"),
        None => "an unclassified CRT table".to_string(),
    }
}

/// A kind searched for and not found: a `CrtSearch` and a `PE0247`.
fn not_found(found: &mut Found, kind: CrtTableKind, reasons: Vec<String>) {
    found.diagnostics.push(Refusal::note(
        format!("CRT table {}", label(kind)),
        format!(
            "the CRT table {} was searched for and not found: {}",
            label(kind),
            reasons.join("; ")
        ),
        CRT_TABLE_NOT_FOUND,
    ));
    found.tables.not_found.push(CrtSearch { kind, reasons });
}

/// A table the sources disagree on: a `CrtSearch` and a `PE0248`, never a
/// pick.
fn disagree(found: &mut Found, kind: CrtTableKind, reasons: Vec<String>) {
    found.diagnostics.push(Refusal::degraded(
        format!("CRT table {}", label(kind)),
        format!(
            "the sources disagree on the bounds of the CRT table {}: {}; the table is refused, and no source is picked",
            label(kind),
            reasons.join("; ")
        ),
        CRT_TABLE_BOUNDS_DISAGREE,
    ));
    found.tables.not_found.push(CrtSearch { kind, reasons });
}

/// Whether `[a, z]` is bracketed: null words at both, in one
/// non-executable section, `z - a` a whole number of words.
fn bracket(image: &PeImage, a: u32, z: u32, width: u32) -> Result<(), String> {
    if z < a || !(z - a).is_multiple_of(width) {
        return Err(format!(
            "{a:#x}..{z:#x} is not a whole number of {width}-byte words"
        ));
    }
    let end = u64::from(z) + u64::from(width);
    let Some(section) = image
        .sections()
        .iter()
        .find(|s| a >= s.rva && end <= u64::from(s.end_rva()))
    else {
        return Err(format!("{a:#x}..{z:#x} does not lie inside one section"));
    };
    if section.characteristics & (pe::IMAGE_SCN_MEM_EXECUTE.0 | pe::IMAGE_SCN_CNT_CODE.0) != 0 {
        return Err(format!(
            "{a:#x}..{z:#x} lies in the executable section `{}`",
            section.name
        ));
    }
    for at in [a, z] {
        match word(image, at, width) {
            Some(0) => {}
            Some(value) => {
                return Err(format!(
                    "the word at {at:#x} is {value:#x}, not a null bracket"
                ));
            }
            None => return Err(format!("the word at {at:#x} is not in the image")),
        }
    }
    Ok(())
}

/// The pointer-sized word at `rva`.
fn word(image: &PeImage, rva: u32, width: u32) -> Option<u64> {
    if width == 8 {
        crate::work_meter::image(image).read_u64(rva as usize)
    } else {
        crate::work_meter::image(image)
            .read_u32(rva as usize)
            .map(u64::from)
    }
}

/// What makes a slot's target a function entry by evidence: a function the
/// map starts there, or a slot of a run the pointer-table scan proved a
/// run of function entries.
pub(super) struct FunctionEvidence {
    slices: HashSet<u64>,
}

impl FunctionEvidence {
    pub(super) fn of(inputs: &Inputs<'_>) -> FunctionEvidence {
        let slices = inputs
            .tables
            .iter()
            .filter(|t| matches!(t.shape, TableShape::FnSlice { .. }))
            .flat_map(|t| t.slots.iter().copied())
            .collect();
        FunctionEvidence { slices }
    }

    fn holds(&self, inputs: &Inputs<'_>, va: u64) -> bool {
        self.slices.contains(&va)
            || rva_in(inputs.image, va)
                .is_some_and(|rva| inputs.functions.function_starting_at(rva).is_some())
    }
}

/// Record the table `kind` at `[a, z]`: its entries, a `PE0249` for the
/// slots that are not function entries, and its claim.
#[allow(clippy::too_many_arguments)]
pub(super) fn table(
    found: &mut Found,
    inputs: &Inputs<'_>,
    evidence: &FunctionEvidence,
    kind: CrtTableKind,
    (a, z): (u32, u32),
    tier: Tier,
    proofs: Vec<ProofStep>,
    checkpoint: &Checkpoint<'_>,
) -> Result<(), Cancelled> {
    let width = inputs.width;
    // The first slot past `__x?_a`, and the end past `__x?_z`: both must be
    // RVAs (task K3e-R1).
    let (Some(first), Some(end)) = (a.checked_add(width), z.checked_add(width)) else {
        disagree(
            found,
            kind,
            vec![format!(
                "the bounds {a:#x}..{z:#x} and their {width}-byte brackets do not fit in a 32-bit RVA: the table is refused"
            )],
        );
        return Ok(());
    };
    let slots = (z.saturating_sub(a) / width).saturating_sub(1);
    if slots > MAX_CRT_TABLE_SLOTS {
        found.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the data map reads at most {MAX_CRT_TABLE_SLOTS} slots of a CRT table (MAX_CRT_TABLE_SLOTS), and the table {} at {a:#x}..{z:#x} holds {slots}: it is refused, not read in part",
                label(kind)
            ),
            DATA_MAP_CEILING,
        ));
        found.partial.push(PartialReason::Ceiling {
            limit: "MAX_CRT_TABLE_SLOTS",
            cap: u64::from(MAX_CRT_TABLE_SLOTS),
            reached: u64::from(slots),
        });
        found.tables.not_found.push(CrtSearch {
            kind,
            reasons: vec![format!("{slots} slots, past MAX_CRT_TABLE_SLOTS")],
        });
        return Ok(());
    }
    // How many independent sources say the CRT walks this table (the
    // shape scan's run is no source of that).
    let sources = [
        proofs
            .iter()
            .any(|p| matches!(p, ProofStep::PogoGroup { .. })),
        proofs.iter().any(|p| {
            matches!(
                p,
                ProofStep::CrtConsumer { .. } | ProofStep::CrtEmulationCertificate { .. }
            )
        }),
        proofs
            .iter()
            .any(|p| matches!(p, ProofStep::CrtBracket { .. })),
    ]
    .into_iter()
    .filter(|s| *s)
    .count();
    let mut stride = checkpoint.stride(PER_ITEM);
    let mut entries = Vec::new();
    let mut strays = Vec::new();
    let mut slot = first;
    while slot < z {
        if stride.tick() {
            return Err(Cancelled);
        }
        let value = word(inputs.image, slot, width).unwrap_or(0);
        let target = if value == 0 {
            None
        } else {
            // A table two sources agree on is one the CRT calls slot by
            // slot: its contract makes a slot into code an entry. The
            // bracket alone vouches for no call, so it needs the map's or
            // the scan's own evidence.
            let called = sources >= 2
                && rva_in(inputs.image, value).is_some_and(|rva| inputs.image.is_code_rva(rva));
            if !called && !evidence.holds(inputs, value) {
                strays.push((slot, value));
            }
            rva_in(inputs.image, value)
        };
        entries.push(CrtEntry {
            slot,
            target,
            constructs: Vec::new(),
            registers: Vec::new(),
        });
        // `slot < z` and `z + width` fits, so this does; checked all the same.
        let Some(next) = slot.checked_add(width) else {
            break;
        };
        slot = next;
    }
    if !strays.is_empty() {
        let listed: Vec<String> = strays
            .iter()
            .take(LISTED)
            .map(|(slot, value)| format!("{slot:#x} holds {value:#x}"))
            .collect();
        let more = strays.len().saturating_sub(LISTED);
        let more = if more == 0 {
            String::new()
        } else {
            format!(" and {more} more")
        };
        found.diagnostics.push(Refusal::degraded(
            format!("CRT table {} at {a:#x}", label(kind)),
            format!(
                "{} slot(s) of the CRT table {} are not function entries by evidence ({}{more}): the entries are kept, unconstructed",
                strays.len(),
                label(kind),
                listed.join(", ")
            ),
            CRT_ENTRY_NOT_FUNCTION,
        ));
    }
    found.claims.push(Claim {
        start: a,
        end,
        extent: ItemExtent::Stated,
        kind: ItemKind::CrtTable(kind),
        name: None,
        tier: tier.clone(),
        proofs: proofs.clone(),
    });
    found.tables.found.push(CrtTable {
        kind,
        start: a,
        end: z,
        entries,
        tier,
        proofs,
    });
    Ok(())
}

/// Whether the code names both `a` and `z` (`named` ascending): how a
/// table's walker takes its bounds, `_initterm(a, z)` or a loop from one
/// bracket to the other.
fn named_by_code(named: &[u32], a: u32, z: u32) -> bool {
    named.binary_search(&a).is_ok() && named.binary_search(&z).is_ok()
}

/// Design T4: a run of function entries the scan found in read-only data,
/// framed by null words, that no found table or `.CRT$` group holds, and
/// whose two brackets the code names — a `Candidate` table of no kind.
///
/// **The code naming both brackets** (task K3h-g) is the measured
/// criterion: the bracket shape alone listed 6,409 candidate tables on a
/// 127 MiB embedded-browser DLL and 245 on `mshtml.dll`, none of which
/// became an item (each was a vtable or another function slice that a null
/// word happens to precede and follow; the code names 6,189 of the browser
/// DLL's at their first slot, as a vptr store does). The code names both
/// brackets of 29 of them there, of none on `mshtml.dll`, and of none of
/// the class witness's two (its decoy callback list is walked from its
/// first slot, so it is no candidate now).
fn bracket_shapes(
    found: &mut Found,
    inputs: &Inputs<'_>,
    checkpoint: &Checkpoint<'_>,
) -> Result<(), Cancelled> {
    let width = inputs.width;
    let evidence = FunctionEvidence::of(inputs);
    let crt_groups: Vec<(u32, u32)> = inputs
        .groups
        .iter()
        .filter(|(_, _, n)| n.starts_with(".CRT$"))
        .map(|(rva, size, _)| (*rva, rva.saturating_add(*size)))
        .collect();
    for run in inputs.tables {
        checkpoint.check()?;
        if run.writable || !matches!(&run.shape, TableShape::FnSlice { origin: None, .. }) {
            continue;
        }
        let Some(start) = rva_in(inputs.image, run.va) else {
            continue;
        };
        let Some(len) = u32::try_from(run.slots.len())
            .ok()
            .and_then(|n| n.checked_mul(width))
        else {
            continue;
        };
        let (Some(a), Some(z)) = (start.checked_sub(width), start.checked_add(len)) else {
            continue;
        };
        let held = |x: u32| {
            found
                .tables
                .found
                .iter()
                .any(|t| t.start <= x && x <= t.end)
                || crt_groups.iter().any(|(s, e)| *s <= x && x < *e)
        };
        if held(a)
            || held(z)
            || !named_by_code(inputs.named, a, z)
            || bracket(inputs.image, a, z, width).is_err()
        {
            continue;
        }
        let proofs = vec![
            ProofStep::CrtBracket { start: a, end: z },
            ProofStep::PointerTableScan { va: run.va },
        ];
        table(
            found,
            inputs,
            &evidence,
            CrtTableKind::Unclassified,
            (a, z),
            Tier::Candidate,
            proofs,
            checkpoint,
        )?;
    }
    Ok(())
}

/// The `__xl` table: the TLS directory's callback array starts one word
/// past the `.CRT$XLA` group, which is one word long, and ends at the null
/// word the `.CRT$XLZ` group holds; both brackets are null. The linker's
/// record and the loader's directory agree, so the bounds are proven.
fn tls(found: &mut Found, inputs: &Inputs<'_>) {
    let image = inputs.image;
    let width = inputs.width;
    let why_not = |found: &mut Found, why: String| {
        not_found(found, CrtTableKind::TlsCallbacks, vec![why]);
    };
    let tls = match image.tls_directory() {
        Ok(Some(tls)) => tls,
        Ok(None) => return why_not(found, "the image has no TLS directory".to_string()),
        Err(error) => return why_not(found, format!("the TLS directory was refused: {error:#}")),
    };
    if tls.callbacks_address == 0 {
        return why_not(
            found,
            "the TLS directory names no callback array".to_string(),
        );
    }
    let Some(array) = rva_in(image, tls.callbacks_address) else {
        return why_not(
            found,
            "the TLS callback array lies outside the image".to_string(),
        );
    };
    let group = |name: &str| inputs.groups.iter().find(|(_, _, n)| n == name);
    let (Some((a, a_size, _)), Some((z, z_size, _))) = (group(".CRT$XLA"), group(".CRT$XLZ"))
    else {
        return why_not(
            found,
            if inputs.pogo {
                "no valid POGO group `.CRT$XLA` and `.CRT$XLZ`: the brackets are not recorded"
                    .to_string()
            } else {
                "the image carries no POGO record: the brackets are not recorded".to_string()
            },
        );
    };
    let terminator = u32::try_from(tls.callbacks.len())
        .ok()
        .and_then(|n| n.checked_mul(width))
        .and_then(|len| array.checked_add(len));
    let disagreement = if *a_size != width
        || a.checked_add(width) != Some(array)
        || Some(*z) != terminator
        || *z_size != width
    {
        Some(format!(
            "the POGO brackets `.CRT$XLA` at {a:#x} ({a_size:#x} bytes) and `.CRT$XLZ` at {z:#x} ({z_size:#x} bytes) do not bracket the TLS directory's array at {array:#x} of {} callbacks",
            tls.callbacks.len()
        ))
    } else {
        bracket(image, *a, *z, width)
            .err()
            .map(|why| format!("the `__xl` brackets do not hold: {why}"))
    };
    if let Some(why) = disagreement {
        found.diagnostics.push(Refusal::degraded(
            "TLS callbacks",
            format!("{why}: the `__xl` table is not found, and the TLS directory's own array stays the TLS callbacks"),
            TLS_CALLBACKS_DISAGREE,
        ));
        found.tables.not_found.push(CrtSearch {
            kind: CrtTableKind::TlsCallbacks,
            reasons: vec![why],
        });
        return;
    }
    // Each slot, and the end past `__xl_z`, as checked RVAs (task K3e-R1):
    // the array's terminator was checked above, so these fit.
    let entries: Option<Vec<CrtEntry>> = tls
        .callbacks
        .iter()
        .zip(0u32..)
        .map(|(&target, i)| {
            Some(CrtEntry {
                slot: i.checked_mul(width).and_then(|o| array.checked_add(o))?,
                target: rva_in(image, target),
                constructs: Vec::new(),
                registers: Vec::new(),
            })
        })
        .collect();
    let (Some(entries), Some(end)) = (entries, z.checked_add(width)) else {
        let why = format!(
            "the TLS callback array at {array:#x} or the `__xl` bracket at {z:#x} does not fit in a 32-bit RVA"
        );
        found.diagnostics.push(Refusal::degraded(
            "TLS callbacks",
            format!("{why}: the `__xl` table is not found, and the TLS directory's own array stays the TLS callbacks"),
            TLS_CALLBACKS_DISAGREE,
        ));
        found.tables.not_found.push(CrtSearch {
            kind: CrtTableKind::TlsCallbacks,
            reasons: vec![why],
        });
        return;
    };
    let proofs = vec![
        ProofStep::PogoGroup {
            name: ".CRT$XLA".to_string(),
            rva: *a,
            size: *a_size,
        },
        ProofStep::PogoGroup {
            name: ".CRT$XLZ".to_string(),
            rva: *z,
            size: *z_size,
        },
        ProofStep::HeaderStated {
            directory: u8::try_from(pe::IMAGE_DIRECTORY_ENTRY_TLS).unwrap_or(u8::MAX),
            field: "AddressOfCallBacks".to_string(),
        },
        ProofStep::CrtBracket { start: *a, end: *z },
    ];
    found.claims.push(Claim {
        start: *a,
        end,
        extent: ItemExtent::Stated,
        kind: ItemKind::CrtTable(CrtTableKind::TlsCallbacks),
        name: None,
        tier: Tier::Proven,
        proofs: proofs.clone(),
    });
    found.tables.found.push(CrtTable {
        kind: CrtTableKind::TlsCallbacks,
        start: *a,
        end: *z,
        entries,
        tier: Tier::Proven,
        proofs,
    });
}

// ===========================================================================
// T1: the consumer calls
// ===========================================================================

/// The general-purpose register index of `register`'s full register.
pub(super) fn gpr(register: Register) -> Option<usize> {
    let full = register.full_register();
    let index = (full as u32).checked_sub(Register::RAX as u32)? as usize;
    (index < 16).then_some(index)
}

const RCX: usize = 1;
const RDX: usize = 2;
const RSP: usize = 4;

/// The straight-line state the argument reader keeps: each register's
/// constant, and the words pushed since the stack was last known.
#[derive(Default)]
struct Args {
    regs: [Option<u64>; 16],
    pushed: Vec<Option<u64>>,
}

impl Args {
    fn reset(&mut self) {
        *self = Args::default();
    }
}

/// Mnemonics that write registers they do not name as their destination:
/// the reader forgets everything when it meets one.
pub(super) fn writes_implicitly(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Xchg
            | Mnemonic::Cmpxchg
            | Mnemonic::Xadd
            | Mnemonic::Mul
            | Mnemonic::Div
            | Mnemonic::Idiv
            | Mnemonic::Cpuid
            | Mnemonic::Rdtsc
            | Mnemonic::Rdtscp
            | Mnemonic::Cwd
            | Mnemonic::Cdq
            | Mnemonic::Cqo
            | Mnemonic::Lodsb
            | Mnemonic::Lodsw
            | Mnemonic::Lodsd
            | Mnemonic::Lodsq
            | Mnemonic::Movsb
            | Mnemonic::Movsw
            | Mnemonic::Movsd
            | Mnemonic::Movsq
            | Mnemonic::Stosb
            | Mnemonic::Stosw
            | Mnemonic::Stosd
            | Mnemonic::Stosq
            | Mnemonic::Syscall
            | Mnemonic::Sysenter
            | Mnemonic::Pushad
            | Mnemonic::Popad
            | Mnemonic::Enter
            | Mnemonic::Leave
    )
}

/// The address an instruction's memory operand names, when it is fixed: a
/// RIP-relative operand, or an absolute one with no base and no index.
pub(super) fn fixed_address(instruction: &Instruction) -> Option<u64> {
    if instruction.is_ip_rel_memory_operand() {
        return Some(instruction.ip_rel_memory_address());
    }
    (instruction.memory_base() == Register::None && instruction.memory_index() == Register::None)
        .then(|| instruction.memory_displacement64())
}

/// Every call that reaches a consumer import with constant arguments, a
/// sentence on what was searched, and (when certificates may run) every
/// direct call of a local function whose two constant arguments frame a
/// null-bracketed run of code pointers.
fn consumer_calls(
    inputs: &Inputs<'_>,
    found: &mut Found,
    checkpoint: &Checkpoint<'_>,
) -> Result<(Vec<Call>, String, Vec<LocalCall>), Cancelled> {
    let image = inputs.image;
    let refused = "the import directory was refused";
    let imports = match inputs.imports {
        Some(imports) => imports,
        None if inputs.certificates => &[],
        None => return Ok((Vec::new(), refused.to_string(), Vec::new())),
    };
    // The consumer imports' slots, as VAs; and (task K3g) the
    // `_register_onexit_function` slots, whose calls locate an onexit table.
    let mut slots: HashMap<u64, &'static str> = HashMap::new();
    let mut onexit_slots: HashMap<u64, u32> = HashMap::new();
    for import in imports {
        let ImportName::Named(name) = &import.name else {
            continue;
        };
        if name == REGISTER_ONEXIT && is_crt_library(&import.library) {
            match va_of(image, import.iat_rva) {
                Some(slot) => {
                    onexit_slots.insert(slot, import.iat_rva);
                }
                None => unaddressable(
                    found,
                    format!(
                        "the `{REGISTER_ONEXIT}` import slot at RVA {:#x}",
                        import.iat_rva
                    ),
                ),
            }
            continue;
        }
        let which = match name.as_str() {
            "_initterm" => "_initterm",
            "_initterm_e" => "_initterm_e",
            _ => continue,
        };
        if is_crt_library(&import.library) {
            match va_of(image, import.iat_rva) {
                Some(slot) => {
                    slots.insert(slot, which);
                }
                None => unaddressable(
                    found,
                    format!("the `{which}` import slot at RVA {:#x}", import.iat_rva),
                ),
            }
        }
    }
    let no_import = if inputs.imports.is_none() {
        refused.to_string()
    } else {
        "the image imports neither `_initterm` nor `_initterm_e` from a CRT library (msvcr*, ucrtbase, api-ms-win-crt-runtime-l1-1-0)".to_string()
    };
    if slots.is_empty() && onexit_slots.is_empty() && !inputs.certificates {
        return Ok((Vec::new(), no_import, Vec::new()));
    }
    let is_64 = image.is_64_bit();
    let bitness = if is_64 { 64 } else { 32 };
    // The HIGHLOW sites of the relocation table as the file states them,
    // sorted: the data map's one reader of the table (`relocation_sites`)
    // gives them, for an x86 image that has them.
    let relocated: &[u32] = inputs.relocated;
    let needs_relocation = image.is_relocatable() && !is_64;
    // A direct call's target, resolved once: the import slot it reaches
    // through a `jmp [slot]` stub, if any (a consumer's, or task K3g's
    // `_register_onexit_function`'s).
    let mut stubs: HashMap<u64, Option<u64>> = HashMap::new();
    let mut stub_of = |target: u64| -> Option<u64> {
        *stubs.entry(target).or_insert_with(|| {
            let rva = rva_in(image, target)?;
            let bytes = crate::work_meter::image(image)
                .get(rva as usize..(rva as usize).saturating_add(16))?;
            let mut decoder = Decoder::with_ip(bitness, &bytes, target, DecoderOptions::NONE);
            let jump = crate::work_meter::decode(&mut decoder);
            (jump.mnemonic() == Mnemonic::Jmp && jump.op0_kind() == OpKind::Memory)
                .then(|| fixed_address(&jump))
                .flatten()
                .filter(|slot| slots.contains_key(slot) || onexit_slots.contains_key(slot))
        })
    };
    let mut onexit_seen = 0usize;

    // Where decoding restarts: every executable section's first byte and
    // every function start the map holds; each run ends at the next.
    let sections = image.sections();
    let executable = |s: &&crate::pe_image::MappedSection| {
        s.characteristics & (pe::IMAGE_SCN_MEM_EXECUTE.0 | pe::IMAGE_SCN_CNT_CODE.0) != 0
    };
    let mut starts: Vec<u32> = sections.iter().filter(executable).map(|s| s.rva).collect();
    starts.extend(inputs.functions.functions().iter().map(|f| f.start));
    starts.sort_unstable();
    starts.dedup();
    let mut calls = Vec::new();
    let mut local = Vec::new();
    let mut seen_local = 0usize;
    let mut seen_calls = 0usize;
    let mut unreadable = 0usize;
    let mut decoded: u64 = 0;
    let mut capped = false;
    let mut shape = ShapeBudget::new(checkpoint);
    let mut stride = checkpoint.stride(PER_DECODED_KIB);
    for (i, &start) in starts.iter().enumerate() {
        let Some(section) = sections
            .iter()
            .filter(executable)
            .find(|s| start >= s.rva && start < s.end_rva())
        else {
            continue;
        };
        let end = starts
            .get(i + 1)
            .map_or(section.end_rva(), |&next| next.min(section.end_rva()));
        if end <= start {
            continue;
        }
        let len = u64::from(end - start);
        let Some(total) = decoded
            .checked_add(len)
            .filter(|t| *t <= MAX_CODE_SCAN_BYTES_PER_IMAGE)
        else {
            capped = true;
            break;
        };
        decoded = total;
        // One tick per run, and one per KiB the decode below crosses (task
        // K3h: a run between two function starts can be megabytes of code,
        // and charging it whole before decoding left a Chromium image's
        // probe unasked for 138 ms).
        if stride.tick() {
            return Err(Cancelled);
        }
        let Some(bytes) = crate::work_meter::image(image).get(start as usize..end as usize) else {
            continue;
        };
        let Some(ip) = va_of(image, start) else {
            unaddressable(found, format!("the code at RVA {start:#x}..{end:#x}"));
            continue;
        };
        let mut decoder = Decoder::with_ip(bitness, &bytes, ip, DecoderOptions::NONE);
        let mut args = Args::default();
        let mut instruction = Instruction::default();
        let mut ticked = 0usize;
        while decoder.can_decode() {
            while decoder.position().saturating_sub(ticked) >= 1024 {
                ticked += 1024;
                if stride.tick() {
                    return Err(Cancelled);
                }
            }
            crate::work_meter::decode_out(&mut decoder, &mut instruction);
            if instruction.is_invalid() {
                args.reset();
                continue;
            }
            // Task K3g: a call or tail jump that reaches the
            // `_register_onexit_function` import, with its first argument.
            if matches!(
                instruction.flow_control(),
                FlowControl::Call
                    | FlowControl::IndirectCall
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
            ) && !onexit_slots.is_empty()
            {
                let slot = match instruction.op0_kind() {
                    OpKind::NearBranch64 | OpKind::NearBranch32 => {
                        stub_of(instruction.near_branch_target())
                    }
                    OpKind::Memory => fixed_address(&instruction),
                    _ => None,
                };
                if let Some(&slot_rva) = slot.and_then(|slot| onexit_slots.get(&slot)) {
                    let tail = matches!(
                        instruction.flow_control(),
                        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
                    );
                    // A tail jump's first argument is still in RCX on x64;
                    // on x86 it is on the caller's stack, unread.
                    let first = if is_64 {
                        args.regs[RCX]
                    } else if tail {
                        None
                    } else {
                        args.pushed.last().copied().flatten()
                    };
                    if let Some(table) = first.and_then(|v| rva_in(image, v)) {
                        onexit_seen += 1;
                        if found.onexit.len() < MAX_CRT_CONSUMER_CALLS {
                            found.onexit.push(OnexitCall {
                                site: instruction.ip(),
                                table,
                                slot: slot_rva,
                            });
                        }
                    }
                }
            }
            match instruction.flow_control() {
                FlowControl::Call | FlowControl::IndirectCall => {
                    let consumer = match instruction.op0_kind() {
                        OpKind::NearBranch64 | OpKind::NearBranch32 => {
                            stub_of(instruction.near_branch_target())
                                .and_then(|slot| slots.get(&slot).copied())
                        }
                        OpKind::Memory => {
                            fixed_address(&instruction).and_then(|slot| slots.get(&slot).copied())
                        }
                        _ => None,
                    };
                    let (first, last) = if is_64 {
                        (args.regs[RCX], args.regs[RDX])
                    } else {
                        let mut top = args.pushed.iter().rev();
                        (top.next().copied().flatten(), top.next().copied().flatten())
                    };
                    let bounds = (
                        first.and_then(|v| rva_in(image, v)),
                        last.and_then(|v| rva_in(image, v)),
                    );
                    if let Some(import) = consumer {
                        seen_calls += 1;
                        if calls.len() >= MAX_CRT_CONSUMER_CALLS {
                            args.reset();
                            continue;
                        }
                        match bounds {
                            (Some(first), Some(last)) => calls.push(Call {
                                import,
                                site: instruction.ip(),
                                first,
                                last,
                                certified: None,
                            }),
                            _ => unreadable += 1,
                        }
                    } else if inputs.certificates
                        && matches!(
                            instruction.op0_kind(),
                            OpKind::NearBranch64 | OpKind::NearBranch32
                        )
                        && let (Some(first), Some(last)) = bounds
                        && !shape.exhausted
                        && table_shaped(image, first, last, inputs.width, &mut shape)?
                    {
                        seen_local += 1;
                        if local.len() < MAX_CRT_CONSUMER_CALLS {
                            local.push(LocalCall {
                                target: instruction.near_branch_target(),
                                site: instruction.ip(),
                                first,
                                last,
                            });
                        }
                    }
                    args.reset();
                }
                FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception
                | FlowControl::XbeginXabortXend => args.reset(),
                _ => step(
                    &instruction,
                    &mut args,
                    needs_relocation,
                    relocated,
                    &decoder,
                    image,
                ),
            }
        }
    }
    if onexit_seen > MAX_CRT_CONSUMER_CALLS {
        found.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the data map reads at most {MAX_CRT_CONSUMER_CALLS} calls of `{REGISTER_ONEXIT}` (MAX_CRT_CONSUMER_CALLS) and met {onexit_seen}: the tables past it are not located"
            ),
            DATA_MAP_CEILING,
        ));
        found.partial.push(PartialReason::Ceiling {
            limit: "MAX_CRT_CONSUMER_CALLS",
            cap: MAX_CRT_CONSUMER_CALLS as u64,
            reached: onexit_seen as u64,
        });
    }
    if seen_calls > MAX_CRT_CONSUMER_CALLS {
        found.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the data map reads at most {MAX_CRT_CONSUMER_CALLS} consumer calls (MAX_CRT_CONSUMER_CALLS) and met {seen_calls}: the ones past it are not read"
            ),
            DATA_MAP_CEILING,
        ));
        found.partial.push(PartialReason::Ceiling {
            limit: "MAX_CRT_CONSUMER_CALLS",
            cap: MAX_CRT_CONSUMER_CALLS as u64,
            reached: seen_calls as u64,
        });
    }
    if capped {
        found.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the CRT consumer search decodes at most {MAX_CODE_SCAN_BYTES_PER_IMAGE} bytes (MAX_CODE_SCAN_BYTES_PER_IMAGE) and reached {decoded}: the code past it is not searched"
            ),
            DATA_MAP_CEILING,
        ));
        found.partial.push(PartialReason::Ceiling {
            limit: "MAX_CODE_SCAN_BYTES_PER_IMAGE",
            cap: MAX_CODE_SCAN_BYTES_PER_IMAGE,
            reached: decoded,
        });
    }
    if shape.exhausted {
        found.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the CRT table-shape check reads at most {MAX_CRT_SHAPE_WORDS_PER_IMAGE} words per image (MAX_CRT_SHAPE_WORDS_PER_IMAGE) and reached {}: the calls of a local function with constant arguments past it are not checked",
                shape.read
            ),
            DATA_MAP_CEILING,
        ));
        found.partial.push(PartialReason::Ceiling {
            limit: "MAX_CRT_SHAPE_WORDS_PER_IMAGE",
            cap: MAX_CRT_SHAPE_WORDS_PER_IMAGE,
            reached: shape.read,
        });
    }
    if seen_local > MAX_CRT_CONSUMER_CALLS {
        found.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the data map reads at most {MAX_CRT_CONSUMER_CALLS} calls of a local function with a table's constant bounds (MAX_CRT_CONSUMER_CALLS) and met {seen_local}: the ones past it are not certified"
            ),
            DATA_MAP_CEILING,
        ));
        found.partial.push(PartialReason::Ceiling {
            limit: "MAX_CRT_CONSUMER_CALLS",
            cap: MAX_CRT_CONSUMER_CALLS as u64,
            reached: seen_local as u64,
        });
    }
    let note = if slots.is_empty() {
        no_import
    } else {
        format!(
            "{seen_calls} call(s) reach `_initterm` or `_initterm_e`, {} with constant arguments in the image, {unreadable} without",
            calls.len()
        )
    };
    Ok((calls, note, local))
}

/// The words the table-shape check may still read in one image
/// ([`MAX_CRT_SHAPE_WORDS_PER_IMAGE`]), and the probe it asks.
pub(super) struct ShapeBudget<'c, 'p> {
    /// Words read so far, never past the budget.
    read: u64,
    /// Whether a check wanted a word past the budget.
    exhausted: bool,
    stride: Stride<'c, 'p>,
}

impl<'c, 'p> ShapeBudget<'c, 'p> {
    pub(super) fn new(checkpoint: &'c Checkpoint<'p>) -> Self {
        ShapeBudget {
            read: 0,
            exhausted: false,
            stride: checkpoint.stride(PER_ITEM),
        }
    }

    /// Charge `words` about to be read: `false` (and the budget marked
    /// exhausted) when they do not fit what is left.
    fn charge(&mut self, words: u64) -> Result<bool, Cancelled> {
        let fits = self
            .read
            .checked_add(words)
            .is_some_and(|total| total <= MAX_CRT_SHAPE_WORDS_PER_IMAGE);
        if !fits {
            self.exhausted = true;
            return Ok(false);
        }
        self.read += words;
        if self
            .stride
            .tick_by(u32::try_from(words).unwrap_or(u32::MAX))
        {
            return Err(Cancelled);
        }
        Ok(true)
    }
}

/// Whether `[first, last]` could be a table a CRT walk is handed: null
/// brackets in one non-executable section (see [`bracket`]), and every
/// word between them null or an address in an executable section. Each
/// word read, the brackets included, is charged to `budget`; a check the
/// budget cuts short answers `false`.
pub(super) fn table_shaped(
    image: &PeImage,
    first: u32,
    last: u32,
    width: u32,
    budget: &mut ShapeBudget<'_, '_>,
) -> Result<bool, Cancelled> {
    if first >= last || (last - first) / width > MAX_CRT_TABLE_SLOTS {
        return Ok(false);
    }
    if !budget.charge(2)? || bracket(image, first, last, width).is_err() {
        return Ok(false);
    }
    let Some(mut slot) = first.checked_add(width) else {
        return Ok(false);
    };
    while slot < last {
        if !budget.charge(1)? {
            return Ok(false);
        }
        match word(image, slot, width) {
            Some(0) => {}
            Some(value) => {
                if !rva_in(image, value).is_some_and(|rva| image.is_code_rva(rva)) {
                    return Ok(false);
                }
            }
            None => return Ok(false),
        }
        let Some(next) = slot.checked_add(width) else {
            return Ok(false);
        };
        slot = next;
    }
    Ok(true)
}

// ===========================================================================
// T2: the emulation certificates (task K3d)
// ===========================================================================

/// What a certificate is asked to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Want {
    /// `_initterm` or `_initterm_e`.
    Initterm,
    /// `__dyn_tls_init` on the `__xd` table at these VAs.
    DynTlsInit(u64, u64),
    /// The `atexit` wrapper.
    Atexit,
}

impl Want {
    fn what(self) -> &'static str {
        match self {
            Want::Initterm => "`_initterm` or `_initterm_e`",
            Want::DynTlsInit(..) => "`__dyn_tls_init`",
            Want::Atexit => "the `atexit` wrapper",
        }
    }
}

/// The certificates of one image: the sandbox (built on the first
/// candidate), the verdicts so far, and the budget of functions run.
pub(super) struct Certifier<'i, 'a> {
    inputs: &'i Inputs<'a>,
    sandbox: Option<Result<Sandbox<'a>, Verdict>>,
    verdicts: HashMap<(u64, Want), Verdict>,
    /// Distinct candidates run, and those the ceiling left unrun.
    run: usize,
    skipped: usize,
}

impl<'i, 'a> Certifier<'i, 'a> {
    pub(super) fn new(inputs: &'i Inputs<'a>) -> Self {
        Certifier {
            inputs,
            sandbox: None,
            verdicts: HashMap::new(),
            run: 0,
            skipped: 0,
        }
    }

    /// The function a direct branch at `target` lands in: through one
    /// `jmp rel` thunk, if `target` is one.
    fn through_thunk(&self, target: u64) -> u64 {
        let image = self.inputs.image;
        let bitness = if image.is_64_bit() { 64 } else { 32 };
        let Some(rva) = rva_in(image, target) else {
            return target;
        };
        let Some(bytes) =
            crate::work_meter::image(image).get(rva as usize..(rva as usize).saturating_add(16))
        else {
            return target;
        };
        let mut decoder = Decoder::with_ip(bitness, &bytes, target, DecoderOptions::NONE);
        let jump = crate::work_meter::decode(&mut decoder);
        if jump.mnemonic() == Mnemonic::Jmp
            && matches!(jump.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
        {
            jump.near_branch_target()
        } else {
            target
        }
    }

    /// The verdict on `entry` for `want`, run once; `None` when the ceiling
    /// of functions run left it unrun.
    fn certify(
        &mut self,
        want: Want,
        entry: u64,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Option<Verdict>, Cancelled> {
        if let Some(verdict) = self.verdicts.get(&(entry, want)) {
            return Ok(Some(verdict.clone()));
        }
        checkpoint.check()?;
        if self.run >= MAX_CRT_CERTIFICATES {
            self.skipped += 1;
            return Ok(None);
        }
        self.run += 1;
        let sandbox = self.sandbox.get_or_insert_with(|| {
            Sandbox::new(self.inputs.image, self.inputs.imports).map_err(Verdict::from)
        });
        let verdict = match sandbox {
            Err(verdict) => verdict.clone(),
            Ok(sandbox) => match want {
                Want::Initterm => certificate::certify_initterm(sandbox, entry, checkpoint)?,
                Want::DynTlsInit(a, z) => {
                    certificate::certify_dyn_tls_init(sandbox, entry, (a, z), checkpoint)?
                }
                Want::Atexit => certificate::certify_atexit(sandbox, entry, checkpoint)?,
            },
        };
        self.verdicts.insert((entry, want), verdict.clone());
        Ok(Some(verdict))
    }

    /// A `PE0250` for `entry`, not certified as `want`; a budget reached
    /// also makes the map partial.
    fn report(found: &mut Found, want: Want, entry: u64, context: &str, verdict: &Verdict) {
        // A function an initializer merely hands a function to is a guess
        // at an `atexit` wrapper: one that is not is a note, not a gap in
        // the map. A budget reached is always a gap.
        let mut note = want == Want::Atexit;
        let why = match verdict {
            Verdict::Certified { .. } => return,
            Verdict::Refused(why) => why.clone(),
            // A value the image states that no sandbox layout can hold.
            Verdict::Arithmetic(why) => {
                note = true;
                why.clone()
            }
            Verdict::Budget {
                limit,
                cap,
                reached,
            } => {
                note = false;
                found.partial.push(PartialReason::Ceiling {
                    limit,
                    cap: *cap,
                    reached: *reached,
                });
                format!("its run reached the budget {limit} ({cap}) at {reached}")
            }
        };
        let subject = format!("CRT function at {entry:#x}");
        let message = format!(
            "the function at {entry:#x}, a candidate for {} ({context}), is not certified by emulation: {why}",
            want.what()
        );
        found.diagnostics.push(if note {
            Refusal::note(subject, message, CRT_WRAPPER_UNCERTIFIED)
        } else {
            Refusal::degraded(subject, message, CRT_WRAPPER_UNCERTIFIED)
        });
    }

    /// Record a certified function, once per role.
    fn record(&self, found: &mut Found, entry: u64, role: Role, steps: u64) {
        let Some(function) = rva_in(self.inputs.image, entry) else {
            return;
        };
        let role_out = match role {
            Role::Initterm => CrtWrapperRole::Initterm,
            Role::InittermE => CrtWrapperRole::InittermE,
            Role::DynTlsInit => CrtWrapperRole::DynTlsInit,
            Role::Atexit => CrtWrapperRole::Atexit,
            Role::VectorConstructor => CrtWrapperRole::VectorConstructorIterator,
        };
        if found
            .tables
            .wrappers
            .iter()
            .any(|w| w.function == function && w.role == role_out)
        {
            return;
        }
        found.tables.wrappers.push(CrtWrapper {
            function,
            role: role_out,
            tier: Tier::Inferred,
            proofs: vec![ProofStep::CrtEmulationCertificate {
                function: entry,
                role: role.name().to_string(),
                site: None,
                table: None,
                steps,
            }],
        });
    }

    /// Certify every local function the calls in `local` reach, and the
    /// calls to the certified ones as consumer calls.
    fn local_consumers(
        &mut self,
        found: &mut Found,
        local: &[LocalCall],
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Vec<Call>, Cancelled> {
        let mut targets: Vec<u64> = Vec::new();
        for call in local {
            let target = self.through_thunk(call.target);
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        let mut calls = Vec::new();
        for target in targets {
            let Some(verdict) = self.certify(Want::Initterm, target, checkpoint)? else {
                continue;
            };
            let sites: Vec<&LocalCall> = local
                .iter()
                .filter(|c| self.through_thunk(c.target) == target)
                .collect();
            match verdict {
                Verdict::Certified { role, steps } => {
                    self.record(found, target, role, steps);
                    for call in sites {
                        calls.push(Call {
                            import: role.name(),
                            site: call.site,
                            first: call.first,
                            last: call.last,
                            certified: Some((target, steps)),
                        });
                    }
                }
                verdict => {
                    let context = format!(
                        "called at {:#x} with the table bounds {:#x}..{:#x}{}",
                        sites[0].site,
                        sites[0].first,
                        sites[0].last,
                        if sites.len() > 1 {
                            format!(" and {} more call(s)", sites.len() - 1)
                        } else {
                            String::new()
                        }
                    );
                    Self::report(found, Want::Initterm, target, &context, &verdict);
                }
            }
        }
        Ok(calls)
    }

    /// The TLS callback certified as `__dyn_tls_init` on the `__xd` table at
    /// the RVAs `[a, z]`, with its certificate's instructions; `None` (and a
    /// `PE0250` per callback) when no callback is.
    pub(super) fn dyn_tls_init(
        &mut self,
        found: &mut Found,
        (a, z): (u32, u32),
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Option<(u64, u64)>, Cancelled> {
        let image = self.inputs.image;
        let callbacks = match image.tls_directory() {
            Ok(Some(tls)) => tls.callbacks,
            _ => Vec::new(),
        };
        // The table's bounds as VAs, checked (task K3e-R1).
        let (Some(first), Some(last)) = (va_of(image, a), va_of(image, z)) else {
            found.diagnostics.push(Refusal::note(
                format!("CRT table __xd at {a:#x}"),
                format!(
                    "the `__xd` table {a:#x}..{z:#x} lies past the top of the address space above the base {:#x}: no TLS callback is run on it, and the table stays Candidate",
                    image.base()
                ),
                CRT_WRAPPER_UNCERTIFIED,
            ));
            return Ok(None);
        };
        let want = Want::DynTlsInit(first, last);
        let mut failed = Vec::new();
        for callback in callbacks {
            let Some(verdict) = self.certify(want, callback, checkpoint)? else {
                continue;
            };
            match verdict {
                Verdict::Certified { role, steps } => {
                    self.record(found, callback, role, steps);
                    return Ok(Some((callback, steps)));
                }
                verdict => failed.push((callback, verdict)),
            }
        }
        let context = format!("a TLS callback, run with the `__xd` table {a:#x}..{z:#x}");
        for (callback, verdict) in failed {
            Self::report(found, want, callback, &context, &verdict);
        }
        Ok(None)
    }

    /// Certify the functions the initializers of the found `__xc` and
    /// `__xi` tables hand a function to, as `atexit` wrappers. Nothing runs
    /// when the image imports no CRT `atexit`-family function.
    pub(super) fn atexit(
        &mut self,
        found: &mut Found,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(), Cancelled> {
        let atexit_import = match &self.sandbox {
            Some(Ok(sandbox)) => certificate::imports_atexit(sandbox),
            Some(Err(_)) => false,
            None => match Sandbox::new(self.inputs.image, self.inputs.imports) {
                Ok(sandbox) => {
                    let has = certificate::imports_atexit(&sandbox);
                    self.sandbox = Some(Ok(sandbox));
                    has
                }
                Err(why) => {
                    self.sandbox = Some(Err(why.into()));
                    false
                }
            },
        };
        if !atexit_import {
            return Ok(());
        }
        let image = self.inputs.image;
        let targets: Vec<u32> = found
            .tables
            .found
            .iter()
            .filter(|t| matches!(t.kind, CrtTableKind::CxxInit | CrtTableKind::CInit))
            .filter(|t| matches!(t.tier, Tier::Proven | Tier::Inferred))
            .flat_map(|t| t.entries.iter().filter_map(|e| e.target))
            .collect();
        // Each initializer as a VA, checked (task K3e-R1).
        let mut initializers: Vec<u64> = Vec::new();
        for rva in targets {
            match va_of(image, rva) {
                Some(va) => initializers.push(va),
                None => found.diagnostics.push(Refusal::note(
                    format!("CRT initializer at {rva:#x}"),
                    format!(
                        "the initializer at RVA {rva:#x} lies past the top of the address space above the base {:#x}: it is not read for an `atexit` wrapper",
                        image.base()
                    ),
                    CRT_WRAPPER_UNCERTIFIED,
                )),
            }
        }
        let mut candidates: Vec<(u64, u64)> = Vec::new();
        for initializer in initializers {
            checkpoint.check()?;
            for (target, site) in handed_a_function(self.inputs, initializer) {
                let target = self.through_thunk(target);
                if !candidates.iter().any(|(t, _)| *t == target) {
                    candidates.push((target, site));
                }
            }
        }
        for (target, site) in candidates {
            let Some(verdict) = self.certify(Want::Atexit, target, checkpoint)? else {
                continue;
            };
            match verdict {
                Verdict::Certified { role, steps } => self.record(found, target, role, steps),
                verdict => Self::report(
                    found,
                    Want::Atexit,
                    target,
                    &format!("an initializer hands it a function at {site:#x}"),
                    &verdict,
                ),
            }
        }
        Ok(())
    }

    /// A `PE0259` when the ceiling of functions run left candidates unrun.
    fn finish(&self, found: &mut Found) {
        if self.skipped == 0 {
            return;
        }
        let met = self.run + self.skipped;
        found.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the data map certifies at most {MAX_CRT_CERTIFICATES} functions by emulation (MAX_CRT_CERTIFICATES) and met {met} candidates: the ones past it are not run"
            ),
            DATA_MAP_CEILING,
        ));
        found.partial.push(PartialReason::Ceiling {
            limit: "MAX_CRT_CERTIFICATES",
            cap: MAX_CRT_CERTIFICATES as u64,
            reached: met as u64,
        });
    }
}

/// Each direct call or jump in the function at `entry` whose first
/// argument is a constant address in the image's code: `(target, site)`.
/// The decode runs from `entry` to the next function the map starts, at
/// most [`MAX_INITIALIZER_BYTES`], and stops at a return.
fn handed_a_function(inputs: &Inputs<'_>, entry: u64) -> Vec<(u64, u64)> {
    let image = inputs.image;
    let is_64 = image.is_64_bit();
    let Some(start) = rva_in(image, entry) else {
        return Vec::new();
    };
    let functions = inputs.functions.functions();
    let after = functions.partition_point(|f| f.start <= start);
    // Capped at the top of the RVA space; the image's bytes bound it further.
    let window = start.saturating_add(MAX_INITIALIZER_BYTES);
    let end = functions.get(after).map_or(window, |f| f.start).min(window);
    let Some(bytes) = crate::work_meter::image(image).get(start as usize..end as usize) else {
        return Vec::new();
    };
    let needs_relocation = image.is_relocatable() && !is_64;
    let mut decoder = Decoder::with_ip(
        if is_64 { 64 } else { 32 },
        &bytes,
        entry,
        DecoderOptions::NONE,
    );
    let mut args = Args::default();
    let mut instruction = Instruction::default();
    let mut out = Vec::new();
    while decoder.can_decode() {
        crate::work_meter::decode_out(&mut decoder, &mut instruction);
        if instruction.is_invalid() {
            break;
        }
        let flow = instruction.flow_control();
        match flow {
            FlowControl::Call | FlowControl::UnconditionalBranch => {
                if matches!(
                    instruction.op0_kind(),
                    OpKind::NearBranch64 | OpKind::NearBranch32
                ) {
                    let first = if is_64 {
                        args.regs[RCX]
                    } else {
                        args.pushed.last().copied().flatten()
                    };
                    let target = instruction.near_branch_target();
                    let code =
                        |va: u64| rva_in(image, va).is_some_and(|rva| image.is_code_rva(rva));
                    if first.is_some_and(code) && code(target) {
                        out.push((target, instruction.ip()));
                    }
                }
                if flow == FlowControl::UnconditionalBranch {
                    break;
                }
                args.reset();
            }
            FlowControl::Return | FlowControl::IndirectBranch => break,
            FlowControl::IndirectCall | FlowControl::Interrupt | FlowControl::Exception => {
                args.reset()
            }
            _ => step(
                &instruction,
                &mut args,
                needs_relocation,
                inputs.relocated,
                &decoder,
                image,
            ),
        }
    }
    out
}

/// One instruction's effect on the arguments.
fn step(
    instruction: &Instruction,
    args: &mut Args,
    needs_relocation: bool,
    relocated: &[u32],
    decoder: &Decoder<'_>,
    image: &PeImage,
) {
    let mnemonic = instruction.mnemonic();
    if writes_implicitly(mnemonic) {
        args.reset();
        return;
    }
    // An x86 immediate is an address only where a relocation vouches for it.
    let vouched = |instruction: &Instruction| {
        if !needs_relocation {
            return true;
        }
        let offsets = decoder.get_constant_offsets(instruction);
        let at = instruction
            .ip()
            .checked_sub(image.base())
            .and_then(|rva| u32::try_from(rva).ok())
            .and_then(|rva| rva.checked_add(u32::try_from(offsets.immediate_offset()).ok()?));
        offsets.has_immediate() && at.is_some_and(|at| relocated.binary_search(&at).is_ok())
    };
    let vouched_displacement = |instruction: &Instruction| {
        if !needs_relocation || instruction.is_ip_rel_memory_operand() {
            return true;
        }
        let offsets = decoder.get_constant_offsets(instruction);
        let at = instruction
            .ip()
            .checked_sub(image.base())
            .and_then(|rva| u32::try_from(rva).ok())
            .and_then(|rva| rva.checked_add(u32::try_from(offsets.displacement_offset()).ok()?));
        offsets.has_displacement() && at.is_some_and(|at| relocated.binary_search(&at).is_ok())
    };
    match mnemonic {
        Mnemonic::Push => {
            let value = match instruction.op0_kind() {
                OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate8to32 => {
                    vouched(instruction).then(|| instruction.immediate32() as u64)
                }
                OpKind::Register => gpr(instruction.op0_register()).and_then(|r| args.regs[r]),
                _ => None,
            };
            args.pushed.push(value);
            return;
        }
        Mnemonic::Pop => {
            args.pushed.pop();
            if instruction.op0_kind() == OpKind::Register
                && let Some(r) = gpr(instruction.op0_register())
            {
                args.regs[r] = None;
            }
            return;
        }
        _ => {}
    }
    if instruction.op_count() == 0 || instruction.op0_kind() != OpKind::Register {
        return;
    }
    let Some(dst) = gpr(instruction.op0_register()) else {
        return;
    };
    if dst == RSP {
        // The stack moved by something the reader does not model.
        args.pushed.clear();
        args.regs[RSP] = None;
        return;
    }
    let wide = instruction.op0_register().size() >= 4;
    let value = match (mnemonic, instruction.op1_kind()) {
        (Mnemonic::Lea, OpKind::Memory) if wide && vouched_displacement(instruction) => {
            fixed_address(instruction)
        }
        (Mnemonic::Mov, OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64)
            if wide && vouched(instruction) =>
        {
            Some(instruction.immediate(1))
        }
        (Mnemonic::Mov, OpKind::Register) if wide => {
            gpr(instruction.op1_register()).and_then(|r| args.regs[r])
        }
        _ => None,
    };
    args.regs[dst] = value;
}
