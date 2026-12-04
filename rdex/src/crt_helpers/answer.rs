//! The answer of [`super::crt_helpers`], assembled from its four inputs
//! (task R22 §4, slice S2): the anchor sites (`anchors.rs`), the names
//! (`names.rs`: the image's exports and imports, the caller's symbols), the
//! certificate outcomes (`certificate.rs`) and the GS handler records
//! (`handlers.rs`). One record per body, keyed by the body's RVA; `jmp
//! rel32` thunks folded into [`HelperBody::InImage`]; an imported helper is
//! [`HelperBody::Imported`].
//!
//! # Precedence
//!
//! | what | order |
//! |---|---|
//! | identity | a name (`Proven`) > an anchor and its certificate (`Inferred`) > the cookie check's mismatch target (`Inferred`) > a handler shape (`Inferred`, effect by name) |
//! | effect | `Refuted` is kept whatever a name or another run says, and then no ABI is reported; otherwise `Observed` > `ByName` |
//!
//! # Codes
//!
//! | code | when |
//! |---|---|
//! | `PE0332` | an anchored body whose certificate did not hold: a candidate |
//! | `PE0333` | a named body whose runs refuted the role (or refused it): identity kept, effect `Refuted` |
//! | `PE0334` | a per-shape candidate cap, the per-image step budget or the scan's byte budget reached: the answer is partial |
//! | `PE0335` | a certificate reached no verdict, with the reason: a limit of the sandbox (a run's step or page budget, no room, its arithmetic; typed as [`RunLimit`], and the answer is partial, [`CrtHelpersPartialReason::CertificateBudget`]), or an input the image does not state (no `SecurityCookie`: a complete answer, not partial) |
//!
//! # Limits
//!
//! Each anchor shape proposes at most [`MAX_CRT_HELPER_CANDIDATES_PER_SHAPE`]
//! bodies (a quarter of it for `SmallN`), ranked by whether a site asks for
//! a page or more, then by the number of sites; the certificates of one
//! image execute at most [`MAX_CRT_HELPER_STEPS_PER_IMAGE`] instructions.
//! Reaching either is a [`CrtHelpersPartialReason`] and a `PE0334`, never a silent
//! cut.

use std::collections::{BTreeMap, BTreeSet};

use super::anchors::{Family, Site};
use super::certificate::contract;
use super::frames::{FrameEffect, FrameHelper};
use super::handlers::HandlerRecord;
use super::names::{crt_library, role_of_name, role_of_reached};
use super::x87;
use super::{
    AnchorShape, CertificateOutcome, CertificateRefusal, CrtHelper, CrtHelperCandidate,
    CrtHelperKind, CrtHelperNameSource, CrtHelpers, CrtHelpersPartialReason, Effect, FailureReport,
    HelperBody, HelperExit, Identity, IdentitySource, MismatchPath, ObservedAbi, RunEnding,
    RunLimit, X87Effect, X87Helper, X87Role,
};
use crate::cancel::Cancelled;
use crate::diagnostics::{
    CRT_HELPER_CANDIDATE_REFUSED, CRT_HELPER_CEILING, CRT_HELPER_CERTIFICATE_BUDGET,
    CRT_HELPER_NAME_DISAGREES, Refusal,
};
use crate::evidence::Tier;
use crate::limits::{MAX_CRT_HELPER_CANDIDATES_PER_SHAPE, MAX_CRT_HELPER_STEPS_PER_IMAGE};

/// What the assembly asks of the image: names, thunks and certificates.
/// The wiring implements it over a [`crate::parsed_image::ParsedImage`];
/// the unit tests over tables.
pub(super) trait Env {
    /// Whether the image is x64.
    fn wide(&self) -> bool;
    /// The names the image (unless its names are ignored) and the caller's
    /// symbols give `rva`, in that order.
    fn names_at(&self, rva: u32) -> Vec<(CrtHelperNameSource, String)>;
    /// Whether `rva` is a `jmp [IAT]` stub: no body, the helper is the
    /// import.
    fn is_import_stub(&self, rva: u32) -> bool;
    /// The body `rva` leads to through `jmp rel32` thunks, and the thunks.
    fn follow(&self, rva: u32) -> (u32, Vec<u32>);
    /// Certify the body at `rva` as `kind`, with the anchor sizes `sizes`.
    fn certify(
        &mut self,
        rva: u32,
        kind: &CrtHelperKind,
        sizes: &[u64],
    ) -> Result<CertificateOutcome, Cancelled>;
    /// Run the body at `rva` as an x87 role; the instructions spent too.
    fn certify_x87(&mut self, rva: u32, role: X87Role) -> Result<(X87Effect, u64), Cancelled>;
    /// What the body at `rva` does as a frame helper, and the instructions
    /// spent.
    fn observe_frame(&mut self, rva: u32) -> Result<(Option<FrameEffect>, u64), Cancelled>;
}

/// An import whose name is a role's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NamedImport {
    pub(super) slot_rva: u32,
    pub(super) library: String,
    pub(super) name: String,
    pub(super) kind: CrtHelperKind,
}

/// Everything one image gives the assembly.
#[derive(Debug, Default)]
pub(super) struct Inputs {
    /// Addresses whose names are asked for: the function map's starts and
    /// candidates, and the exports' addresses. Anchor targets, handler
    /// bodies and mismatch targets are asked as well.
    pub(super) starts: Vec<u32>,
    /// The imports whose names are roles (empty when the image's names are
    /// ignored).
    pub(super) imports: Vec<NamedImport>,
    /// The x86 functions that take an operand in `ST0`, tried as x87
    /// helpers when no name decides.
    pub(super) x87_takers: BTreeSet<u32>,
    /// The x86 functions that may set up or take down their caller's frame.
    pub(super) record_linkers: BTreeSet<u32>,
    /// The imports whose names are x87 roles.
    pub(super) x87_imports: Vec<X87Helper>,
    /// The anchor sites.
    pub(super) sites: Vec<Site>,
    /// The GS handler records.
    pub(super) handlers: Vec<HandlerRecord>,
    /// The anchor scan stopped at its byte budget after this many bytes.
    pub(super) scan_capped: Option<u64>,
}

/// The two ceilings, so a test can lower them.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// Candidates per anchor shape (`SmallN` gets a quarter).
    pub(super) per_shape: usize,
    /// Certificate instructions per image.
    pub(super) steps: u64,
}

impl Limits {
    /// The registry's.
    pub(super) const IMAGE: Limits = Limits {
        per_shape: MAX_CRT_HELPER_CANDIDATES_PER_SHAPE,
        steps: MAX_CRT_HELPER_STEPS_PER_IMAGE,
    };

    fn cap(&self, shape: AnchorShape) -> usize {
        if shape == AnchorShape::SmallN {
            (self.per_shape / 4).max(1)
        } else {
            self.per_shape
        }
    }
}

/// The roles an anchor family proposes, in the order they are tried: the
/// aligning probes before the plain one, which an aligning probe on an
/// aligned stack would otherwise pass.
fn kinds_of(family: Family) -> &'static [CrtHelperKind] {
    const BALANCED: [CrtHelperKind; 1] = [CrtHelperKind::StackProbe];
    const ALLOCA: [CrtHelperKind; 3] = [
        CrtHelperKind::AllocaProbeAligned { align: 16 },
        CrtHelperKind::AllocaProbeAligned { align: 8 },
        CrtHelperKind::AllocaProbe,
    ];
    const COOKIE: [CrtHelperKind; 1] = [CrtHelperKind::SecurityCheckCookie];
    match family {
        Family::Balanced => &BALANCED,
        Family::Alloca => &ALLOCA,
        Family::Cookie => &COOKIE,
    }
}

/// The exit a role's contract carries when no run fixed it.
fn by_name_exit(kind: &CrtHelperKind, why: Option<&str>) -> HelperExit {
    match kind {
        CrtHelperKind::StackProbe
        | CrtHelperKind::AllocaProbe
        | CrtHelperKind::AllocaProbeAligned { .. } => HelperExit::Returns,
        CrtHelperKind::GsHandlerCheck(_) => HelperExit::HandlerDisposition,
        _ => HelperExit::Unresolved {
            reached: why.unwrap_or("no run").to_string(),
        },
    }
}

/// The instructions an outcome's runs executed.
pub(super) fn steps_of(outcome: &CertificateOutcome) -> u64 {
    let runs = match outcome {
        CertificateOutcome::Certified {
            effect: Effect::Observed { runs, .. } | Effect::Refuted { runs, .. },
            ..
        }
        | CertificateOutcome::Inferred { runs, .. } => runs.as_slice(),
        CertificateOutcome::Refused { refusal } => refusal.runs.as_slice(),
        _ => &[],
    };
    runs.iter().map(|r| r.steps).sum()
}

/// Whether a refusal is a run that stopped at a limit of the sandbox (its
/// step or page budget, no room, its arithmetic): the body was not seen to
/// the end, which is `PE0335`, not a verdict. Read from the typed ending
/// ([`RunEnding::Limit`]), never from the sentence (review I2).
fn stopped_by_budget(refusal: &CertificateRefusal) -> bool {
    matches!(
        refusal.runs.last().map(|r| &r.ending),
        Some(RunEnding::Limit { .. })
    )
}

/// The partial reason a body's certificate that reached a sandbox limit
/// is (review I2): its role is undetermined because of the limit.
fn budget_partial(out: &mut CrtHelpers, rva: u32, kind: &CrtHelperKind, cause: RunLimit) {
    out.partial
        .push(CrtHelpersPartialReason::CertificateBudget {
            rva,
            kind: kind.clone(),
            cause,
        });
}

/// The effect precedence over two sources for one body: `Refuted` is kept
/// (the first one), else `Observed`, else `ByName`.
pub(super) fn stronger_effect(a: Effect, b: Effect) -> Effect {
    match (&a, &b) {
        (Effect::Refuted { .. }, _) => a,
        (_, Effect::Refuted { .. }) => b,
        (Effect::Observed { .. }, _) => a,
        (_, Effect::Observed { .. }) => b,
        _ => a,
    }
}

pub(super) fn name_identity(source: CrtHelperNameSource, name: &str) -> Identity {
    Identity {
        tier: Tier::Proven,
        decided_by: IdentitySource::Name {
            source,
            name: name.to_string(),
        },
    }
}

fn subject(kind: &CrtHelperKind, rva: u32) -> String {
    format!("{kind} at {rva:#x}")
}

/// One anchor shape's proposal of one body.
#[derive(Debug, Clone)]
struct Proposal {
    shape: AnchorShape,
    family: Family,
    sites: u32,
    sizes: Vec<u64>,
}

/// One body and what is known of it.
#[derive(Debug, Default)]
struct Entry {
    thunks: Vec<u32>,
    name: Option<(CrtHelperNameSource, String, CrtHelperKind)>,
    proposals: Vec<Proposal>,
    handler: Option<HandlerRecord>,
    /// A certified cookie check's mismatch run went here: the check, and
    /// the run's judgement.
    report: Option<(u32, FailureReport)>,
    /// The cookie certificate made in the first pass.
    cookie: Option<CertificateOutcome>,
}

impl Entry {
    fn add_thunks(&mut self, thunks: &[u32]) {
        for &thunk in thunks {
            if !self.thunks.contains(&thunk) {
                self.thunks.push(thunk);
            }
        }
    }

    fn anchor_sites(&self) -> u32 {
        self.proposals.iter().map(|p| p.sites).sum()
    }

    fn sizes(&self) -> Vec<u64> {
        let mut sizes: Vec<u64> = self
            .proposals
            .iter()
            .flat_map(|p| p.sizes.iter().copied())
            .collect();
        sizes.sort_unstable();
        sizes.dedup();
        sizes
    }

    fn families(&self) -> Vec<Family> {
        let set: BTreeSet<Family> = self.proposals.iter().map(|p| p.family).collect();
        // Cookie first (its outcome is the first pass's), then the probes.
        let mut out: Vec<Family> = set.into_iter().collect();
        out.sort_by_key(|f| match f {
            Family::Cookie => 0,
            Family::Balanced => 1,
            Family::Alloca => 2,
        });
        out
    }

    /// The anchor identity for a certified `kind`: the shape with the most
    /// sites among the proposals of the kind's family, and their sites.
    fn anchor_identity(&self, family: Family) -> Identity {
        let of: Vec<&Proposal> = self
            .proposals
            .iter()
            .filter(|p| p.family == family)
            .collect();
        let shape = of
            .iter()
            .max_by_key(|p| p.sites)
            .map_or(AnchorShape::AllocLarge, |p| p.shape);
        Identity {
            tier: Tier::Inferred,
            decided_by: IdentitySource::Anchor {
                shape,
                sites: of.iter().map(|p| p.sites).sum(),
            },
        }
    }

    fn is_cookie(&self) -> bool {
        match &self.name {
            Some((.., kind)) => *kind == CrtHelperKind::SecurityCheckCookie,
            None => self.proposals.iter().any(|p| p.family == Family::Cookie),
        }
    }
}

/// The step budget, spent across the image.
struct Budget {
    limit: u64,
    spent: u64,
    /// Bodies whose certificate was not run because the budget was spent.
    left: usize,
}

impl Budget {
    fn certify(
        &mut self,
        env: &mut dyn Env,
        rva: u32,
        kind: &CrtHelperKind,
        sizes: &[u64],
    ) -> Result<Option<CertificateOutcome>, Cancelled> {
        if self.spent >= self.limit {
            return Ok(None);
        }
        let outcome = env.certify(rva, kind, sizes)?;
        self.spent = self.spent.saturating_add(steps_of(&outcome));
        Ok(Some(outcome))
    }
}

/// What a named body's outcome makes of it: its effect and its finding, or
/// a candidate (a run stopped by its own budget).
enum Named {
    Effect(Effect, Option<Refusal>),
    Candidate(Refusal),
}

/// A named body's certificate outcome, by the precedence (module doc), and
/// the sandbox limit that kept it from a verdict, if one did (partial).
fn named_outcome(
    kind: &CrtHelperKind,
    rva: u32,
    wide: bool,
    outcome: CertificateOutcome,
) -> (Named, Option<RunLimit>) {
    let limit = outcome.limit();
    (named_verdict(kind, rva, wide, outcome), limit)
}

fn named_verdict(kind: &CrtHelperKind, rva: u32, wide: bool, outcome: CertificateOutcome) -> Named {
    let subject = subject(kind, rva);
    let finding = outcome.finding(&subject);
    match outcome {
        CertificateOutcome::Certified { kind: got, effect } if got == *kind => {
            let finding = matches!(effect, Effect::Refuted { .. })
                .then_some(finding)
                .flatten();
            Named::Effect(effect, finding)
        }
        CertificateOutcome::Certified { kind: got, effect } => Named::Effect(
            Effect::Refuted {
                observed: ObservedAbi::default(),
                contract: contract(kind, wide, by_name_exit(kind, None)),
                why: format!("the runs certified it as {got}"),
                // The runs that showed it (review M5).
                runs: match effect {
                    Effect::Observed { runs, .. } | Effect::Refuted { runs, .. } => runs,
                    Effect::ByName { .. } => Vec::new(),
                },
            },
            Some(Refusal::degraded(
                &subject,
                format!("named {kind}, and its runs certified it as {got}; no effect is reported"),
                CRT_HELPER_NAME_DISAGREES,
            )),
        ),
        // The name decides the kind; a tail jump through an import gives
        // the role's contract by name (S0b ruling: kernelbase's aligning
        // probes go on to `ntdll!_alloca_probe`).
        CertificateOutcome::Inferred {
            kind: got, effect, ..
        } if got == *kind => Named::Effect(effect, None),
        CertificateOutcome::Inferred { kind: got, .. } => Named::Effect(
            Effect::Refuted {
                observed: ObservedAbi::default(),
                contract: contract(kind, wide, by_name_exit(kind, None)),
                why: format!("the runs inferred it as {got}"),
                runs: Vec::new(),
            },
            Some(Refusal::degraded(
                &subject,
                format!("named {kind}, and its runs inferred it as {got}; no effect is reported"),
                CRT_HELPER_NAME_DISAGREES,
            )),
        ),
        CertificateOutcome::Refused { refusal } if stopped_by_budget(&refusal) => {
            Named::Candidate(Refusal::degraded(
                &subject,
                format!(
                    "named {kind}; a run of its certificate stopped at a limit of the sandbox ({refusal}): not certified, and the answer is partial"
                ),
                CRT_HELPER_CERTIFICATE_BUDGET,
            ))
        }
        CertificateOutcome::Refused { refusal } => {
            let observed = refusal
                .runs
                .last()
                .map(|r| r.observed.clone())
                .unwrap_or_default();
            Named::Effect(
                Effect::Refuted {
                    observed,
                    contract: contract(kind, wide, by_name_exit(kind, None)),
                    why: refusal.to_string(),
                    runs: refusal.runs,
                },
                Some(Refusal::degraded(
                    &subject,
                    format!(
                        "named {kind}, and its certificate refused the role ({}: {}); no effect is reported",
                        refusal.run, refusal.why
                    ),
                    CRT_HELPER_NAME_DISAGREES,
                )),
            )
        }
        CertificateOutcome::NotRun { reason, .. } => Named::Effect(
            Effect::ByName {
                abi: contract(kind, wide, by_name_exit(kind, Some(&reason))),
            },
            Some(Refusal::degraded(
                &subject,
                format!(
                    "named {kind}; its certificate could not run: {reason}; the effect is the role's contract by name"
                ),
                CRT_HELPER_CERTIFICATE_BUDGET,
            )),
        ),
    }
}

/// Whether the import an anchored stub tail-jumps through (`library!name`)
/// plays the role `kind` the stub was certified as: a CRT or loader
/// library's import (ruling N2) whose name is that role, or, for an
/// aligning probe, the plain `AllocaProbe` (ruling N1: the stub's rounding
/// was already checked at the jump, and what it hands on to is the plain
/// probe — SysWOW64 kernelbase's `_alloca_probe_16` reaching
/// `ntdll!_alloca_probe`).
fn import_plays(kind: &CrtHelperKind, reached: &str, wide: bool) -> bool {
    match (kind, role_of_reached(reached, wide)) {
        (_, Some(role)) if role == *kind => true,
        (CrtHelperKind::AllocaProbeAligned { .. }, Some(CrtHelperKind::AllocaProbe)) => true,
        _ => false,
    }
}

/// The finding an anchored body's outcome is when it does not certify:
/// `PE0335` when no run could be made or one stopped at a limit of the
/// sandbox, `PE0332` otherwise.
fn anchored_refusal(
    kind: &CrtHelperKind,
    shape: AnchorShape,
    rva: u32,
    wide: bool,
    outcome: &CertificateOutcome,
) -> Refusal {
    let subject = subject(kind, rva);
    match outcome {
        CertificateOutcome::Inferred { reached, .. } => Refusal::note(
            &subject,
            match reached.rsplit_once('!') {
                Some((library, _)) if !crt_library(library) => format!(
                    "anchored by {shape:?}; every run left by a tail jmp through {reached}, and {library} is no CRT or loader library: its import names no role"
                ),
                _ => format!(
                    "anchored by {shape:?}; every run left by a tail jmp through {reached}, whose name maps to {}: nothing says the import plays {kind}",
                    role_of_name(reached, wide)
                        .map_or_else(|| "no role".to_string(), |r| r.to_string())
                ),
            },
            CRT_HELPER_CANDIDATE_REFUSED,
        ),
        CertificateOutcome::NotRun { reason, .. } => Refusal::degraded(
            &subject,
            format!("anchored by {shape:?}; its certificate could not run: {reason}"),
            CRT_HELPER_CERTIFICATE_BUDGET,
        ),
        CertificateOutcome::Refused { refusal } if stopped_by_budget(refusal) => Refusal::degraded(
            &subject,
            format!(
                "anchored by {shape:?}; a run of its certificate stopped at a limit of the sandbox: {refusal}"
            ),
            CRT_HELPER_CERTIFICATE_BUDGET,
        ),
        CertificateOutcome::Certified {
            effect: Effect::Refuted { why, .. },
            ..
        } => Refusal::note(
            &subject,
            format!("anchored by {shape:?}; a run left the role's contract: {why}"),
            CRT_HELPER_CANDIDATE_REFUSED,
        ),
        CertificateOutcome::Refused { refusal } => Refusal::note(
            &subject,
            format!("anchored by {shape:?}; the certificate refused the body: {refusal}"),
            CRT_HELPER_CANDIDATE_REFUSED,
        ),
        other => Refusal::note(
            &subject,
            format!("anchored by {shape:?}; answered {other:?}"),
            CRT_HELPER_CANDIDATE_REFUSED,
        ),
    }
}

/// Group the anchor sites into proposals per (shape, family, body), rank
/// them per shape and keep each shape's cap.
fn proposals(
    env: &dyn Env,
    sites: &[Site],
    limits: &Limits,
    out: &mut CrtHelpers,
) -> BTreeMap<u32, (Vec<u32>, Vec<Proposal>)> {
    // (shape, family, body) -> (thunks, sites, sizes)
    type Key = (AnchorShape, Family, u32);
    type Group = (Vec<u32>, u32, Vec<u64>);
    let mut grouped: BTreeMap<Key, Group> = BTreeMap::new();
    let mut order: Vec<AnchorShape> = Vec::new();
    for site in sites {
        let (body, thunks) = env.follow(site.target);
        if env.is_import_stub(body) {
            continue;
        }
        if !order.contains(&site.shape) {
            order.push(site.shape);
        }
        let entry = grouped.entry((site.shape, site.family, body)).or_default();
        for thunk in thunks {
            if !entry.0.contains(&thunk) {
                entry.0.push(thunk);
            }
        }
        entry.1 = entry.1.saturating_add(1);
        if let Some(size) = site.size
            && !entry.2.contains(&size)
        {
            entry.2.push(size);
        }
    }
    let mut kept: BTreeMap<u32, (Vec<u32>, Vec<Proposal>)> = BTreeMap::new();
    for shape in order {
        let mut ranked: Vec<(&Key, &Group)> =
            grouped.iter().filter(|((s, ..), _)| *s == shape).collect();
        // A page or more first, then the most sites, then the lowest body.
        ranked.sort_by_key(|((_, _, body), (_, sites, sizes))| {
            (
                !sizes.iter().any(|&n| n >= super::anchors::LARGE_N),
                std::cmp::Reverse(*sites),
                *body,
            )
        });
        let cap = limits.cap(shape);
        if ranked.len() > cap {
            out.partial.push(CrtHelpersPartialReason::CandidateCap {
                shape,
                proposed: ranked.len(),
                kept: cap,
            });
            out.diagnostics.push(Refusal::degraded(
                format!("{shape:?} anchors"),
                format!(
                    "{} bodies proposed, past the cap of {cap} per shape (MAX_CRT_HELPER_CANDIDATES_PER_SHAPE): the {} ranked last were not certified, and the answer is partial",
                    ranked.len(),
                    ranked.len() - cap
                ),
                CRT_HELPER_CEILING,
            ));
        }
        for (&(shape, family, body), (thunks, sites, sizes)) in ranked.into_iter().take(cap) {
            let slot = kept.entry(body).or_default();
            for &thunk in thunks {
                if !slot.0.contains(&thunk) {
                    slot.0.push(thunk);
                }
            }
            slot.1.push(Proposal {
                shape,
                family,
                sites: *sites,
                sizes: sizes.clone(),
            });
        }
    }
    kept
}

/// A body's names. An import stub's names are the import's.
fn body_names(env: &dyn Env, rva: u32) -> Vec<(CrtHelperNameSource, String)> {
    if env.is_import_stub(rva) {
        return Vec::new();
    }
    // A caller's symbol on an import slot (`__imp_…`) names the pointer,
    // not a body (review I-2).
    env.names_at(rva)
        .into_iter()
        .filter(|(source, name)| {
            !(*source == CrtHelperNameSource::Symbols && super::names::is_import_slot_name(name))
        })
        .collect()
}

/// The role a body's names give it at this width: the first name that is
/// a role's.
fn role_among(
    names: &[(CrtHelperNameSource, String)],
    wide: bool,
) -> Option<(CrtHelperNameSource, String, CrtHelperKind)> {
    names
        .iter()
        .find_map(|(source, name)| Some((*source, name.clone(), role_of_name(name, wide)?)))
}

/// The answer for one image.
pub(super) fn assemble(
    env: &mut dyn Env,
    inputs: Inputs,
    limits: Limits,
) -> Result<CrtHelpers, Cancelled> {
    let wide = env.wide();
    let mut out = CrtHelpers::default();
    if let Some(decoded) = inputs.scan_capped {
        out.partial
            .push(CrtHelpersPartialReason::ScanBudget { decoded });
        out.diagnostics.push(Refusal::degraded(
            "anchor scan",
            format!(
                "the code scan stopped at its byte budget (MAX_CODE_SCAN_BYTES_PER_IMAGE) after {decoded} bytes: the code past it was not searched, and the answer is partial"
            ),
            CRT_HELPER_CEILING,
        ));
    }
    // The bodies, with every claim on each.
    let mut entries: BTreeMap<u32, Entry> = BTreeMap::new();
    for (body, (thunks, proposals)) in proposals(&*env, &inputs.sites, &limits, &mut out) {
        let entry = entries.entry(body).or_default();
        entry.add_thunks(&thunks);
        entry.proposals = proposals;
    }
    for record in inputs.handlers {
        let entry = entries.entry(record.body).or_default();
        entry.add_thunks(&record.thunks);
        entry.handler = Some(record);
    }
    let mut x87_named = Vec::new();
    let mut asked: BTreeSet<u32> = inputs.starts.iter().copied().collect();
    asked.extend(entries.keys().copied());
    for rva in asked {
        let names = body_names(&*env, rva);
        if let Some(name) = role_among(&names, wide) {
            entries.entry(rva).or_default().name = Some(name);
        } else if !wide
            && let Some((source, name, role)) = names
                .iter()
                .find_map(|(source, name)| Some((*source, name, x87::role_of_name(name)?)))
        {
            x87_named.push((rva, name_identity(source, name), role));
        }
    }
    let mut budget = Budget {
        limit: limits.steps,
        spent: 0,
        left: 0,
    };
    // First pass: the cookie checks, whose mismatch runs judge the reports.
    let mut cookie_not_run: Option<(String, Option<RunLimit>)> = None;
    let mut cookie_certified = false;
    let mut reports: Vec<(u32, Vec<u32>, u32, FailureReport)> = Vec::new();
    for (&rva, entry) in entries.iter_mut() {
        if !entry.is_cookie() {
            continue;
        }
        // Spent: counted where the body is decided.
        let Some(outcome) = budget.certify(env, rva, &CrtHelperKind::SecurityCheckCookie, &[])?
        else {
            continue;
        };
        // The target is taken as the report wherever it lies: requiring a
        // start the function map holds (ruling N3) was measured on
        // 2026-10-23 and loses x86 `__report_gsfailure`, which no x86 map
        // holds (reached by `jmp` only, no `.pdata`): L1 blind x86 1/6
        // from 6/6, L2 blind x86 0 from 8 per toolset. The residual is
        // pinned by `an_x86_check_leaving_for_its_own_cold_code_names_that_code_as_its_report`.
        match &outcome {
            CertificateOutcome::Certified {
                effect: Effect::Observed { abi, .. },
                ..
            } => {
                cookie_certified = true;
                if let HelperExit::ReturnsUnlessCookieMismatch {
                    on_mismatch:
                        MismatchPath::TransfersTo {
                            rva: to, report, ..
                        },
                    ..
                } = &abi.exit
                {
                    let (body, thunks) = env.follow(*to);
                    reports.push((body, thunks, rva, (**report).clone()));
                }
            }
            CertificateOutcome::NotRun { reason, .. } if entry.name.is_some() => {
                cookie_not_run.get_or_insert_with(|| (reason.clone(), outcome.limit()));
            }
            _ => {}
        }
        entry.cookie = Some(outcome);
    }
    // A named check that could not run judges no report when another check
    // certified: a report no certified check reached is then run alone
    // (review M6).
    if cookie_certified {
        cookie_not_run = None;
    }
    for (body, thunks, checker, report) in reports {
        let fresh = !entries.contains_key(&body);
        let entry = entries.entry(body).or_default();
        entry.add_thunks(&thunks);
        if entry.report.is_none() {
            entry.report = Some((checker, report));
        }
        if fresh && let Some(name) = role_among(&body_names(&*env, body), wide) {
            entry.name = Some(name);
        }
    }
    // Second pass: every body.
    for (rva, entry) in entries {
        decide(
            env,
            rva,
            entry,
            wide,
            cookie_not_run
                .as_ref()
                .map(|(why, limit)| (why.as_str(), *limit)),
            &mut budget,
            &mut out,
        )?;
    }
    for (rva, identity, role) in x87_named {
        if budget.spent >= budget.limit {
            budget.left += 1;
            continue;
        }
        let (effect, steps) = env.certify_x87(rva, role)?;
        budget.spent = budget.spent.saturating_add(steps);
        out.x87.push(X87Helper {
            body: HelperBody::InImage {
                rva,
                thunks: Vec::new(),
            },
            role,
            identity,
            effect,
        });
    }
    for &rva in &inputs.x87_takers {
        if out.x87.iter().any(|h| h.is_at(rva)) {
            continue;
        }
        for role in x87::TRIED {
            if budget.spent >= budget.limit {
                budget.left += 1;
                break;
            }
            let (effect, steps) = env.certify_x87(rva, role)?;
            budget.spent = budget.spent.saturating_add(steps);
            // Junk faults whatever it is tried as.
            if matches!(effect, X87Effect::ByName { .. }) {
                break;
            }
            if matches!(effect, X87Effect::Observed(_)) {
                out.x87.push(X87Helper {
                    body: HelperBody::InImage {
                        rva,
                        thunks: Vec::new(),
                    },
                    role,
                    identity: Identity {
                        tier: Tier::Inferred,
                        decided_by: IdentitySource::Anchor {
                            shape: AnchorShape::X87Operand,
                            sites: 0,
                        },
                    },
                    effect,
                });
                break;
            }
        }
    }
    for rva in inputs.record_linkers {
        if budget.spent >= budget.limit {
            budget.left += 1;
            continue;
        }
        let (effect, steps) = env.observe_frame(rva)?;
        budget.spent = budget.spent.saturating_add(steps);
        out.frames
            .extend(effect.map(|effect| FrameHelper { rva, effect }));
    }
    out.x87.sort_by_key(|h| match h.body {
        HelperBody::InImage { rva, .. } => rva,
        HelperBody::Imported { .. } => u32::MAX,
    });
    out.x87.extend(inputs.x87_imports);
    if budget.left > 0 {
        out.partial.push(CrtHelpersPartialReason::StepBudget {
            spent: budget.spent,
            bodies_left: budget.left,
        });
        out.diagnostics.push(Refusal::degraded(
            "certificates",
            format!(
                "the certificates spent {} instructions, the budget of {} (MAX_CRT_HELPER_STEPS_PER_IMAGE): {} bodies were not certified, and the answer is partial",
                budget.spent, budget.limit, budget.left
            ),
            CRT_HELPER_CEILING,
        ));
    }
    for import in inputs.imports {
        // A role's name gives a role only from a CRT or loader library
        // (ruling N2): from any other it is a candidate naming the library.
        if !crt_library(&import.library) {
            let refusal = Refusal::note(
                format!("{} import slot {:#x}", import.kind, import.slot_rva),
                format!(
                    "imported as {}!{}: the name is {}'s, and {} is no CRT or loader library, so its import names no role",
                    import.library, import.name, import.kind, import.library
                ),
                CRT_HELPER_CANDIDATE_REFUSED,
            );
            out.diagnostics.push(refusal.clone());
            out.candidates.push(CrtHelperCandidate {
                rva: import.slot_rva,
                proposed: import.kind,
                shape: AnchorShape::ImportCall,
                anchor_sites: 0,
                refusal,
            });
            continue;
        }
        out.helpers.push(CrtHelper {
            body: HelperBody::Imported {
                slot_rva: import.slot_rva,
                library: import.library,
                name: import.name.clone(),
            },
            identity: name_identity(CrtHelperNameSource::ImportDirectory, &import.name),
            effect: Effect::ByName {
                abi: contract(&import.kind, wide, by_name_exit(&import.kind, None)),
            },
            kind: import.kind,
            anchor_sites: 0,
        });
    }
    out.helpers.sort_by_key(|h| match &h.body {
        HelperBody::InImage { rva, .. } => (0u8, *rva),
        HelperBody::Imported { slot_rva, .. } => (1, *slot_rva),
    });
    Ok(out)
}

/// One body's answer: a helper, a candidate, or nothing.
fn decide(
    env: &mut dyn Env,
    rva: u32,
    entry: Entry,
    wide: bool,
    cookie_not_run: Option<(&str, Option<RunLimit>)>,
    budget: &mut Budget,
    out: &mut CrtHelpers,
) -> Result<(), Cancelled> {
    let anchor_sites = entry.anchor_sites();
    let body = HelperBody::InImage {
        rva,
        thunks: entry.thunks.clone(),
    };
    let helper = |kind: CrtHelperKind, identity: Identity, effect: Effect, sites: u32| CrtHelper {
        body: body.clone(),
        kind,
        identity,
        effect,
        anchor_sites: sites,
    };
    // A name decides the kind.
    if let Some((source, name, kind)) = entry.name.clone() {
        let identity = name_identity(source, &name);
        let (named, limit) = match &kind {
            CrtHelperKind::GsHandlerCheck(_) => {
                let sites = entry.handler.as_ref().map_or(0, |h| h.records);
                out.helpers.push(helper(
                    kind.clone(),
                    identity,
                    Effect::ByName {
                        abi: contract(&kind, wide, HelperExit::HandlerDisposition),
                    },
                    sites,
                ));
                return Ok(());
            }
            CrtHelperKind::SecurityCheckCookie => match entry.cookie {
                Some(outcome) => named_outcome(&kind, rva, wide, outcome),
                None => {
                    budget.left += 1;
                    return Ok(());
                }
            },
            CrtHelperKind::ReportGsFailure => {
                match report_effect(env, rva, &entry, wide, cookie_not_run, budget)? {
                    Some(named) => named,
                    // The budget is spent: counted, never dropped (review I3).
                    None => {
                        budget.left += 1;
                        return Ok(());
                    }
                }
            }
            _ => match budget.certify(env, rva, &kind, &entry.sizes())? {
                Some(outcome) => named_outcome(&kind, rva, wide, outcome),
                None => {
                    budget.left += 1;
                    return Ok(());
                }
            },
        };
        match named {
            Named::Effect(effect, finding) => {
                if let Some(finding) = finding {
                    out.diagnostics.push(finding);
                }
                if let Some(cause) = limit {
                    budget_partial(out, rva, &kind, cause);
                }
                out.helpers
                    .push(helper(kind, identity, effect, anchor_sites));
            }
            Named::Candidate(refusal) => {
                if let Some(cause) = limit {
                    budget_partial(out, rva, &kind, cause);
                }
                out.diagnostics.push(refusal.clone());
                // The name proposed it; an anchor of the body, if any, is
                // only beside it (its sizes were run).
                let shape = entry
                    .proposals
                    .first()
                    .map_or(AnchorShape::Named, |p| p.shape);
                out.candidates.push(CrtHelperCandidate {
                    rva,
                    proposed: kind,
                    shape,
                    anchor_sites,
                    refusal,
                });
            }
        }
        return Ok(());
    }
    // No name: the anchors, family by family.
    let mut last_refusal: Option<(CrtHelperKind, AnchorShape, Refusal)> = None;
    let mut refusals: Vec<Refusal> = Vec::new();
    // A role a sandbox limit kept from a verdict: the candidate's answer is
    // partial (review I2).
    let mut limited: Option<(CrtHelperKind, RunLimit)> = None;
    let mut not_run = false;
    for family in entry.families() {
        for kind in kinds_of(family) {
            let outcome = match (family, &entry.cookie) {
                (Family::Cookie, Some(outcome)) => outcome.clone(),
                (Family::Cookie, None) => {
                    not_run = true;
                    continue;
                }
                _ => match budget.certify(env, rva, kind, &entry.sizes())? {
                    Some(outcome) => outcome,
                    None => {
                        not_run = true;
                        continue;
                    }
                },
            };
            let identity = entry.anchor_identity(family);
            match outcome {
                CertificateOutcome::Certified {
                    kind: got,
                    effect: effect @ Effect::Observed { .. },
                } if got == *kind => {
                    let sites = match &identity.decided_by {
                        IdentitySource::Anchor { sites, .. } => *sites,
                        _ => anchor_sites,
                    };
                    out.helpers.push(helper(got, identity, effect, sites));
                    return Ok(());
                }
                // A tail jump through an import decides a kind on the
                // anchor path only when the import is a CRT or loader
                // library's and its name is the same role (review C1,
                // ruling N2), or the plain probe an aligning one hands on
                // to (ruling N1); else a candidate naming what failed.
                CertificateOutcome::Inferred {
                    kind: got,
                    effect,
                    reached,
                    ..
                } if got == *kind && import_plays(kind, &reached, wide) => {
                    out.helpers
                        .push(helper(got, identity, effect, anchor_sites));
                    return Ok(());
                }
                other => {
                    let shape = match &identity.decided_by {
                        IdentitySource::Anchor { shape, .. } => *shape,
                        _ => AnchorShape::AllocLarge,
                    };
                    let refusal = anchored_refusal(kind, shape, rva, wide, &other);
                    if let Some(cause) = other.limit() {
                        limited.get_or_insert((kind.clone(), cause));
                    }
                    // Held until the body ends as a candidate: a body a
                    // later role certifies carries no refusal (review I4).
                    refusals.push(refusal.clone());
                    // The family's base role is the one proposed: the last
                    // tried.
                    last_refusal = Some((kind.clone(), shape, refusal));
                }
            }
        }
    }
    // No anchor held: a certified check's mismatch target.
    if let Some((_, report)) = &entry.report {
        let mut effect = report.effect.clone();
        if let Some(mine) = budget
            .certify(env, rva, &CrtHelperKind::ReportGsFailure, &[])?
            .and_then(outcome_effect)
        {
            effect = stronger_effect(effect, mine);
        }
        out.helpers.push(helper(
            CrtHelperKind::ReportGsFailure,
            report.identity.clone(),
            effect,
            anchor_sites,
        ));
        return Ok(());
    }
    if not_run && last_refusal.is_none() {
        budget.left += 1;
        return Ok(());
    }
    // No anchor held: a handler shape, the lowest identity.
    if let Some(record) = &entry.handler {
        let kind = CrtHelperKind::GsHandlerCheck(record.kind.clone());
        out.helpers.push(helper(
            kind.clone(),
            Identity {
                tier: Tier::Inferred,
                decided_by: IdentitySource::HandlerShape(record.evidence.clone()),
            },
            Effect::ByName {
                abi: contract(&kind, wide, HelperExit::HandlerDisposition),
            },
            record.records,
        ));
        return Ok(());
    }
    if let Some((proposed, shape, refusal)) = last_refusal {
        for finding in refusals {
            out.diagnostics.push(finding);
        }
        if let Some((kind, cause)) = limited {
            budget_partial(out, rva, &kind, cause);
        }
        out.candidates.push(CrtHelperCandidate {
            rva,
            proposed,
            shape,
            anchor_sites,
            refusal,
        });
    }
    Ok(())
}

/// The effect a body's own certificate gives, for the effect precedence;
/// a refusal or no run gives none.
fn outcome_effect(outcome: CertificateOutcome) -> Option<Effect> {
    match outcome {
        CertificateOutcome::Certified { effect, .. }
        | CertificateOutcome::Inferred { effect, .. } => Some(effect),
        _ => None,
    }
}

/// A named failure report: judged by a certified check's mismatch run when
/// one reached it (its own run alone may add an observed effect, or a
/// refutation); by name with `PE0335` when the image's check could not be
/// run; else by its own certificate. `None` when the step budget is spent.
/// With it, the sandbox limit that kept the judgement from a verdict, if
/// one did.
fn report_effect(
    env: &mut dyn Env,
    rva: u32,
    entry: &Entry,
    wide: bool,
    cookie_not_run: Option<(&str, Option<RunLimit>)>,
    budget: &mut Budget,
) -> Result<Option<(Named, Option<RunLimit>)>, Cancelled> {
    let kind = CrtHelperKind::ReportGsFailure;
    if let Some((_, report)) = &entry.report {
        let alone = budget.certify(env, rva, &kind, &[])?;
        let mut effect = report.effect.clone();
        let mut finding = None;
        if let Some(outcome) = alone {
            if let CertificateOutcome::Certified {
                effect: Effect::Refuted { .. },
                ..
            } = &outcome
            {
                finding = outcome.finding(&subject(&kind, rva));
            }
            // The check's own judgement first: a refusal of the report run
            // alone (an unlisted stop) adds nothing to it.
            if let Some(mine) = outcome_effect(outcome) {
                effect = stronger_effect(effect, mine);
            }
        }
        return Ok(Some((Named::Effect(effect, finding), None)));
    }
    if let Some((reason, limit)) = cookie_not_run {
        let why = format!("the cookie check that would judge it could not run: {reason}");
        return Ok(Some((
            Named::Effect(
                Effect::ByName {
                    abi: contract(&kind, wide, by_name_exit(&kind, Some(&why))),
                },
                Some(Refusal::degraded(
                    subject(&kind, rva),
                    format!("named {kind}; {why}; the effect is the role's contract by name"),
                    CRT_HELPER_CERTIFICATE_BUDGET,
                )),
            ),
            limit,
        )));
    }
    Ok(budget
        .certify(env, rva, &kind, &[])?
        .map(|outcome| named_outcome(&kind, rva, wide, outcome)))
}

#[cfg(test)]
mod tests;
