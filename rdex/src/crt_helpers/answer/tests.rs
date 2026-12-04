//! The assembly's precedence rows, codes and caps, over a table `Env`:
//! names, thunks and certificate outcomes are stated per test, so each
//! row is held without an image.

use std::collections::{HashMap, HashSet};

use super::*;
use crate::crt_helpers::{CertificateRun, RunInputs, ShapeEvidence};
use crate::pe_exception::HandlerKind;

const WIDE: bool = true;

fn run(steps: u64, ending: RunEnding) -> CertificateRun {
    CertificateRun {
        inputs: RunInputs {
            label: "run".to_string(),
            registers: Vec::new(),
            sp: 0,
            stack_limit: 0,
            cookie: None,
        },
        ending,
        observed: ObservedAbi::default(),
        steps,
        encodings: Vec::new(),
        uncovered: Vec::new(),
    }
}

fn observed(kind: CrtHelperKind) -> CertificateOutcome {
    CertificateOutcome::Certified {
        effect: Effect::Observed {
            abi: contract(&kind, WIDE, HelperExit::Returns),
            runs: vec![run(50, RunEnding::Returned)],
        },
        kind,
    }
}

fn refuted(kind: CrtHelperKind) -> CertificateOutcome {
    CertificateOutcome::Certified {
        effect: Effect::Refuted {
            observed: ObservedAbi::default(),
            contract: contract(&kind, WIDE, HelperExit::Returns),
            why: "the run `size 0x7000` changed [\"rbx\"]".to_string(),
            runs: vec![run(50, RunEnding::Returned)],
        },
        kind,
    }
}

fn refused() -> CertificateOutcome {
    CertificateOutcome::Refused {
        refusal: CertificateRefusal {
            run: "size 0x7000".to_string(),
            why: "it never touched the stack page".to_string(),
            runs: vec![run(50, RunEnding::Returned)],
        },
    }
}

fn stopped_by_its_budget() -> CertificateOutcome {
    CertificateOutcome::Refused {
        refusal: CertificateRefusal {
            run: "size 0x7000".to_string(),
            why: "it did not return".to_string(),
            runs: vec![run(
                4096,
                RunEnding::Limit {
                    limit: RunLimit::Steps,
                    why: "the step budget (4096 instructions)".to_string(),
                },
            )],
        },
    }
}

/// No run: an input the image does not state.
fn not_run(reason: &str) -> CertificateOutcome {
    CertificateOutcome::NotRun {
        reason: reason.to_string(),
        cause: crate::crt_helpers::NotRunCause::MissingInput,
    }
}

/// No run: the sandbox had no room.
fn no_room(reason: &str) -> CertificateOutcome {
    CertificateOutcome::NotRun {
        reason: reason.to_string(),
        cause: crate::crt_helpers::NotRunCause::Limit(RunLimit::Room),
    }
}

/// A certified cookie check at `checker` whose mismatch run left for `to`,
/// judged with `effect`.
fn check_leaving_for(checker: u32, to: u32, effect: Effect) -> CertificateOutcome {
    let kind = CrtHelperKind::SecurityCheckCookie;
    CertificateOutcome::Certified {
        effect: Effect::Observed {
            abi: contract(
                &kind,
                WIDE,
                HelperExit::ReturnsUnlessCookieMismatch {
                    cookie_va: 0x1_4000_3000,
                    on_mismatch: MismatchPath::TransfersTo {
                        rva: to,
                        ending: RunEnding::FastFail { code: 2 },
                        report: Box::new(FailureReport {
                            identity: Identity {
                                tier: Tier::Inferred,
                                decided_by: IdentitySource::MismatchTarget {
                                    checker_rva: checker,
                                },
                            },
                            effect,
                        }),
                    },
                },
            ),
            runs: vec![run(30, RunEnding::Returned)],
        },
        kind,
    }
}

fn report_observed() -> Effect {
    Effect::Observed {
        abi: contract(
            &CrtHelperKind::ReportGsFailure,
            WIDE,
            HelperExit::NoReturnObserved {
                ending: RunEnding::FastFail { code: 2 },
            },
        ),
        runs: vec![run(10, RunEnding::FastFail { code: 2 })],
    }
}

fn report_by_name() -> Effect {
    Effect::ByName {
        abi: contract(
            &CrtHelperKind::ReportGsFailure,
            WIDE,
            HelperExit::Unresolved {
                reached: "KERNEL32.dll!RtlCaptureContext".to_string(),
            },
        ),
    }
}

#[derive(Default)]
struct Fake {
    names: HashMap<u32, Vec<(CrtHelperNameSource, String)>>,
    stubs: HashSet<u32>,
    jumps: HashMap<u32, u32>,
    outcomes: HashMap<(u32, CrtHelperKind), CertificateOutcome>,
    calls: Vec<(u32, CrtHelperKind, Vec<u64>)>,
    cancel_at: Option<usize>,
}

impl Fake {
    fn name(mut self, rva: u32, name: &str) -> Self {
        self.names
            .entry(rva)
            .or_default()
            .push((CrtHelperNameSource::Symbols, name.to_string()));
        self
    }

    fn outcome(mut self, rva: u32, kind: CrtHelperKind, outcome: CertificateOutcome) -> Self {
        self.outcomes.insert((rva, kind), outcome);
        self
    }

    fn kinds_run(&self) -> Vec<(u32, CrtHelperKind)> {
        self.calls.iter().map(|(r, k, _)| (*r, k.clone())).collect()
    }
}

impl Env for Fake {
    fn wide(&self) -> bool {
        WIDE
    }

    fn names_at(&self, rva: u32) -> Vec<(CrtHelperNameSource, String)> {
        self.names.get(&rva).cloned().unwrap_or_default()
    }

    fn is_import_stub(&self, rva: u32) -> bool {
        self.stubs.contains(&rva)
    }

    fn follow(&self, rva: u32) -> (u32, Vec<u32>) {
        let mut at = rva;
        let mut thunks = Vec::new();
        while let Some(&next) = self.jumps.get(&at) {
            thunks.push(at);
            at = next;
        }
        (at, thunks)
    }

    fn certify(
        &mut self,
        rva: u32,
        kind: &CrtHelperKind,
        sizes: &[u64],
    ) -> Result<CertificateOutcome, Cancelled> {
        if self.cancel_at == Some(self.calls.len()) {
            return Err(Cancelled);
        }
        self.calls.push((rva, kind.clone(), sizes.to_vec()));
        Ok(self
            .outcomes
            .get(&(rva, kind.clone()))
            .cloned()
            .unwrap_or_else(refused))
    }

    fn certify_x87(
        &mut self,
        _rva: u32,
        _role: super::X87Role,
    ) -> Result<(super::X87Effect, u64), Cancelled> {
        unreachable!("no name here is an x87 helper's")
    }

    fn observe_frame(&mut self, _rva: u32) -> Result<(Option<super::FrameEffect>, u64), Cancelled> {
        unreachable!("no function here is proposed as a frame helper")
    }
}

fn site(shape: AnchorShape, family: Family, target: u32, size: Option<u64>) -> Site {
    Site {
        shape,
        family,
        at: 0x9000,
        target,
        size,
    }
}

fn probe_sites(target: u32, n: usize, size: u64) -> Vec<Site> {
    (0..n)
        .map(|_| {
            site(
                AnchorShape::AllocLarge,
                Family::Balanced,
                target,
                Some(size),
            )
        })
        .collect()
}

fn answer(env: &mut Fake, inputs: Inputs) -> CrtHelpers {
    assemble(env, inputs, Limits::IMAGE).expect("not cancelled")
}

fn codes(answer: &CrtHelpers) -> Vec<&'static str> {
    answer.diagnostics.iter().map(|r| r.code).collect()
}

const STACK: CrtHelperKind = CrtHelperKind::StackProbe;
const COOKIE: CrtHelperKind = CrtHelperKind::SecurityCheckCookie;
const REPORT: CrtHelperKind = CrtHelperKind::ReportGsFailure;

// ----- identity precedence -----

#[test]
fn a_name_decides_the_kind_before_an_anchor_and_the_anchor_sizes_are_run() {
    let mut env = Fake::default()
        .name(0x1000, "__chkstk")
        .outcome(0x1000, STACK, observed(STACK));
    let mut sites = probe_sites(0x1000, 2, 0x2000);
    sites.extend(probe_sites(0x1000, 1, 0x8000));
    let got = answer(
        &mut env,
        Inputs {
            sites,
            ..Inputs::default()
        },
    );
    let helper = got.at(0x1000).expect("answered");
    assert_eq!(helper.kind, STACK);
    assert_eq!(
        helper.identity,
        Identity {
            tier: Tier::Proven,
            decided_by: IdentitySource::Name {
                source: CrtHelperNameSource::Symbols,
                name: "__chkstk".to_string()
            }
        }
    );
    assert_eq!(helper.anchor_sites, 3);
    assert!(matches!(helper.effect, Effect::Observed { .. }));
    assert_eq!(env.calls, vec![(0x1000, STACK, vec![0x2000, 0x8000])]);
    assert!(got.partial.is_empty() && got.diagnostics.is_empty());
}

#[test]
fn an_anchor_decides_before_a_mismatch_target_and_a_mismatch_target_before_nothing() {
    // An anchored check at 0x1100 whose mismatch leaves through the ILT
    // stub 0x1300 for the report at 0x1310; a probe at 0x1000.
    let mut env = Fake::default()
        .outcome(0x1000, STACK, observed(STACK))
        .outcome(
            0x1100,
            COOKIE,
            check_leaving_for(0x1100, 0x1300, report_by_name()),
        );
    env.jumps.insert(0x1300, 0x1310);
    let mut sites = probe_sites(0x1000, 4, 0x3000);
    sites.push(site(AnchorShape::CookieSlot, Family::Cookie, 0x1100, None));
    let got = answer(
        &mut env,
        Inputs {
            sites,
            ..Inputs::default()
        },
    );
    let probe = got.at(0x1000).expect("the probe");
    assert_eq!(
        probe.identity,
        Identity {
            tier: Tier::Inferred,
            decided_by: IdentitySource::Anchor {
                shape: AnchorShape::AllocLarge,
                sites: 4
            }
        }
    );
    let check = got.at(0x1100).expect("the check");
    assert_eq!(check.kind, COOKIE);
    let report = got.at(0x1300).expect("the report, through its stub");
    assert_eq!(
        report.body,
        HelperBody::InImage {
            rva: 0x1310,
            thunks: vec![0x1300]
        }
    );
    assert_eq!(report.kind, REPORT);
    assert_eq!(
        report.identity.decided_by,
        IdentitySource::MismatchTarget {
            checker_rva: 0x1100
        }
    );
    // Its own run alone was refused: the check's judgement stands.
    assert!(matches!(report.effect, Effect::ByName { .. }));
}

#[test]
fn a_handler_shape_is_the_lowest_identity_and_a_name_outranks_it() {
    let record = |body: u32, kind: HandlerKind| HandlerRecord {
        body,
        thunks: vec![],
        kind,
        evidence: ShapeEvidence::BuiltInTable { toolset: "14.51" },
        records: 6,
    };
    let mut env = Fake::default().name(0x2000, "__GSHandlerCheck_SEH");
    let got = answer(
        &mut env,
        Inputs {
            handlers: vec![
                record(0x1000, HandlerKind::GsHandlerCheck),
                record(0x2000, HandlerKind::GsHandlerCheckSeh),
            ],
            ..Inputs::default()
        },
    );
    let shaped = got.at(0x1000).expect("by shape");
    assert_eq!(
        shaped.identity,
        Identity {
            tier: Tier::Inferred,
            decided_by: IdentitySource::HandlerShape(ShapeEvidence::BuiltInTable {
                toolset: "14.51"
            })
        }
    );
    assert_eq!(shaped.anchor_sites, 6);
    let named = got.at(0x2000).expect("by name");
    assert!(matches!(
        named.identity.decided_by,
        IdentitySource::Name { .. }
    ));
    for helper in [shaped, named] {
        match &helper.effect {
            Effect::ByName { abi } => assert_eq!(abi.exit, HelperExit::HandlerDisposition),
            other => panic!("{other:?}"),
        }
    }
    // A handler is never run.
    assert!(env.calls.is_empty());
}

// ----- effect precedence -----

#[test]
fn observed_outranks_by_name_and_refuted_outranks_both() {
    let by_name = report_by_name();
    let seen = report_observed();
    let no = match refuted(REPORT) {
        CertificateOutcome::Certified { effect, .. } => effect,
        _ => unreachable!(),
    };
    assert_eq!(stronger_effect(by_name.clone(), seen.clone()), seen);
    assert_eq!(stronger_effect(seen.clone(), by_name.clone()), seen);
    assert_eq!(stronger_effect(seen.clone(), no.clone()), no);
    assert_eq!(stronger_effect(no.clone(), seen), no);
    assert_eq!(stronger_effect(by_name.clone(), no.clone()), no);
    assert_eq!(stronger_effect(by_name.clone(), by_name.clone()), by_name);
}

#[test]
fn a_named_report_judged_by_name_takes_the_observed_effect_of_its_own_run() {
    let mut env = Fake::default()
        .name(0x1100, "__security_check_cookie")
        .name(0x1200, "__report_gsfailure")
        .outcome(
            0x1100,
            COOKIE,
            check_leaving_for(0x1100, 0x1200, report_by_name()),
        )
        .outcome(0x1200, REPORT, observed(REPORT));
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x1100, 0x1200],
            ..Inputs::default()
        },
    );
    let report = got.at(0x1200).expect("the report");
    assert!(matches!(
        report.identity.decided_by,
        IdentitySource::Name { .. }
    ));
    assert!(matches!(report.effect, Effect::Observed { .. }));
}

#[test]
fn a_refuted_effect_is_kept_whatever_the_name_says_and_reports_no_abi() {
    let mut env = Fake::default()
        .name(0x1000, "__chkstk")
        .outcome(0x1000, STACK, refuted(STACK));
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x1000],
            ..Inputs::default()
        },
    );
    let helper = got.at(0x1000).expect("answered, its identity kept");
    assert!(matches!(
        helper.identity.decided_by,
        IdentitySource::Name { .. }
    ));
    assert!(matches!(helper.effect, Effect::Refuted { .. }));
    assert_eq!(helper.effect.usable_abi(), None);
    assert_eq!(codes(&got), vec![CRT_HELPER_NAME_DISAGREES]);
}

#[test]
fn a_named_body_its_certificate_refuses_is_refuted_with_pe0333() {
    let mut env = Fake::default().name(0x1000, "__chkstk");
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x1000],
            ..Inputs::default()
        },
    );
    let helper = got.at(0x1000).expect("answered");
    match &helper.effect {
        Effect::Refuted { why, .. } => assert!(why.contains("never touched"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(codes(&got), vec![CRT_HELPER_NAME_DISAGREES]);
    assert!(got.candidates.is_empty());
}

// ----- codes -----

#[test]
fn an_anchored_body_whose_certificate_does_not_hold_is_a_candidate_with_pe0332() {
    let mut env = Fake::default().outcome(0x2000, STACK, refuted(STACK));
    let mut sites = probe_sites(0x1000, 1, 0x2000);
    sites.extend(probe_sites(0x2000, 1, 0x2000));
    let got = answer(
        &mut env,
        Inputs {
            sites,
            ..Inputs::default()
        },
    );
    assert!(got.helpers.is_empty(), "{:?}", got.helpers);
    let rvas: Vec<u32> = got.candidates.iter().map(|c| c.rva).collect();
    assert_eq!(rvas, vec![0x1000, 0x2000]);
    for candidate in &got.candidates {
        assert_eq!(candidate.refusal.code, CRT_HELPER_CANDIDATE_REFUSED);
        assert_eq!(candidate.proposed, STACK);
        assert_eq!(candidate.shape, AnchorShape::AllocLarge);
    }
    assert_eq!(
        codes(&got),
        vec![CRT_HELPER_CANDIDATE_REFUSED, CRT_HELPER_CANDIDATE_REFUSED]
    );
    assert!(got.partial.is_empty());
}

#[test]
fn a_certificate_the_sandbox_cannot_run_is_pe0335_and_partial() {
    let mut env = Fake::default()
        .name(0x1000, "_chkstk_named_elsewhere")
        .name(0x3000, "__chkstk")
        .outcome(0x1000, STACK, no_room("the sandbox cannot be laid"))
        .outcome(0x2000, STACK, stopped_by_its_budget())
        .outcome(0x3000, STACK, no_room("the sandbox cannot be laid"));
    let mut sites = probe_sites(0x1000, 1, 0x2000);
    sites.extend(probe_sites(0x2000, 1, 0x2000));
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x3000],
            sites,
            ..Inputs::default()
        },
    );
    // Anchored: candidates, coded PE0335.
    assert_eq!(got.candidates.len(), 2);
    assert!(
        got.candidates
            .iter()
            .all(|c| c.refusal.code == CRT_HELPER_CERTIFICATE_BUDGET)
    );
    // Named: answered by name, coded PE0335, the reason kept.
    let named = got.at(0x3000).expect("named");
    assert!(matches!(named.effect, Effect::ByName { .. }));
    let finding = got
        .diagnostics
        .iter()
        .find(|r| r.subject.ends_with("0x3000"))
        .expect("its finding");
    assert_eq!(finding.code, CRT_HELPER_CERTIFICATE_BUDGET);
    assert!(finding.message.contains("the sandbox cannot be laid"));
    // Each is undetermined because of a limit: partial (review I2).
    let partial: Vec<(u32, RunLimit)> = got
        .partial
        .iter()
        .map(|p| match p {
            CrtHelpersPartialReason::CertificateBudget { rva, cause, .. } => (*rva, *cause),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        partial,
        vec![
            (0x1000, RunLimit::Room),
            (0x2000, RunLimit::Steps),
            (0x3000, RunLimit::Room)
        ]
    );
}

#[test]
fn a_missing_input_is_pe0335_and_a_complete_answer() {
    let mut env = Fake::default().name(0x3000, "__chkstk").outcome(
        0x3000,
        STACK,
        not_run("the image states no SecurityCookie"),
    );
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x3000],
            ..Inputs::default()
        },
    );
    assert!(matches!(
        got.at(0x3000).map(|h| &h.effect),
        Some(Effect::ByName { .. })
    ));
    assert_eq!(
        got.diagnostics.by_code(CRT_HELPER_CERTIFICATE_BUDGET).len(),
        1
    );
    assert!(got.partial.is_empty(), "{:?}", got.partial);
}

/// A run the sandbox's checked arithmetic stopped (review I2).
fn stopped_by_arithmetic() -> CertificateOutcome {
    CertificateOutcome::Refused {
        refusal: CertificateRefusal {
            run: "size 0x7000".to_string(),
            why: "it did not return".to_string(),
            runs: vec![run(
                12,
                RunEnding::Limit {
                    limit: RunLimit::Arithmetic,
                    why: "the sentinel's offset in its page cannot be computed".to_string(),
                },
            )],
        },
    }
}

#[test]
fn a_run_stopped_by_a_sandbox_limit_is_pe0335_and_partial_named_or_anchored() {
    let mut env = Fake::default()
        .name(0x1000, "__chkstk")
        .outcome(0x1000, STACK, stopped_by_arithmetic())
        .outcome(0x2000, STACK, stopped_by_its_budget());
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x1000],
            sites: probe_sites(0x2000, 1, 0x2000),
            ..Inputs::default()
        },
    );
    // Neither is a verdict on the body: no PE0333, both PE0335, partial.
    assert!(
        got.diagnostics
            .by_code(CRT_HELPER_NAME_DISAGREES)
            .is_empty(),
        "{:?}",
        got.diagnostics
    );
    assert_eq!(
        got.diagnostics.by_code(CRT_HELPER_CERTIFICATE_BUDGET).len(),
        2
    );
    let rvas: Vec<u32> = got.candidates.iter().map(|c| c.rva).collect();
    assert_eq!(rvas, vec![0x1000, 0x2000]);
    // The named body had no anchor: its name proposed it (S4: it was
    // labelled `AllocLarge`, which the fuzz oracle's per-shape cap caught).
    assert_eq!(got.candidates[0].shape, AnchorShape::Named);
    assert_ne!(got.candidates[1].shape, AnchorShape::Named);
    assert_eq!(
        got.partial,
        vec![
            CrtHelpersPartialReason::CertificateBudget {
                rva: 0x1000,
                kind: STACK,
                cause: RunLimit::Arithmetic
            },
            CrtHelpersPartialReason::CertificateBudget {
                rva: 0x2000,
                kind: STACK,
                cause: RunLimit::Steps
            },
        ]
    );
}

#[test]
fn a_named_report_another_check_certified_beside_one_that_could_not_run_is_run_alone() {
    // Review M6: one named check certified (its mismatch reached 0x1200),
    // another could not run; the named report at 0x1300 no check reached
    // is judged by its own certificate, not by the check that did not run.
    let mut env = Fake::default()
        .name(0x1100, "__security_check_cookie")
        .name(0x1150, "__security_check_cookie")
        .name(0x1300, "__report_gsfailure")
        .outcome(
            0x1100,
            COOKIE,
            check_leaving_for(0x1100, 0x1200, report_observed()),
        )
        .outcome(0x1150, COOKIE, not_run("the run could not be laid"))
        .outcome(0x1300, REPORT, observed(REPORT));
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x1100, 0x1150, 0x1300],
            ..Inputs::default()
        },
    );
    let report = got.at(0x1300).expect("the named report");
    assert!(
        matches!(report.effect, Effect::Observed { .. }),
        "{:?}",
        report.effect
    );
    assert!(env.kinds_run().contains(&(0x1300, REPORT)));
}

#[test]
fn a_named_body_certified_as_another_kind_keeps_its_runs() {
    // Review M5.
    let mut env = Fake::default().name(0x1000, "__chkstk").outcome(
        0x1000,
        STACK,
        observed(CrtHelperKind::AllocaProbe),
    );
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x1000],
            ..Inputs::default()
        },
    );
    match &got.at(0x1000).expect("answered").effect {
        Effect::Refuted { runs, why, .. } => {
            assert!(why.contains("AllocaProbe"), "{why}");
            assert_eq!(runs.len(), 1, "the runs that showed it");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_named_report_whose_check_could_not_run_is_by_name_with_pe0335() {
    let why = "the image states no SecurityCookie";
    let mut env = Fake::default()
        .name(0x1100, "__security_check_cookie")
        .name(0x1200, "__report_gsfailure")
        .outcome(0x1100, COOKIE, not_run(why));
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x1100, 0x1200],
            ..Inputs::default()
        },
    );
    for rva in [0x1100, 0x1200] {
        let helper = got.at(rva).expect("answered by name");
        assert_eq!(helper.identity.tier, Tier::Proven);
        assert!(matches!(helper.effect, Effect::ByName { .. }));
    }
    let findings = got.diagnostics.by_code(CRT_HELPER_CERTIFICATE_BUDGET);
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|f| f.message.contains(why)));
    // The report is not run alone: its check could not judge it.
    assert_eq!(env.kinds_run(), vec![(0x1100, COOKIE)]);
}

#[test]
fn the_alloca_family_tries_the_aligning_probes_first() {
    let mut env = Fake::default().outcome(
        0x1000,
        CrtHelperKind::AllocaProbe,
        observed(CrtHelperKind::AllocaProbe),
    );
    let got = answer(
        &mut env,
        Inputs {
            sites: vec![site(
                AnchorShape::AllocaNoSub,
                Family::Alloca,
                0x1000,
                Some(0x2000),
            )],
            ..Inputs::default()
        },
    );
    assert_eq!(
        env.kinds_run(),
        vec![
            (0x1000, CrtHelperKind::AllocaProbeAligned { align: 16 }),
            (0x1000, CrtHelperKind::AllocaProbeAligned { align: 8 }),
            (0x1000, CrtHelperKind::AllocaProbe),
        ]
    );
    assert_eq!(
        got.at(0x1000).map(|h| h.kind.clone()),
        Some(CrtHelperKind::AllocaProbe)
    );
    // The body certified: the refusals of the roles tried before it are
    // no finding about it (review I4).
    assert!(codes(&got).is_empty(), "{:?}", got.diagnostics);
}

#[test]
fn a_body_no_role_of_its_family_certifies_carries_each_refusal() {
    let mut env = Fake::default();
    let got = answer(
        &mut env,
        Inputs {
            sites: vec![site(
                AnchorShape::AllocaNoSub,
                Family::Alloca,
                0x1000,
                Some(0x2000),
            )],
            ..Inputs::default()
        },
    );
    assert!(got.helpers.is_empty());
    assert_eq!(got.candidates.len(), 1);
    assert_eq!(got.candidates[0].proposed, CrtHelperKind::AllocaProbe);
    assert_eq!(codes(&got), vec![CRT_HELPER_CANDIDATE_REFUSED; 3]);
}

// ----- caps -----

#[test]
fn each_shape_keeps_its_cap_ranked_by_size_then_sites_and_says_so() {
    let mut sites = Vec::new();
    // A page or more first, whatever the sites; then the most sites.
    sites.push(site(
        AnchorShape::AllocaNoSub,
        Family::Alloca,
        0x1000,
        Some(0x2000),
    ));
    for _ in 0..5 {
        sites.push(site(
            AnchorShape::AllocaNoSub,
            Family::Alloca,
            0x2000,
            Some(0x10),
        ));
    }
    for _ in 0..2 {
        sites.push(site(
            AnchorShape::AllocaNoSub,
            Family::Alloca,
            0x3000,
            Some(0x10),
        ));
    }
    let mut env = Fake::default();
    let got = assemble(
        &mut env,
        Inputs {
            sites,
            ..Inputs::default()
        },
        Limits {
            per_shape: 2,
            steps: u64::MAX,
        },
    )
    .expect("not cancelled");
    let run: BTreeSet<u32> = env.calls.iter().map(|(r, ..)| *r).collect();
    assert_eq!(run, BTreeSet::from([0x1000, 0x2000]));
    assert_eq!(
        got.partial,
        vec![CrtHelpersPartialReason::CandidateCap {
            shape: AnchorShape::AllocaNoSub,
            proposed: 3,
            kept: 2
        }]
    );
    assert_eq!(got.diagnostics.by_code(CRT_HELPER_CEILING).len(), 1);
}

#[test]
fn the_small_size_shape_keeps_a_quarter_of_the_cap() {
    let sites: Vec<Site> = (0..3u32)
        .map(|k| {
            site(
                AnchorShape::SmallN,
                Family::Balanced,
                0x1000 + 0x100 * k,
                Some(0x800),
            )
        })
        .collect();
    let mut env = Fake::default();
    let got = assemble(
        &mut env,
        Inputs {
            sites,
            ..Inputs::default()
        },
        Limits {
            per_shape: 8,
            steps: u64::MAX,
        },
    )
    .expect("not cancelled");
    assert_eq!(env.calls.len(), 2);
    assert_eq!(
        got.partial,
        vec![CrtHelpersPartialReason::CandidateCap {
            shape: AnchorShape::SmallN,
            proposed: 3,
            kept: 2
        }]
    );
}

#[test]
fn the_step_budget_leaves_bodies_unrun_and_says_so() {
    let mut env = Fake::default()
        .name(0x1000, "__chkstk")
        .name(0x2000, "__chkstk")
        .name(0x3000, "__chkstk")
        .outcome(0x1000, STACK, observed(STACK))
        .outcome(0x2000, STACK, observed(STACK))
        .outcome(0x3000, STACK, observed(STACK));
    let got = assemble(
        &mut env,
        Inputs {
            starts: vec![0x1000, 0x2000, 0x3000],
            ..Inputs::default()
        },
        Limits {
            per_shape: 32,
            steps: 60,
        },
    )
    .expect("not cancelled");
    // 50 steps each: the second starts under the budget, the third does not.
    assert_eq!(env.calls.len(), 2);
    assert_eq!(got.helpers.len(), 2);
    assert!(got.at(0x3000).is_none());
    assert_eq!(
        got.partial,
        vec![CrtHelpersPartialReason::StepBudget {
            spent: 100,
            bodies_left: 1
        }]
    );
    assert_eq!(got.diagnostics.by_code(CRT_HELPER_CEILING).len(), 1);
}

#[test]
fn a_named_report_the_spent_budget_leaves_unrun_is_counted_not_dropped() {
    // The probe spends the budget; the named report is the last body and
    // no certified check reached it (review I3).
    let mut env = Fake::default()
        .name(0x1000, "__chkstk")
        .name(0x2000, "__report_gsfailure")
        .outcome(0x1000, STACK, observed(STACK));
    let got = assemble(
        &mut env,
        Inputs {
            starts: vec![0x1000, 0x2000],
            ..Inputs::default()
        },
        Limits {
            per_shape: 32,
            steps: 40,
        },
    )
    .expect("not cancelled");
    assert_eq!(env.kinds_run(), vec![(0x1000, STACK)]);
    assert!(got.at(0x2000).is_none());
    assert_eq!(
        got.partial,
        vec![CrtHelpersPartialReason::StepBudget {
            spent: 50,
            bodies_left: 1
        }]
    );
    assert_eq!(got.diagnostics.by_code(CRT_HELPER_CEILING).len(), 1);
}

#[test]
fn a_scan_past_its_byte_budget_is_partial() {
    let got = answer(
        &mut Fake::default(),
        Inputs {
            scan_capped: Some(0x1234),
            ..Inputs::default()
        },
    );
    assert_eq!(
        got.partial,
        vec![CrtHelpersPartialReason::ScanBudget { decoded: 0x1234 }]
    );
    assert_eq!(codes(&got), vec![CRT_HELPER_CEILING]);
}

// ----- bodies -----

#[test]
fn imports_are_answered_by_name_after_the_bodies_and_a_jmp_iat_stub_is_no_body() {
    let mut env = Fake::default()
        .name(0x1000, "__chkstk")
        .name(0x1800, "__chkstk")
        .outcome(0x1000, STACK, observed(STACK));
    env.stubs.insert(0x1800);
    // A site through the stub proposes nothing: the helper is the import.
    let mut sites = probe_sites(0x1800, 3, 0x2000);
    sites.extend(probe_sites(0x1000, 1, 0x2000));
    let got = answer(
        &mut env,
        Inputs {
            starts: vec![0x1000, 0x1800],
            sites,
            imports: vec![NamedImport {
                slot_rva: 0x500,
                library: "ntdll.dll".to_string(),
                name: "__chkstk".to_string(),
                kind: STACK,
            }],
            ..Inputs::default()
        },
    );
    assert_eq!(got.helpers.len(), 2);
    assert!(matches!(
        got.helpers[0].body,
        HelperBody::InImage { rva: 0x1000, .. }
    ));
    let import = &got.helpers[1];
    assert_eq!(
        import.body,
        HelperBody::Imported {
            slot_rva: 0x500,
            library: "ntdll.dll".to_string(),
            name: "__chkstk".to_string()
        }
    );
    assert_eq!(
        import.identity.decided_by,
        IdentitySource::Name {
            source: CrtHelperNameSource::ImportDirectory,
            name: "__chkstk".to_string()
        }
    );
    assert!(matches!(import.effect, Effect::ByName { .. }));
    assert!(got.at(0x1800).is_none());
    assert_eq!(env.kinds_run(), vec![(0x1000, STACK)]);
}

/// Ruling N2: an import gives a role by its name only from a CRT or loader
/// library; from any other it is a `PE0332` candidate naming the library.
#[test]
fn an_import_of_a_role_name_from_no_crt_library_is_a_candidate_naming_it() {
    let import = |library: &str| NamedImport {
        slot_rva: 0x500,
        library: library.to_string(),
        name: "__chkstk".to_string(),
        kind: STACK,
    };
    let got = answer(
        &mut Fake::default(),
        Inputs {
            imports: vec![import("evil.dll")],
            ..Inputs::default()
        },
    );
    assert!(got.helpers.is_empty(), "{:?}", got.helpers);
    assert_eq!(got.candidates.len(), 1);
    let candidate = &got.candidates[0];
    assert_eq!(
        (candidate.rva, &candidate.proposed, candidate.shape),
        (0x500, &STACK, AnchorShape::ImportCall)
    );
    assert_eq!(candidate.refusal.code, CRT_HELPER_CANDIDATE_REFUSED);
    assert!(
        candidate.refusal.message.contains("evil.dll"),
        "{}",
        candidate.refusal.message
    );
    assert_eq!(codes(&got), vec![CRT_HELPER_CANDIDATE_REFUSED]);
    assert!(got.partial.is_empty());
    // The loader's is a helper by name.
    let got = answer(
        &mut Fake::default(),
        Inputs {
            imports: vec![import("NTDLL.DLL")],
            ..Inputs::default()
        },
    );
    assert_eq!(got.helpers.len(), 1);
    assert!(got.candidates.is_empty());
}

#[test]
fn a_cancel_ends_the_answer() {
    let mut env = Fake {
        cancel_at: Some(0),
        ..Fake::default()
    }
    .name(0x1000, "__chkstk");
    let got = assemble(
        &mut env,
        Inputs {
            starts: vec![0x1000],
            ..Inputs::default()
        },
        Limits::IMAGE,
    );
    assert!(got.is_err());
}
