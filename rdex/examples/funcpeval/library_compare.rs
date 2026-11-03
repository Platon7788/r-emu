//! S2 library/oracle comparison. The frozen laboratory is run on a map
//! containing only the pre-discovery seeds; it never calls library discovery.
use super::{
    Sample, Truth, x86_recall, x86_recall_fin, x86_recall_h9, x86_recall_nocf, x86_recall_nocfk,
};
use rdex::function_map::{
    Candidate, CandidateReason, Evidence, Function, FunctionMap, X86DiscoveryTrace,
};
use rdex::pe_image::PeImage;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

#[cfg(feature = "serde")]
fn seed_function(start: u32, evidence: &[Evidence]) -> Value {
    json!({"start":start,"extent":null,"fragments":[],
        "name":rdex::function_map::Name::Synthetic,
        "source":rdex::function_map::NameSource::Address,
        "aliases":[],"evidence":evidence,"code":rdex::function_map::FunctionCode::Native})
}

#[cfg(feature = "serde")]
pub(super) fn seed_map(map: &FunctionMap) -> anyhow::Result<FunctionMap> {
    if map.is_64_bit() {
        return Ok(map.clone());
    }
    let trace = map
        .x86_discovery_trace()
        .ok_or_else(|| anyhow::anyhow!("a fresh pre-discovery seed trace is required"))?;
    let mut wire = serde_json::to_value(map)?;
    // Construct roots from the table captured before discovery. No start or
    // evidence from the post-discovery function rows can become an oracle seed.
    wire["functions"] = json!(
        trace
            .seeds
            .iter()
            .map(|(&start, evidence)| seed_function(start, evidence))
            .collect::<Vec<_>>()
    );
    wire["candidates"] = json!([]);
    Ok(serde_json::from_value(wire)?)
}
#[cfg(not(feature = "serde"))]
pub(super) fn seed_map(map: &FunctionMap) -> anyhow::Result<FunctionMap> {
    if map.is_64_bit() {
        return Ok(map.clone());
    }
    anyhow::bail!("frozen comparison requires --features serde")
}

/// Which laboratory the library is compared with: S2's frozen `S2-eh`, the
/// frozen `R-inh-sb-ehu` (`--mode s3`), the X86-FINALLY revision's
/// `fin-tail` (`--mode fin`), the decision oracle from X86-FINALLY to X86-H9,
/// or a later revision, each named at its variant below (the decision oracle
/// since X86-SHADOW-K is `nocf-k`, `--mode nocfk`). Every mode but S2
/// compares refusal evidence. S2 and the decision modes (`nocf`, `nocfk`)
/// judge the shared accounting; the historical modes do not
/// ([`Mode::judges_shared_accounting`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mode {
    S2,
    S3,
    Fin,
    /// X86-H9: `h9-pre`, the decision oracle from X86-H9 to X86-NOCF-D2.
    H9,
    /// X86-NOCF-D2: `nocf-abdl`, the decision oracle from X86-NOCF-D2 to
    /// X86-SHADOW-K.
    Nocf,
    /// X86-SHADOW-K: `nocf-k`, the decision oracle since X86-SHADOW-K.
    Nocfk,
}

impl Mode {
    pub(super) fn variant(self) -> &'static str {
        match self {
            Mode::S2 => "S2-eh",
            Mode::S3 => "R-inh-sb-ehu",
            Mode::Fin => "fin-tail",
            Mode::H9 => "h9-pre",
            Mode::Nocf => "nocf-abdl",
            Mode::Nocfk => "nocf-k",
        }
    }
    fn s3_like(self) -> bool {
        self != Mode::S2
    }
    /// Review D MEDIUM-1: whether a difference in the counters the
    /// laboratory shares with production (`decode_bytes`, `scope_records`,
    /// `rounds`) is a difference of the equality. The decision modes judge
    /// them: a charged read the oracle does not make is a change even when
    /// every decision is equal, because a later image near the shared budget
    /// stops at a different point.
    fn judges_shared_accounting(self) -> bool {
        match self {
            Mode::S2 | Mode::Nocf | Mode::Nocfk => true,
            // Historical modes re-run a frozen revision's decision record.
            // Production's charges moved after each of them without moving
            // its decisions (X86-FINALLY moved decode and scope accounting;
            // X86-BOUNDS and the nocf revisions charge reads those revisions
            // never made), so their counters describe the older revision's
            // work, not a contract production still keeps.
            Mode::S3 | Mode::Fin | Mode::H9 => false,
        }
    }
}

/// The counters the laboratory shares with production.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SharedAccounting {
    decode_bytes: u64,
    scope_records: u64,
    rounds: u64,
}

/// The shared-accounting differences of one row under `mode`: none when the
/// mode does not judge them, else one per counter that differs.
fn shared_accounting_differences(
    mode: Mode,
    oracle: SharedAccounting,
    production: SharedAccounting,
) -> Vec<Value> {
    if !mode.judges_shared_accounting() {
        return Vec::new();
    }
    [
        ("decode_bytes", oracle.decode_bytes, production.decode_bytes),
        ("scope_records", oracle.scope_records, production.scope_records),
        ("rounds", oracle.rounds, production.rounds),
    ]
    .into_iter()
    .filter(|(_, expected, actual)| expected != actual)
    .map(|(name, expected, actual)| {
        json!({"kind":"shared_accounting","bound":name,"expected":expected,"actual":actual})
    })
    .collect()
}

/// The equality's result for one row: any difference fails it.
fn equality_verdict(label: &str, differences: &[Value], path: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        differences.is_empty(),
        "{}: {} address differences (written to {})",
        label,
        differences.len(),
        path.display()
    );
    Ok(())
}

/// One laboratory run's decisions and accounting, in the frozen file's
/// types whichever file ran (the revision's enums are the frozen ones,
/// variant for variant).
struct Decisions {
    accepted: BTreeMap<u32, BTreeSet<x86_recall::Source>>,
    refused: BTreeMap<u32, x86_recall::Reason>,
    rule: BTreeMap<u32, &'static str>,
    cancelled: bool,
    decoded: u64,
    budget: u64,
    scope_records_read: u64,
    rounds: usize,
    cut_walks: usize,
    max_table: usize,
    ceilings: BTreeSet<&'static str>,
    #[cfg_attr(not(rdex_x86_validation), allow(dead_code))]
    containment_cycles: usize,
    #[cfg_attr(not(rdex_x86_validation), allow(dead_code))]
    support_residue: usize,
    #[cfg_attr(not(rdex_x86_validation), allow(dead_code))]
    round_state: Vec<Value>,
}

macro_rules! decisions {
    ($r:expr, $source:expr, $reason:expr) => {{
        let r = $r;
        Decisions {
            accepted: r
                .accepted
                .iter()
                .map(|(&at, s)| (at, s.iter().map($source).collect()))
                .collect(),
            refused: r
                .refused
                .iter()
                .map(|(&at, why)| (at, $reason(why)))
                .collect(),
            rule: r.rule,
            cancelled: r.cancelled,
            decoded: r.decoded,
            budget: r.budget,
            scope_records_read: r.scope_records_read,
            rounds: r.rounds,
            cut_walks: r.cut_walks,
            max_table: r.max_table,
            ceilings: r.ceilings,
            containment_cycles: r.containment_cycles,
            support_residue: r.support_residue,
            round_state: r.round_state,
        }
    }};
}

fn fin_source(source: &x86_recall_fin::Source) -> x86_recall::Source {
    use x86_recall::Source as S;
    use x86_recall_fin::Source as F;
    match source {
        F::DirectCall => S::DirectCall,
        F::RelocatedPointer => S::RelocatedPointer,
        F::CodeImmediate => S::CodeImmediate,
        F::JumpThunkTarget => S::JumpThunkTarget,
    }
}

fn fin_reason(reason: &x86_recall_fin::Reason) -> x86_recall::Reason {
    use x86_recall::Reason as R;
    use x86_recall_fin::Reason as F;
    match *reason {
        F::InsideBody(at) => R::InsideBody(at),
        F::ScopeFunclet(at) => R::ScopeFunclet(at),
        F::JumpThunkTarget(at) => R::JumpThunkTarget(at),
        F::ImportThunk(at) => R::ImportThunk(at),
        F::Overlap(at) => R::Overlap(at),
        F::BodyInconsistent(at) => R::BodyInconsistent(at),
        F::NotJudged => R::NotJudged,
        F::NotInGuardTable => R::NotInGuardTable,
        F::NoRelocations => R::NoRelocations,
        F::MachineNotI386 => R::MachineNotI386,
        F::ProposerDemoted(at) => R::ProposerDemoted(at),
        F::Data => R::Data,
    }
}

fn h9_source(source: &x86_recall_h9::Source) -> x86_recall::Source {
    use x86_recall::Source as S;
    use x86_recall_h9::Source as F;
    match source {
        F::DirectCall => S::DirectCall,
        F::RelocatedPointer => S::RelocatedPointer,
        F::CodeImmediate => S::CodeImmediate,
        F::JumpThunkTarget => S::JumpThunkTarget,
    }
}

fn h9_reason(reason: &x86_recall_h9::Reason) -> x86_recall::Reason {
    use x86_recall::Reason as R;
    use x86_recall_h9::Reason as F;
    match *reason {
        F::InsideBody(at) => R::InsideBody(at),
        F::ScopeFunclet(at) => R::ScopeFunclet(at),
        F::JumpThunkTarget(at) => R::JumpThunkTarget(at),
        F::ImportThunk(at) => R::ImportThunk(at),
        F::Overlap(at) => R::Overlap(at),
        F::BodyInconsistent(at) => R::BodyInconsistent(at),
        F::NotJudged => R::NotJudged,
        F::NotInGuardTable => R::NotInGuardTable,
        F::NoRelocations => R::NoRelocations,
        F::MachineNotI386 => R::MachineNotI386,
        F::ProposerDemoted(at) => R::ProposerDemoted(at),
        F::Data => R::Data,
    }
}

fn nocf_source(source: &x86_recall_nocf::Source) -> x86_recall::Source {
    use x86_recall::Source as S;
    use x86_recall_nocf::Source as F;
    match source {
        F::DirectCall => S::DirectCall,
        F::RelocatedPointer => S::RelocatedPointer,
        F::CodeImmediate => S::CodeImmediate,
        F::JumpThunkTarget => S::JumpThunkTarget,
    }
}

fn nocf_reason(reason: &x86_recall_nocf::Reason) -> x86_recall::Reason {
    use x86_recall::Reason as R;
    use x86_recall_nocf::Reason as F;
    match *reason {
        F::InsideBody(at) => R::InsideBody(at),
        F::ScopeFunclet(at) => R::ScopeFunclet(at),
        F::JumpThunkTarget(at) => R::JumpThunkTarget(at),
        F::ImportThunk(at) => R::ImportThunk(at),
        F::Overlap(at) => R::Overlap(at),
        F::BodyInconsistent(at) => R::BodyInconsistent(at),
        F::NotJudged => R::NotJudged,
        F::NotInGuardTable => R::NotInGuardTable,
        F::NoRelocations => R::NoRelocations,
        F::MachineNotI386 => R::MachineNotI386,
        F::ProposerDemoted(at) => R::ProposerDemoted(at),
        F::Data => R::Data,
    }
}

fn nocfk_source(source: &x86_recall_nocfk::Source) -> x86_recall::Source {
    use x86_recall::Source as S;
    use x86_recall_nocfk::Source as F;
    match source {
        F::DirectCall => S::DirectCall,
        F::RelocatedPointer => S::RelocatedPointer,
        F::CodeImmediate => S::CodeImmediate,
        F::JumpThunkTarget => S::JumpThunkTarget,
    }
}

fn nocfk_reason(reason: &x86_recall_nocfk::Reason) -> x86_recall::Reason {
    use x86_recall::Reason as R;
    use x86_recall_nocfk::Reason as F;
    match *reason {
        F::InsideBody(at) => R::InsideBody(at),
        F::ScopeFunclet(at) => R::ScopeFunclet(at),
        F::JumpThunkTarget(at) => R::JumpThunkTarget(at),
        F::ImportThunk(at) => R::ImportThunk(at),
        F::Overlap(at) => R::Overlap(at),
        F::BodyInconsistent(at) => R::BodyInconsistent(at),
        F::NotJudged => R::NotJudged,
        F::NotInGuardTable => R::NotInGuardTable,
        F::NoRelocations => R::NoRelocations,
        F::MachineNotI386 => R::MachineNotI386,
        F::ProposerDemoted(at) => R::ProposerDemoted(at),
        F::Data => R::Data,
    }
}

/// The laboratory `mode` names, run on `seeds`.
fn run_lab(image: &PeImage, seeds: &FunctionMap, mode: Mode) -> anyhow::Result<Decisions> {
    if mode == Mode::Nocfk {
        let variant = x86_recall_nocfk::variants()
            .into_iter()
            .find(|v| v.name == mode.variant())
            .expect("nocfk revision variant");
        return Ok(decisions!(
            x86_recall_nocfk::run(image, seeds, variant, &mut || false)?,
            nocfk_source,
            nocfk_reason
        ));
    }
    if mode == Mode::Nocf {
        let variant = x86_recall_nocf::variants()
            .into_iter()
            .find(|v| v.name == mode.variant())
            .expect("nocf revision variant");
        return Ok(decisions!(
            x86_recall_nocf::run(image, seeds, variant, &mut || false)?,
            nocf_source,
            nocf_reason
        ));
    }
    if mode == Mode::H9 {
        let variant = x86_recall_h9::variants()
            .into_iter()
            .find(|v| v.name == mode.variant())
            .expect("h9 revision variant");
        return Ok(decisions!(
            x86_recall_h9::run(image, seeds, variant, &mut || false)?,
            h9_source,
            h9_reason
        ));
    }
    Ok(if mode == Mode::Fin {
        let variant = x86_recall_fin::variants()
            .into_iter()
            .find(|v| v.name == mode.variant())
            .expect("revision variant");
        decisions!(
            x86_recall_fin::run(image, seeds, variant, &mut || false)?,
            fin_source,
            fin_reason
        )
    } else {
        let variant = x86_recall::variants()
            .into_iter()
            .find(|v| v.name == mode.variant())
            .expect("frozen laboratory variant");
        decisions!(
            x86_recall::run(image, seeds, variant, &mut || false)?,
            |s: &x86_recall::Source| *s,
            |r: &x86_recall::Reason| r.clone()
        )
    })
}

fn kinds(evidence: &[Evidence]) -> BTreeSet<String> {
    evidence.iter().map(super::kind_of).collect()
}

/// A laboratory source by its variant name (both files spell them alike).
#[cfg(rdex_x86_validation)]
fn source_name(source: &str) -> &'static str {
    match source {
        "DirectCall" => "direct call",
        "RelocatedPointer" => "relocated pointer",
        "CodeImmediate" => "code immediate",
        "JumpThunkTarget" => "jump thunk target",
        other => panic!("unknown laboratory source {other}"),
    }
}

struct OracleObservation {
    sources: BTreeMap<u32, BTreeSet<String>>,
    #[cfg(rdex_x86_validation)]
    flags: BTreeMap<u32, (bool, bool)>,
}

/// The instrumented copy of the laboratory `$lab` (generated by
/// `build.rs`) run again, held to the same decisions, for what the
/// original does not report: refusal source sets and initial flags.
#[cfg(rdex_x86_validation)]
macro_rules! observe {
    ($lab:ident, $image:expr, $seeds:expr, $oracle:expr, $name:expr) => {{
        let variant = super::$lab::variants()
            .into_iter()
            .find(|v| v.name == $name)
            .expect("laboratory variant");
        let observed = super::$lab::run($image, $seeds, variant, &mut || false)?;
        anyhow::ensure!(
            format!("{:?}", observed.accepted) == format!("{:?}", $oracle.accepted)
                && format!("{:?}", observed.refused) == format!("{:?}", $oracle.refused)
                && observed.rule == $oracle.rule
                && !observed.cancelled,
            "instrumented oracle decisions differ from the laboratory's"
        );
        let sources = $oracle
            .refused
            .keys()
            .map(|&at| {
                let sources = observed
                    .node_sources
                    .get(&at)
                    .ok_or_else(|| anyhow::anyhow!("missing lab source set for {at:#x}"))?;
                Ok((
                    at,
                    sources
                        .iter()
                        .map(|s| source_name(&format!("{s:?}")).to_owned())
                        .collect(),
                ))
            })
            .collect::<anyhow::Result<_>>()?;
        OracleObservation {
            sources,
            flags: replay_flags(&observed.initial_state, &$oracle.round_state)?,
        }
    }};
}

#[cfg(rdex_x86_validation)]
fn oracle_observation(
    image: &PeImage,
    seeds: &FunctionMap,
    oracle: &Decisions,
    mode: Mode,
) -> anyhow::Result<OracleObservation> {
    if mode == Mode::Nocfk {
        return Ok(observe!(
            x86_nocfk_evidence_oracle,
            image,
            seeds,
            oracle,
            mode.variant()
        ));
    }
    if mode == Mode::Nocf {
        return Ok(observe!(
            x86_nocf_evidence_oracle,
            image,
            seeds,
            oracle,
            mode.variant()
        ));
    }
    if mode == Mode::H9 {
        return Ok(observe!(
            x86_h9_evidence_oracle,
            image,
            seeds,
            oracle,
            mode.variant()
        ));
    }
    Ok(if mode == Mode::Fin {
        observe!(
            x86_fin_evidence_oracle,
            image,
            seeds,
            oracle,
            mode.variant()
        )
    } else {
        observe!(x86_evidence_oracle, image, seeds, oracle, mode.variant())
    })
}

#[cfg(not(rdex_x86_validation))]
fn oracle_observation(
    _image: &PeImage,
    _seeds: &FunctionMap,
    _oracle: &Decisions,
    _mode: Mode,
) -> anyhow::Result<OracleObservation> {
    anyhow::bail!("S3 evidence comparison requires --cfg rdex_x86_validation")
}
#[cfg(any(test, rdex_x86_validation))]
fn replay_flags(
    initial: &[Value],
    rounds: &[Value],
) -> anyhow::Result<BTreeMap<u32, (bool, bool)>> {
    let mut flags = BTreeMap::new();
    for state in initial {
        let at = state["rva"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("lab initial rva missing"))? as u32;
        flags.insert(
            at,
            (
                state["call_like"]
                    .as_bool()
                    .ok_or_else(|| anyhow::anyhow!("lab initial call missing"))?,
                state["viable"]
                    .as_bool()
                    .ok_or_else(|| anyhow::anyhow!("lab initial viable missing"))?,
            ),
        );
    }
    for round in rounds {
        for flip in round["flips"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("lab flips missing"))?
        {
            let at = flip["rva"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("lab rva missing"))? as u32;
            flags.insert(
                at,
                (
                    flip["new"]["call_like"]
                        .as_bool()
                        .ok_or_else(|| anyhow::anyhow!("lab call missing"))?,
                    flip["new"]["viable"]
                        .as_bool()
                        .ok_or_else(|| anyhow::anyhow!("lab viable missing"))?,
                ),
            );
        }
    }
    Ok(flags)
}

fn reason(reason: CandidateReason) -> String {
    use CandidateReason::*;
    match reason {
        InsideBody { owner } => format!("InsideBody({owner})"),
        ProposerDemoted { proposer } => format!("ProposerDemoted({proposer})"),
        ScopeFunclet { owner } => format!("ScopeFunclet({owner})"),
        JumpThunkTarget { target } => format!("JumpThunkTarget({target})"),
        ImportThunk { iat_rva } => format!("ImportThunk({iat_rva})"),
        Overlap { instruction } => format!("Overlap({instruction})"),
        BodyInconsistent { at } => format!("BodyInconsistent({at})"),
        other => format!("{other:?}"),
    }
}

#[derive(Clone, Default)]
struct View {
    starts: BTreeMap<u32, BTreeSet<String>>,
    candidates: BTreeMap<u32, String>,
    candidate_evidence: BTreeMap<u32, BTreeSet<String>>,
    rules: BTreeMap<u32, &'static str>,
    seeds: BTreeMap<u32, BTreeSet<String>>,
}
fn compare_views(expected: &View, actual: &View) -> Vec<Value> {
    fn field<T: serde::Serialize + PartialEq>(
        kind: &str,
        want: &BTreeMap<u32, T>,
        got: &BTreeMap<u32, T>,
        out: &mut Vec<Value>,
    ) {
        for at in want
            .keys()
            .chain(got.keys())
            .copied()
            .collect::<BTreeSet<_>>()
        {
            if want.get(&at) != got.get(&at) {
                out.push(
                    json!({"rva":at,"kind":kind,"expected":want.get(&at),"actual":got.get(&at)}),
                );
            }
        }
    }
    let mut differences = Vec::new();
    field(
        "start/evidence",
        &expected.starts,
        &actual.starts,
        &mut differences,
    );
    field(
        "candidate/reason",
        &expected.candidates,
        &actual.candidates,
        &mut differences,
    );
    field(
        "candidate/evidence",
        &expected.candidate_evidence,
        &actual.candidate_evidence,
        &mut differences,
    );
    field("rule", &expected.rules, &actual.rules, &mut differences);
    field("seed", &expected.seeds, &actual.seeds, &mut differences);
    differences
}

/// The lab's decisions the views read: its accepted starts and their
/// sources, its refusals and its rules.
struct Lab<'a> {
    accepted: &'a BTreeMap<u32, BTreeSet<x86_recall::Source>>,
    refused: &'a BTreeMap<u32, x86_recall::Reason>,
    rules: &'a BTreeMap<u32, &'static str>,
    candidate_evidence: Option<&'a BTreeMap<u32, BTreeSet<String>>>,
}

/// The two views compared, each built from its own side only. The lab's:
/// the seed map's starts and evidence with the lab's accepted starts added,
/// its refusals and its rules, and the seeds themselves. The library's: the
/// map's starts, evidence and candidates, the build trace's rules (never
/// rebuilt from reasons) and the trace's seeds (never the oracle's), with
/// the evidence the map holds for them. Neither side is filtered by the
/// other's keys.
fn views(
    seeds: &[Function],
    lab: Lab<'_>,
    functions: &[Function],
    candidates: &[Candidate],
    trace: &X86DiscoveryTrace,
) -> (View, View) {
    let mut expected = seeds
        .iter()
        .map(|f| (f.start, kinds(&f.evidence)))
        .collect::<BTreeMap<_, _>>();
    for (&at, sources) in lab.accepted {
        expected
            .entry(at)
            .or_default()
            .extend(sources.iter().map(|s| match s {
                x86_recall::Source::DirectCall => "direct call".to_owned(),
                x86_recall::Source::RelocatedPointer => "relocated pointer".to_owned(),
                x86_recall::Source::CodeImmediate => "code immediate".to_owned(),
                x86_recall::Source::JumpThunkTarget => "jump thunk target".to_owned(),
            }));
    }
    let actual = functions
        .iter()
        .map(|f| (f.start, kinds(&f.evidence)))
        .collect::<BTreeMap<_, _>>();
    let oracle_seeds = seeds
        .iter()
        .map(|f| (f.start, kinds(&f.evidence)))
        .collect::<BTreeMap<_, _>>();
    // A trace seed the map does not hold is left out of this side only, so
    // it still differs from the lab's seed.
    let actual_seeds = trace
        .seeds
        .keys()
        .filter_map(|at| actual.get(at).map(|kinds| (*at, kinds.clone())))
        .collect();
    let wanted = View {
        starts: expected,
        candidates: lab
            .refused
            .iter()
            .map(|(&at, r)| (at, format!("{r:?}")))
            .collect(),
        rules: lab.rules.clone(),
        candidate_evidence: lab.candidate_evidence.cloned().unwrap_or_default(),
        seeds: oracle_seeds,
    };
    let got = View {
        starts: actual,
        candidates: candidates
            .iter()
            .map(|c| (c.start, reason(c.reason)))
            .collect(),
        rules: trace.rules.clone(),
        candidate_evidence: if lab.candidate_evidence.is_some() {
            candidates
                .iter()
                .map(|c| (c.start, kinds(&c.evidence)))
                .collect()
        } else {
            BTreeMap::new()
        },
        seeds: actual_seeds,
    };
    (wanted, got)
}

fn row(map: &FunctionMap, sample: &Sample, truth: &Truth) -> Value {
    let gt: BTreeSet<_> = truth.starts.iter().copied().collect();
    let starts: BTreeSet<_> = map.functions().iter().map(|f| f.start).collect();
    let proven: BTreeSet<_> = map
        .functions()
        .iter()
        .filter(|f| f.tier() == rdex::evidence::Tier::Proven)
        .map(|f| f.start)
        .collect();
    let inferred: BTreeSet<_> = starts.difference(&proven).copied().collect();
    let mut candidates = BTreeMap::<String, usize>::new();
    for c in map.candidates() {
        let name = reason(c.reason);
        *candidates
            .entry(name.split('(').next().unwrap_or(&name).to_owned())
            .or_default() += 1;
    }
    json!({"sample":sample.label(),"fingerprint":format!("{:?}",map.fingerprint()),"starts":starts,"gt":gt.len(),"tp":starts.intersection(&gt).count(),
        "fp_inside":starts.difference(&gt).filter(|&&at|truth.contains(at)).count(),
        "fp_outside":starts.difference(&gt).filter(|&&at|!truth.contains(at)).count(),
        "proven":proven.len(),"inferred":inferred.len(),"candidates":map.candidates().len(),
        "candidates_by_reason":candidates,
        "evidence":map.functions().iter().map(|f|(f.start,kinds(&f.evidence))).collect::<BTreeMap<_,_>>(),
        "diagnostics":map.diagnostics().entries.iter().map(|d|json!({"code":d.code,"message":d.message})).collect::<Vec<_>>()})
}

pub(super) fn measure(
    path: &Path,
    compare: bool,
    mode: Mode,
    sample: &Sample,
    image: &PeImage,
    map: &FunctionMap,
    truth: &Truth,
) -> anyhow::Result<()> {
    let mut result = row(map, sample, truth);
    let mut differences = Vec::new();
    if compare && !image.is_64_bit() {
        let seeds = seed_map(map)?;
        let s3 = mode.s3_like();
        let clock = std::time::Instant::now();
        let oracle = run_lab(image, &seeds, mode)?;
        result["oracle_seconds"] = json!(clock.elapsed().as_secs_f64());
        result["oracle_variant"] = json!(mode.variant());
        eprintln!(
            "{} laboratory {}: {:.6}s",
            mode.variant(),
            sample.label(),
            clock.elapsed().as_secs_f64()
        );
        anyhow::ensure!(!oracle.cancelled, "laboratory cancelled");
        let trace = map
            .x86_discovery_trace()
            .ok_or_else(|| anyhow::anyhow!("library build trace missing"))?;
        let observed = if s3 || cfg!(rdex_x86_validation) {
            Some(oracle_observation(image, &seeds, &oracle, mode)?)
        } else {
            None
        };
        let (wanted, got) = views(
            seeds.functions(),
            Lab {
                accepted: &oracle.accepted,
                refused: &oracle.refused,
                rules: &oracle.rule,
                candidate_evidence: observed.as_ref().filter(|_| s3).map(|o| &o.sources),
            },
            map.functions(),
            map.candidates(),
            trace,
        );
        let expected = &wanted.starts;
        differences = compare_views(&wanted, &got);
        #[cfg(rdex_x86_validation)]
        {
            let flags = &observed
                .as_ref()
                .expect("validation oracle observation")
                .flags;
            let (call_viable, cycles, residue) = trace.validation_fields();
            for at in flags
                .keys()
                .chain(call_viable.keys())
                .copied()
                .collect::<BTreeSet<_>>()
            {
                if flags.get(&at) != call_viable.get(&at) {
                    differences.push(json!({"kind":"call/viable","rva":at,"expected":flags.get(&at),"actual":call_viable.get(&at)}));
                }
            }
            for (name, expected, actual) in [
                ("cycles", oracle.containment_cycles, cycles),
                ("residue", oracle.support_residue, residue),
            ] {
                if expected != actual {
                    differences.push(json!({"kind":name,"expected":expected,"actual":actual}));
                }
            }
            result["validation_fields_compared"] = json!(true);
        }
        #[cfg(not(rdex_x86_validation))]
        {
            result["validation_fields_compared"] = json!(false);
        }

        result["bounds"] = json!(
            trace
                .bounds
                .iter()
                .map(|(name, b)| (
                    *name,
                    json!({"used":b.used,"limit":b.limit,"bound":b.bound})
                ))
                .collect::<BTreeMap<_, _>>()
        );
        result["scan_scope_cpp_eh4"] = json!(trace.scan_scope);
        result["scope_visits"] = json!(trace.scope_visits);
        result["l1_collisions"] = json!(trace.l1_collisions);
        result["relation_entries"] = json!(trace.relation_entries);
        result["table_slot_reads"] = json!(trace.table_slot_reads);
        result["seed_count"] = json!(trace.seeds.len());
        result["oracle_starts"] = json!(expected.len());
        result["oracle_candidates"] = json!(oracle.refused.len());
        result["oracle_max_table"] = json!(oracle.max_table);
        result["oracle_ceilings"] = json!(oracle.ceilings);
        result["oracle_accounting"] = json!({"decoded":oracle.decoded,"budget":oracle.budget,
            "scope_visits":oracle.scope_records_read,"rounds":oracle.rounds,"cut_walks":oracle.cut_walks});
        differences.extend(shared_accounting_differences(
            mode,
            SharedAccounting {
                decode_bytes: oracle.decoded,
                scope_records: oracle.scope_records_read,
                rounds: oracle.rounds as u64,
            },
            SharedAccounting {
                decode_bytes: trace.bounds["decode_bytes"].used,
                scope_records: trace.scope_visits,
                rounds: trace.bounds["promotion_rounds"].used,
            },
        ));
    }
    if let Some(trace) = map.x86_discovery_trace() {
        result["bounds"] = json!(
            trace
                .bounds
                .iter()
                .map(|(name, b)| (
                    *name,
                    json!({"used":b.used,"limit":b.limit,"bound":b.bound})
                ))
                .collect::<BTreeMap<_, _>>()
        );
        result["scan_scope_cpp_eh4"] = json!(trace.scan_scope);
        result["scope_visits"] = json!(trace.scope_visits);
        result["scan_spending"] = json!(trace.scan_spending);
        result["auxiliary_bytes"] = json!(trace.auxiliary_bytes);
        result["auxiliary_visits"] = json!(trace.auxiliary_visits);
        result["l1_collisions"] = json!(trace.l1_collisions);
        result["relation_entries"] = json!(trace.relation_entries);
        result["table_slot_reads"] = json!(trace.table_slot_reads);
        result["seed_count"] = json!(trace.seeds.len());
    }
    result["differences"] = json!(differences);
    let mut file = std::io::BufWriter::new(std::fs::OpenOptions::new().append(true).open(path)?);
    writeln!(file, "{result}")?;
    file.flush()?;
    equality_verdict(&sample.label(), &differences, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn each_mode_selects_its_laboratory_variant() {
        for (mode, name) in [
            (Mode::S2, "S2-eh"),
            (Mode::S3, "R-inh-sb-ehu"),
            (Mode::Fin, "fin-tail"),
            (Mode::H9, "h9-pre"),
            (Mode::Nocf, "nocf-abdl"),
            (Mode::Nocfk, "nocf-k"),
        ] {
            assert_eq!(mode.variant(), name);
        }
        assert!(
            x86_recall::variants()
                .iter()
                .any(|v| v.name == Mode::S3.variant())
        );
        assert!(
            x86_recall_fin::variants()
                .iter()
                .any(|v| v.name == Mode::Fin.variant())
        );
        assert!(
            x86_recall_h9::variants()
                .iter()
                .any(|v| v.name == Mode::H9.variant())
        );
        assert!(
            x86_recall_nocf::variants()
                .iter()
                .any(|v| v.name == Mode::Nocf.variant())
        );
        assert!(
            x86_recall_nocfk::variants()
                .iter()
                .any(|v| v.name == Mode::Nocfk.variant())
        );
        assert!(
            !Mode::S2.s3_like()
                && Mode::S3.s3_like()
                && Mode::Fin.s3_like()
                && Mode::H9.s3_like()
                && Mode::Nocf.s3_like()
                && Mode::Nocfk.s3_like()
        );
    }
    /// The revision's refusals convert variant for variant into the frozen
    /// file's, so the views compare like with like.
    #[test]
    fn the_revision_reasons_and_sources_convert_by_name() {
        use x86_recall_fin::{Reason as F, Source as S};
        for (fin, frozen) in [
            (F::InsideBody(1), "InsideBody(1)"),
            (F::ScopeFunclet(2), "ScopeFunclet(2)"),
            (F::JumpThunkTarget(3), "JumpThunkTarget(3)"),
            (F::ImportThunk(4), "ImportThunk(4)"),
            (F::Overlap(5), "Overlap(5)"),
            (F::BodyInconsistent(6), "BodyInconsistent(6)"),
            (F::NotJudged, "NotJudged"),
            (F::NotInGuardTable, "NotInGuardTable"),
            (F::NoRelocations, "NoRelocations"),
            (F::MachineNotI386, "MachineNotI386"),
            (F::ProposerDemoted(7), "ProposerDemoted(7)"),
            (F::Data, "Data"),
        ] {
            assert_eq!(format!("{:?}", fin_reason(&fin)), frozen);
            assert_eq!(format!("{fin:?}"), frozen);
        }
        for s in [
            S::DirectCall,
            S::RelocatedPointer,
            S::CodeImmediate,
            S::JumpThunkTarget,
        ] {
            assert_eq!(format!("{:?}", fin_source(&s)), format!("{s:?}"));
        }
    }
    /// X86-NOCF-D2: the nocf revision's refusals and sources convert by name
    /// too.
    #[test]
    fn the_nocf_revision_reasons_and_sources_convert_by_name() {
        use x86_recall_nocf::{Reason as F, Source as S};
        for (nocf, frozen) in [
            (F::InsideBody(1), "InsideBody(1)"),
            (F::ScopeFunclet(2), "ScopeFunclet(2)"),
            (F::JumpThunkTarget(3), "JumpThunkTarget(3)"),
            (F::ImportThunk(4), "ImportThunk(4)"),
            (F::Overlap(5), "Overlap(5)"),
            (F::BodyInconsistent(6), "BodyInconsistent(6)"),
            (F::NotJudged, "NotJudged"),
            (F::NotInGuardTable, "NotInGuardTable"),
            (F::NoRelocations, "NoRelocations"),
            (F::MachineNotI386, "MachineNotI386"),
            (F::ProposerDemoted(7), "ProposerDemoted(7)"),
            (F::Data, "Data"),
        ] {
            assert_eq!(format!("{:?}", nocf_reason(&nocf)), frozen);
            assert_eq!(format!("{nocf:?}"), frozen);
        }
        for s in [
            S::DirectCall,
            S::RelocatedPointer,
            S::CodeImmediate,
            S::JumpThunkTarget,
        ] {
            assert_eq!(format!("{:?}", nocf_source(&s)), format!("{s:?}"));
        }
    }
    /// X86-SHADOW-K: the nocfk revision's refusals and sources convert by
    /// name too.
    #[test]
    fn the_nocfk_revision_reasons_and_sources_convert_by_name() {
        use x86_recall_nocfk::{Reason as F, Source as S};
        for (nocfk, frozen) in [
            (F::InsideBody(1), "InsideBody(1)"),
            (F::ScopeFunclet(2), "ScopeFunclet(2)"),
            (F::JumpThunkTarget(3), "JumpThunkTarget(3)"),
            (F::ImportThunk(4), "ImportThunk(4)"),
            (F::Overlap(5), "Overlap(5)"),
            (F::BodyInconsistent(6), "BodyInconsistent(6)"),
            (F::NotJudged, "NotJudged"),
            (F::NotInGuardTable, "NotInGuardTable"),
            (F::NoRelocations, "NoRelocations"),
            (F::MachineNotI386, "MachineNotI386"),
            (F::ProposerDemoted(7), "ProposerDemoted(7)"),
            (F::Data, "Data"),
        ] {
            assert_eq!(format!("{:?}", nocfk_reason(&nocfk)), frozen);
            assert_eq!(format!("{nocfk:?}"), frozen);
        }
        for s in [
            S::DirectCall,
            S::RelocatedPointer,
            S::CodeImmediate,
            S::JumpThunkTarget,
        ] {
            assert_eq!(format!("{:?}", nocfk_source(&s)), format!("{s:?}"));
        }
    }
    #[test]
    fn flags_include_initial_nodes_that_never_flip() {
        let initial = vec![
            json!({"rva":0x871f,"call_like":false,"viable":false}),
            json!({"rva":0x1000,"call_like":false,"viable":true}),
        ];
        let rounds = vec![json!({"flips":[{"rva":0x1000,"new":{"call_like":true,"viable":true}}]})];
        assert_eq!(
            replay_flags(&initial, &rounds).unwrap(),
            BTreeMap::from([(0x1000, (true, true)), (0x871f, (false, false))])
        );
    }
    fn control() -> View {
        View {
            starts: BTreeMap::from([
                (0x1000, BTreeSet::from(["seed".into()])),
                (0x1200, BTreeSet::from(["direct call".into()])),
            ]),
            candidates: BTreeMap::from([(0x1400, "NoRelocations".into())]),
            candidate_evidence: BTreeMap::new(),
            rules: BTreeMap::new(),
            seeds: BTreeMap::from([(0x1000, BTreeSet::from(["seed".into()]))]),
        }
    }
    #[cfg(feature = "serde")]
    #[test]
    fn seed_wire_rows_roundtrip_the_real_enum_shapes() {
        let evidence = vec![Evidence::Seed(rdex::pe_seeds::EntryKind::DllMain)];
        let function: rdex::function_map::Function =
            serde_json::from_value(seed_function(0x1000, &evidence)).unwrap();
        assert_eq!(function.start, 0x1000);
        assert_eq!(function.evidence, evidence);
        assert_eq!(function.name, rdex::function_map::Name::Synthetic);
        assert_eq!(function.source, rdex::function_map::NameSource::Address);
    }
    #[test]
    fn equality_adapter_control_is_exact() {
        let v = control();
        assert!(compare_views(&v, &v).is_empty());
    }
    #[test]
    fn equality_adapter_reports_injected_start() {
        let v = control();
        let mut other = v.clone();
        other.starts.remove(&0x1200);
        assert!(
            compare_views(&v, &other)
                .iter()
                .any(|x| x["rva"] == 0x1200 && x["kind"] == "start/evidence")
        );
    }
    #[test]
    fn equality_adapter_reports_injected_evidence() {
        let v = control();
        let mut other = v.clone();
        other
            .starts
            .get_mut(&0x1200)
            .unwrap()
            .insert("import thunk".into());
        assert!(
            compare_views(&v, &other)
                .iter()
                .any(|x| x["rva"] == 0x1200 && x["kind"] == "start/evidence")
        );
    }
    #[test]
    fn equality_adapter_reports_refusal_evidence_changes() {
        let mut expected = control();
        expected
            .candidate_evidence
            .insert(0x1400, BTreeSet::from(["code immediate".into()]));
        let mut actual = expected.clone();
        actual.candidate_evidence.get_mut(&0x1400).unwrap().clear();
        assert!(
            compare_views(&expected, &actual)
                .iter()
                .any(|x| x["rva"] == 0x1400 && x["kind"] == "candidate/evidence")
        );
    }
    #[test]
    fn equality_adapter_reports_injected_reason() {
        let v = control();
        let mut other = v.clone();
        other.candidates.insert(0x1400, "Unproven".into());
        assert!(
            compare_views(&v, &other)
                .iter()
                .any(|x| x["kind"] == "candidate/reason")
        );
    }
    #[test]
    fn equality_adapter_reports_injected_rule_including_absent_domain_rule() {
        let v = control();
        let mut other = v.clone();
        other.rules.insert(0x1400, "support/domain");
        assert!(
            compare_views(&v, &other)
                .iter()
                .any(|x| x["kind"] == "rule")
        );
    }
    /// Review P5: both sides as `measure` builds them, before one injected
    /// change to the library's map or trace. One seed (0x1000), one direct
    /// call the lab accepted (0x1200), one refusal (0x1400) and its rule.
    #[cfg(feature = "serde")]
    struct Sides {
        seeds: Vec<Function>,
        accepted: BTreeMap<u32, BTreeSet<x86_recall::Source>>,
        refused: BTreeMap<u32, x86_recall::Reason>,
        rules: BTreeMap<u32, &'static str>,
        functions: Vec<Function>,
        candidates: Vec<Candidate>,
        trace: X86DiscoveryTrace,
    }
    #[cfg(feature = "serde")]
    fn function(at: u32, evidence: &[Evidence]) -> Function {
        serde_json::from_value(seed_function(at, evidence)).unwrap()
    }
    #[cfg(feature = "serde")]
    fn candidate(at: u32, reason: CandidateReason) -> Candidate {
        let mut c: Candidate =
            serde_json::from_value(json!({"start": at, "evidence": []})).unwrap();
        c.evidence = vec![Evidence::DirectCall { site: 0x1001 }];
        c.reason = reason;
        c
    }
    #[cfg(feature = "serde")]
    fn sides() -> Sides {
        let seed = vec![Evidence::Seed(rdex::pe_seeds::EntryKind::DllMain)];
        let call = vec![Evidence::DirectCall { site: 0x1001 }];
        let mut trace = X86DiscoveryTrace::default();
        trace.seeds.insert(0x1000, seed.clone());
        trace.rules.insert(0x1400, "R1");
        Sides {
            seeds: vec![function(0x1000, &seed)],
            accepted: BTreeMap::from([(0x1200, BTreeSet::from([x86_recall::Source::DirectCall]))]),
            refused: BTreeMap::from([(0x1400, x86_recall::Reason::InsideBody(0x1200))]),
            rules: BTreeMap::from([(0x1400, "R1")]),
            functions: vec![function(0x1000, &seed), function(0x1200, &call)],
            candidates: vec![candidate(
                0x1400,
                CandidateReason::InsideBody { owner: 0x1200 },
            )],
            trace,
        }
    }
    #[cfg(feature = "serde")]
    fn built(s: &Sides) -> Vec<Value> {
        let (wanted, got) = views(
            &s.seeds,
            Lab {
                accepted: &s.accepted,
                refused: &s.refused,
                rules: &s.rules,
                candidate_evidence: None,
            },
            &s.functions,
            &s.candidates,
            &s.trace,
        );
        compare_views(&wanted, &got)
    }
    #[cfg(feature = "serde")]
    fn reported(s: &Sides, rva: u32, kind: &str) -> bool {
        built(s)
            .iter()
            .any(|x| x["rva"] == rva && x["kind"] == kind)
    }
    #[cfg(feature = "serde")]
    #[test]
    fn measure_views_control_is_exact() {
        assert_eq!(built(&sides()), Vec::<Value>::new());
    }
    /// A start or evidence the library alone holds, or lacks, is reported:
    /// neither side is filtered by the other's keys.
    #[cfg(feature = "serde")]
    #[test]
    fn measure_views_report_a_start_and_evidence_from_either_side() {
        let mut s = sides();
        s.functions.retain(|f| f.start != 0x1200);
        assert!(reported(&s, 0x1200, "start/evidence"));
        let mut s = sides();
        s.functions
            .push(function(0x1300, &[Evidence::DirectCall { site: 0x1001 }]));
        assert!(reported(&s, 0x1300, "start/evidence"));
        let mut s = sides();
        s.functions[1]
            .evidence
            .push(Evidence::ImportThunk { iat_rva: 0x3000 });
        assert!(reported(&s, 0x1200, "start/evidence"));
    }
    #[cfg(feature = "serde")]
    #[test]
    fn measure_views_report_a_reason_from_either_side() {
        let mut s = sides();
        s.candidates[0].reason = CandidateReason::Overlap {
            instruction: 0x1200,
        };
        assert!(reported(&s, 0x1400, "candidate/reason"));
        let mut s = sides();
        s.candidates
            .push(candidate(0x1500, CandidateReason::NotJudged));
        assert!(reported(&s, 0x1500, "candidate/reason"));
    }
    /// The library's rules are the trace's own, never rebuilt from its
    /// reasons: a changed rule beside an unchanged reason is reported.
    #[cfg(feature = "serde")]
    #[test]
    fn measure_views_read_rules_from_the_trace_not_the_reasons() {
        let mut s = sides();
        s.trace.rules.insert(0x1400, "R5");
        assert!(reported(&s, 0x1400, "rule"));
        let mut s = sides();
        s.trace.rules.clear();
        assert!(reported(&s, 0x1400, "rule"));
    }
    /// The library's seeds are the trace's, never the oracle's.
    #[cfg(feature = "serde")]
    #[test]
    fn measure_views_read_seeds_from_the_trace_not_the_oracle() {
        let mut s = sides();
        s.trace
            .seeds
            .insert(0x1200, vec![Evidence::DirectCall { site: 0x1001 }]);
        assert!(reported(&s, 0x1200, "seed"));
        let mut s = sides();
        s.trace.seeds.clear();
        assert!(reported(&s, 0x1000, "seed"));
    }
    #[test]
    fn equality_adapter_reports_injected_seed() {
        let v = control();
        let mut other = v.clone();
        other
            .seeds
            .insert(0x1200, BTreeSet::from(["import thunk".into()]));
        assert!(
            compare_views(&v, &other)
                .iter()
                .any(|x| x["kind"] == "seed")
        );
    }

    const ACCOUNTING: SharedAccounting = SharedAccounting {
        decode_bytes: 4096,
        scope_records: 12,
        rounds: 3,
    };

    /// Review D MEDIUM-1's negative control: the decision views are equal
    /// (`sides()` is the exact control), one shared counter differs, and the
    /// equality of each decision mode reports that counter and fails.
    #[cfg(feature = "serde")]
    fn a_counter_mismatch_alone_fails_the_decision_equality(
        bound: &str,
        production: SharedAccounting,
    ) {
        for mode in [Mode::Nocf, Mode::Nocfk] {
            let mut differences = built(&sides());
            assert_eq!(differences, Vec::<Value>::new(), "{mode:?}: views");
            differences.extend(shared_accounting_differences(mode, ACCOUNTING, production));
            assert_eq!(
                differences,
                vec![json!({"kind":"shared_accounting","bound":bound,
                "expected":match bound {
                    "decode_bytes" => ACCOUNTING.decode_bytes,
                    "scope_records" => ACCOUNTING.scope_records,
                    _ => ACCOUNTING.rounds,
                },
                "actual":match bound {
                    "decode_bytes" => production.decode_bytes,
                    "scope_records" => production.scope_records,
                    _ => production.rounds,
                }})],
                "{mode:?}"
            );
            assert!(
                equality_verdict("row", &differences, Path::new("rows.jsonl")).is_err(),
                "{mode:?}: a {bound} difference must fail the equality"
            );
        }
    }
    #[cfg(feature = "serde")]
    #[test]
    fn a_decode_bytes_mismatch_alone_fails_the_decision_equality() {
        a_counter_mismatch_alone_fails_the_decision_equality(
            "decode_bytes",
            SharedAccounting {
                decode_bytes: ACCOUNTING.decode_bytes + 1,
                ..ACCOUNTING
            },
        );
    }
    #[cfg(feature = "serde")]
    #[test]
    fn a_scope_records_mismatch_alone_fails_the_decision_equality() {
        a_counter_mismatch_alone_fails_the_decision_equality(
            "scope_records",
            SharedAccounting {
                scope_records: ACCOUNTING.scope_records + 1,
                ..ACCOUNTING
            },
        );
    }
    #[cfg(feature = "serde")]
    #[test]
    fn a_rounds_mismatch_alone_fails_the_decision_equality() {
        a_counter_mismatch_alone_fails_the_decision_equality(
            "rounds",
            SharedAccounting {
                rounds: ACCOUNTING.rounds - 1,
                ..ACCOUNTING
            },
        );
    }
    /// Equal counters add no difference and the equality passes, in every
    /// mode; a different counter is judged by S2 and the decision modes only.
    #[test]
    fn the_historical_modes_alone_leave_the_shared_accounting_unjudged() {
        let other = SharedAccounting {
            rounds: ACCOUNTING.rounds + 1,
            ..ACCOUNTING
        };
        for mode in [
            Mode::S2,
            Mode::S3,
            Mode::Fin,
            Mode::H9,
            Mode::Nocf,
            Mode::Nocfk,
        ] {
            let equal = shared_accounting_differences(mode, ACCOUNTING, ACCOUNTING);
            assert_eq!(equal, Vec::<Value>::new(), "{mode:?}");
            assert!(equality_verdict("row", &equal, Path::new("rows.jsonl")).is_ok());
            let judged = !shared_accounting_differences(mode, ACCOUNTING, other).is_empty();
            assert_eq!(
                judged,
                matches!(mode, Mode::S2 | Mode::Nocf | Mode::Nocfk),
                "{mode:?}"
            );
        }
    }
}
