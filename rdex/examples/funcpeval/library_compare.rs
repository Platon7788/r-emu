//! S2 library/oracle comparison. The frozen laboratory is run on a map
//! containing only the pre-discovery seeds; it never calls library discovery.
use super::{Sample, Truth, x86_recall};
use rdex::function_map::{CandidateReason, Evidence, FunctionMap};
use rdex::pe_image::PeImage;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

#[cfg(feature = "serde")]
pub(super) fn seed_map(map: &FunctionMap) -> anyhow::Result<FunctionMap> {
    if map.is_64_bit() {
        return Ok(map.clone());
    }
    let mut wire = serde_json::to_value(map)?;
    let functions = wire["functions"]
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("map functions are not an array"))?;
    functions.retain(|f| {
        f["evidence"].as_array().is_some_and(|es| {
            es.iter()
                .any(|e| e.get("DirectCall").is_none() && e.get("RelocatedPointer").is_none())
        })
    });
    wire["candidates"] = json!([]);
    Ok(serde_json::from_value(wire)?)
}

#[cfg(not(feature = "serde"))]
pub(super) fn seed_map(map: &FunctionMap) -> anyhow::Result<FunctionMap> {
    if map.is_64_bit() {
        return Ok(map.clone());
    }
    anyhow::bail!("the frozen-laboratory comparison requires a build with --features serde")
}

fn kinds(evidence: &[Evidence]) -> BTreeSet<String> {
    evidence.iter().map(super::kind_of).collect()
}

fn reason(reason: CandidateReason) -> (String, &'static str) {
    use CandidateReason::*;
    match reason {
        Unproven => ("Unproven".into(), "support/domain"),
        InsideBody { owner } => (format!("InsideBody({owner})"), "R1"),
        ProposerDemoted { proposer } => (format!("ProposerDemoted({proposer})"), "support/domain"),
        ScopeFunclet { owner } => (format!("ScopeFunclet({owner})"), "R2"),
        JumpThunkTarget { target } => (format!("JumpThunkTarget({target})"), "R3"),
        ImportThunk { iat_rva } => (format!("ImportThunk({iat_rva})"), "R4"),
        Overlap { instruction } => (format!("Overlap({instruction})"), "R5"),
        BodyInconsistent { at } => (format!("BodyInconsistent({at})"), "R6/R9"),
        NotJudged => ("NotJudged".into(), "R7"),
        NotInGuardTable => ("NotInGuardTable".into(), "R8"),
        NoRelocations => ("NoRelocations".into(), "support/domain"),
        MachineNotI386 => ("MachineNotI386".into(), "support/domain"),
        Data => ("Data".into(), "R1"),
        _ => (format!("{reason:?}"), "unknown"),
    }
}

/// S2 has only DirectCall proposals, so BodyInconsistent can arise from an
/// invalid decode, an R9 violation, or instruction overlap. The offending
/// bytes distinguish these without a second public reason vocabulary.
fn body_rule(image: &PeImage, reloc: &BTreeSet<u32>, at: u32) -> &'static str {
    use iced_x86::{Decoder, DecoderOptions};
    let end = (at as usize).saturating_add(15).min(image.image().len());
    let Some(bytes) = image.image().get(at as usize..end) else {
        return "R6(a)";
    };
    let mut decoder = Decoder::with_ip(
        32,
        &bytes,
        image.base().saturating_add(u64::from(at)),
        DecoderOptions::NONE,
    );
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return "R6(a)";
    }
    let offsets = decoder.get_constant_offsets(&instruction);
    for &site in reloc.range(at.saturating_sub(3)..at.saturating_add(instruction.len() as u32)) {
        if !(site == at.saturating_add(offsets.immediate_offset() as u32)
            && offsets.immediate_size() == 4)
            && !(site == at.saturating_add(offsets.displacement_offset() as u32)
                && offsets.displacement_size() == 4)
        {
            return "R9";
        }
    }
    "R6(b)"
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
        let (name, _) = reason(c.reason);
        *candidates
            .entry(name.split('(').next().unwrap_or(&name).to_owned())
            .or_default() += 1;
    }
    json!({"sample":sample.label(),"starts":starts,"gt":gt.len(),"tp":starts.intersection(&gt).count(),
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
    sample: &Sample,
    image: &PeImage,
    map: &FunctionMap,
    truth: &Truth,
) -> anyhow::Result<()> {
    let mut result = row(map, sample, truth);
    let mut differences = Vec::new();
    if compare && !image.is_64_bit() {
        let seeds = seed_map(map)?;
        let variant = x86_recall::variants()
            .into_iter()
            .find(|v| v.name == "S2-eh")
            .ok_or_else(|| anyhow::anyhow!("frozen S2-eh variant is missing"))?;
        let oracle = x86_recall::run(image, &seeds, variant, &mut || false)?;
        anyhow::ensure!(!oracle.cancelled, "laboratory cancelled");
        let mut expected = seeds
            .functions()
            .iter()
            .map(|f| (f.start, kinds(&f.evidence)))
            .collect::<BTreeMap<_, _>>();
        for (&at, sources) in &oracle.accepted {
            expected
                .entry(at)
                .or_default()
                .extend(sources.iter().map(|s| match s {
                    x86_recall::Source::DirectCall => "direct call".to_owned(),
                    _ => format!("unexpected S2 source {s:?}"),
                }));
        }
        let actual = map
            .functions()
            .iter()
            .map(|f| (f.start, kinds(&f.evidence)))
            .collect::<BTreeMap<_, _>>();
        for at in expected
            .keys()
            .chain(actual.keys())
            .copied()
            .collect::<BTreeSet<_>>()
        {
            if expected.get(&at) != actual.get(&at) {
                differences.push(json!({"rva":at,"kind":"start/evidence","expected":expected.get(&at),"actual":actual.get(&at)}));
            }
        }
        let (blocks, _) = rdex::pe_relocations::relocation_blocks(image).unwrap_or_default();
        let reloc: BTreeSet<_> = blocks
            .into_iter()
            .flat_map(|block| {
                block.entries.into_iter().filter_map(move |(kind, offset)| {
                    (kind == 3)
                        .then(|| block.page_rva.checked_add(u32::from(offset)))
                        .flatten()
                })
            })
            .filter(|&site| {
                image.is_code_rva(site)
                    && image
                        .image()
                        .stretch_at(site as usize)
                        .is_some_and(|(present, _)| present)
            })
            .collect();
        let candidates = map
            .candidates()
            .iter()
            .map(|c| {
                let mut mapped = reason(c.reason);
                if let CandidateReason::BodyInconsistent { at } = c.reason {
                    mapped.1 = body_rule(image, &reloc, at);
                }
                (c.start, mapped)
            })
            .collect::<BTreeMap<_, _>>();
        for at in oracle
            .refused
            .keys()
            .chain(candidates.keys())
            .copied()
            .collect::<BTreeSet<_>>()
        {
            let wanted = oracle.refused.get(&at).map(|r| format!("{r:?}"));
            let got = candidates.get(&at).map(|r| r.0.clone());
            let rule = oracle.rule.get(&at).copied();
            let rule_matches = candidates.get(&at).is_some_and(|r| Some(r.1) == rule);
            if wanted != got || !rule_matches {
                differences.push(
                    json!({"rva":at,"kind":"candidate/reason/rule","expected":wanted,"actual":got,
                    "expected_rule":rule,"actual_rule":candidates.get(&at).map(|r|r.1)}),
                );
            }
        }
        result["oracle_starts"] = json!(expected.len());
        result["oracle_candidates"] = json!(oracle.refused.len());
        result["oracle_max_table"] = json!(oracle.max_table);
        result["oracle_ceilings"] = json!(oracle.ceilings);
    }
    result["differences"] = json!(differences);
    let mut file = std::io::BufWriter::new(std::fs::OpenOptions::new().append(true).open(path)?);
    writeln!(file, "{result}")?;
    file.flush()?;
    anyhow::ensure!(
        differences.is_empty(),
        "{}: {} address differences (written to {})",
        sample.label(),
        differences.len(),
        path.display()
    );
    Ok(())
}
