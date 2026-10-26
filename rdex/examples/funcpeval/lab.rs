//! S1-only output adapter. All start addresses stay in the caller's local
//! JSONL; the checked-in report contains aggregates, never corpus bytes.
use super::{Sample, Truth, x86_recall};
use rdex::function_map::{Evidence, FunctionMap};
use rdex::pe_image::PeImage;
use rdex::pe_seeds::EntryKind;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

// Owner's S1 R5 amendment: the S0 denominator must resolve 1% (rule of three).
fn g3_individual(gt: usize, s0_reported: usize) -> bool {
    gt >= 1_000 && s0_reported >= 300
}

#[cfg(test)]
mod tests {
    use super::g3_individual;

    #[test]
    fn r5_g3_uses_both_gt_and_s0_denominators() {
        assert!(!g3_individual(1_000, 4), "4-of-4 S0 belongs to the pool");
        assert!(g3_individual(1_000, 300), "300 is judged alone");
        assert!(!g3_individual(1_000, 299), "299 belongs to the pool");
        assert!(!g3_individual(999, 300), "GT still needs 1000 starts");
    }
}

/// This separate, oracle-only scan answers M5's question about *any* direct
/// call in GT code; counting just calls reached by descent would be circular.
fn truth_direct_targets(
    image: &PeImage,
    truth: &Truth,
    sample: &Sample,
) -> anyhow::Result<(BTreeSet<u32>, usize, usize)> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind};
    let mut targets = BTreeSet::new();
    // Preserve individual GT contributions. Merging adjacent functions would
    // let an invalid byte in one hide every call in the following function.
    let (pairs, _) = super::read_pairs(&sample.truth)?;
    let ranges: BTreeSet<(u32, u32)> = pairs
        .into_iter()
        .filter_map(|(lo, hi)| {
            let lo = u32::try_from(lo.checked_sub(truth.base)?).ok()?;
            let hi = u32::try_from(hi.checked_sub(truth.base)?).ok()?;
            (lo < hi && u64::from(hi) <= image.size_of_image()).then_some((lo, hi))
        })
        .collect();
    let mut invalid = 0;
    for &(lo, hi) in &ranges {
        let Some(bytes) = image.image().get(lo as usize..hi as usize) else {
            continue;
        };
        let mut d = Decoder::with_ip(
            32,
            &bytes,
            image.base() + u64::from(lo),
            DecoderOptions::NONE,
        );
        while d.can_decode() {
            let i = d.decode();
            if i.is_invalid() {
                invalid += 1;
                break;
            }
            if i.flow_control() == FlowControl::Call
                && i.op0_kind() == OpKind::NearBranch32
                && let Some(at) = i
                    .near_branch_target()
                    .checked_sub(image.base())
                    .and_then(|v| u32::try_from(v).ok())
            {
                targets.insert(at);
            }
        }
    }
    Ok((targets, ranges.len(), invalid))
}

pub(super) fn measure(
    path: &Path,
    sample: &Sample,
    image: &PeImage,
    map: &FunctionMap,
    truth: &Truth,
    diagnostic: bool,
) -> anyhow::Result<()> {
    let mut file = std::io::BufWriter::new(std::fs::OpenOptions::new().append(true).open(path)?);
    let gt: BTreeSet<u32> = truth.starts.iter().copied().collect();
    let baseline: BTreeSet<u32> = map.functions().iter().map(|f| f.start).collect();
    if image.is_64_bit() {
        writeln!(
            file,
            "{}",
            json!({"sample":sample.label(),"variant":"x64-unchanged",
            "starts":baseline,"gt":gt.len(),"tp":baseline.intersection(&gt).count(),
            "candidates":map.candidates().len(),"fingerprint":format!("{:?}", map.fingerprint())})
        )?;
        file.flush()?;
        return Ok(());
    }
    let variants = if diagnostic {
        vec![x86_recall::Variant {
            name: "R",
            stop_any: true,
            weak_after_call: true,
            weak_evidence: false,
            bytes: Some(u64::MAX),
            ..Default::default()
        }]
    } else {
        x86_recall::variants()
            .into_iter()
            .filter(|v| {
                matches!(
                    v.name,
                    "R" | "R-inh-sb" | "R-inh-sb-ehu" | "S2-scope" | "S2-eh"
                )
            })
            .collect()
    };
    let mut frozen_scope_cap = None;
    for variant in variants {
        if variant.withhold_cf && sample.dataset != "chromium" {
            continue;
        }
        let began = Instant::now();
        let r = x86_recall::run(image, map, variant, &mut || false)?;
        let scope_cap = r.scope_records_read >= rdex::limits::MAX_SCOPE_RECORDS_PER_IMAGE;
        if variant.name == "R-inh-sb" {
            frozen_scope_cap = Some(scope_cap);
        }
        let mut starts = baseline.clone();
        if variant.withhold_cf {
            starts = map
                .functions()
                .iter()
                .filter(|f| {
                    !f.evidence
                        .iter()
                        .all(|e| matches!(e, Evidence::Seed(EntryKind::GuardCfFunction { .. })))
                })
                .map(|f| f.start)
                .collect();
        }
        starts.extend(r.accepted.keys());
        let tp = starts.intersection(&gt).count();
        let mut reasons: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for (&at, reason) in &r.refused {
            let e = reasons.entry(reason.name()).or_default();
            e.0 += 1;
            e.1 += usize::from(gt.contains(&at));
        }
        let mut sources: BTreeMap<String, (usize, usize, usize, usize)> = BTreeMap::new();
        let mut inside = BTreeMap::<&str, usize>::new();
        for (&at, kinds) in &r.accepted {
            for kind in kinds {
                let e = sources.entry(format!("{kind:?}")).or_default();
                e.0 += 1;
                e.1 += usize::from(gt.contains(&at));
                if kinds.len() == 1 {
                    e.2 += 1;
                    e.3 += usize::from(gt.contains(&at));
                }
            }
            if !gt.contains(&at) && truth.contains(at) {
                *inside
                    .entry(r.funclets.get(&at).copied().unwrap_or(
                        if r.branch_targets.contains(&at) {
                            "branch label (syntactic; EH anchor not proven)"
                        } else {
                            "other/unclassified inside"
                        },
                    ))
                    .or_default() += 1;
            }
        }
        let nr_tp = r.no_relocations_would_accept.intersection(&gt).count();
        let jump_tp = r.jump_demotions.intersection(&gt).count();
        let cf_without_call =
            r.cf.intersection(&gt)
                .filter(|rva| !r.direct_targets.contains(rva))
                .count();
        let (cf_without_any_call, gt_call_scan) = if variant.withhold_cf {
            let (all_calls, ranges, invalid) = truth_direct_targets(image, truth, sample)?;
            (
                Some(
                    r.cf.intersection(&gt)
                        .filter(|rva| !all_calls.contains(rva))
                        .count(),
                ),
                Some(
                    json!({"individual_contributions":ranges,"invalid_ranges":invalid,
                    "method":"linear decode of individual GT contributions; stop at invalid; independent of descent"}),
                ),
            )
        } else {
            (None, None)
        };
        let mut inside_edges = BTreeMap::<&str, (usize, usize)>::new();
        for (&at, &kind) in &r.inside_edges {
            let count = inside_edges.entry(kind).or_default();
            count.0 += 1;
            count.1 += usize::from(gt.contains(&at));
        }
        let mut row = json!({"sample":sample.label(),"variant":variant.name,"gt":gt.len(),"reported":starts.len(),"tp":tp,
            "baseline_reported":baseline.len(),"baseline_tp":baseline.intersection(&gt).count(),
            "starts":starts,"discovery":r.accepted.keys().collect::<Vec<_>>(),
            "discovery_gt":r.accepted.keys().filter(|rva| gt.contains(rva)).collect::<Vec<_>>(),
            "refused":r.refused.iter().map(|(&at, reason)| (at, format!("{reason:?}"))).collect::<BTreeMap<_,_>>(),
            "reasons_count_gt":reasons,"sources_count_gt_sole_sole_gt":sources,
            "inside_false_classes":inside,"no_relocations_count_gt":[r.no_relocations_would_accept.len(),nr_tp],
            "jump_demotions_gt_non_gt":[jump_tp,r.jump_demotions.len()-jump_tp],
            "cf_gt_not_a_walked_direct_call_target":cf_without_call,
            "cf_gt_not_any_GT_direct_call_target":cf_without_any_call,
            "GT_direct_call_scan":gt_call_scan,
            "diagnostic_unlimited":diagnostic,
            "decode_accounting":"per-round address memo; owned/tail/weak split by first charged walk use; auxiliary includes proposal, anchor and judge checks; unique byte union across rounds, including invalid decode windows",
            "relation_instruction_scans":r.relation_instruction_scans,
            "charged_bytes":r.decoded,"unique_bytes":r.unique_bytes,"round_bytes":r.round_bytes,
            "top_walks":r.top_walks,"inside_edges_count_gt":inside_edges,
            "eh4_count_gt":[r.eh4.len(),r.eh4.intersection(&gt).count()],"rule":r.rule,
            "rounds":r.rounds,"decoded":r.decoded,"budget":r.budget,"cut_walks":r.cut_walks,
            "capped":r.capped,"cancelled":r.cancelled,"checkpoint_asks":r.asks,"max_table":r.max_table,
            "containment_cycle_choices":r.containment_cycles,"support_residue":r.support_residue,"seconds":began.elapsed().as_secs_f64()});
        row["convergence"] = json!(r.convergence);
        row["g3_scope"] = json!(if g3_individual(gt.len(), baseline.len()) {
            "image"
        } else {
            "small-image-pool"
        });
        row["round_state"] = json!(r.round_state);
        row["first_proposers"] = json!(r.first_proposers);
        row["walked"] = json!(r.walked);
        row["body_failures"] = json!(r.body_failures);
        row["refusal_instructions"] = json!(r.refusal_instructions);
        row["weak_data_proposals_gt_non_gt"] = json!([
            r.weak_data_proposals
                .iter()
                .filter(|p| gt.contains(&(p["target"].as_u64().unwrap() as u32)))
                .count(),
            r.weak_data_proposals
                .iter()
                .filter(|p| !gt.contains(&(p["target"].as_u64().unwrap() as u32)))
                .count()
        ]);
        row["weak_data_proposals"] = json!(
            r.weak_data_proposals
                .iter()
                .map(|p| {
                    let mut p = p.clone();
                    p["gt"] = json!(gt.contains(&(p["target"].as_u64().unwrap() as u32)));
                    p
                })
                .collect::<Vec<_>>()
        );
        row["invalid_paths"] = json!(r.invalid_paths);
        row["refused_gt"] = json!(
            r.refused
                .keys()
                .filter(|at| gt.contains(at))
                .collect::<Vec<_>>()
        );
        row["ceilings"] = json!(r.ceilings);
        if variant.cxx_unified {
            row["scope_records_read"] = json!(r.scope_records_read);
            row["scope_cap_reached"] = json!(scope_cap);
            row["frozen_scope_cap_reached"] = json!(frozen_scope_cap);
            row["scope_cap_only_unified"] = json!(scope_cap && frozen_scope_cap == Some(false));
            row["cxx_routes"] = json!(r.cxx_routes.iter().map(|(&(route, table), (_, targets))| {
                let status = r.cxx_route_status[&(route, table)];
                let strict = match status { "accepted" => Some(true), "refused" => Some(false), _ => None };
                json!({"route":route,"table":table,"status":status,"strict_accepted":strict,"diagnostic_targets":targets})
            }).collect::<Vec<_>>());
            row["cxx_anchors"] = json!(r.cxx_anchors.iter().map(|(&thunk, &(table, site, status, ref targets))|
                json!({"thunk":thunk,"table":table,"site":site,"status":status,"thunk_gt":gt.contains(&thunk),
                    "targets":targets.iter().map(|target| json!({"target":target,"gt":gt.contains(target)})).collect::<Vec<_>>()})
                ).collect::<Vec<_>>());
            row["cxx_forwarded_refusals"] = json!(r.cxx_forwarded_refusals.iter().map(|&(table, site, slot_target, node)|
                json!({"table":table,"site":site,"slot_target":slot_target,"node":node,"proposal_reason":format!("ProposerDemoted({slot_target})"),"node_gt":gt.contains(&node),
                    "node_refused":r.refused.contains_key(&node),"node_reason":r.refused.get(&node).map(|r|format!("{r:?}"))})
                ).collect::<Vec<_>>());
        }
        if variant.cxx_site {
            row["cxx_slot_refusals"] = json!(r.cxx_slot_refusals.iter().map(|&(table, site, target)|
                json!({"table":table,"site":site,"target":target,"slot_target":target,"node":target,"proposal_reason":format!("ScopeFunclet({table})"),"gt":gt.contains(&target),
                    "node_refused":r.refused.contains_key(&target),"node_reason":r.refused.get(&target).map(|r|format!("{r:?}"))})
                ).collect::<Vec<_>>());
        }
        row["cxx_eh_refusals"] = json!(r.cxx_eh);
        row["cxx_eh_count_gt"] = json!([
            r.cxx_eh.len(),
            r.cxx_eh.keys().filter(|at| gt.contains(at)).count()
        ]);
        row["discovery_sources"] = json!(
            r.accepted
                .iter()
                .map(|(&at, sources)| (
                    at,
                    sources.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>()
                ))
                .collect::<BTreeMap<_, _>>()
        );
        writeln!(file, "{row}")?;
        file.flush()?;
        eprintln!(
            "S1 {} {}: {tp}/{} true/reported, rounds {}, decode {}/{}, cuts {}, {:.2}s",
            sample.label(),
            variant.name,
            row["reported"],
            r.rounds,
            r.decoded,
            r.budget,
            r.cut_walks,
            began.elapsed().as_secs_f64()
        );
        for (reason, (count, hits)) in &reasons {
            eprintln!(
                "  candidate reason {reason}: {count}, GT {hits}, non-GT {}",
                count - hits
            );
        }
        for (source, (count, hits, sole, sole_hits)) in &sources {
            eprintln!("  source {source}: {hits}/{count} GT, sole {sole_hits}/{sole}");
        }
    }
    Ok(())
}
