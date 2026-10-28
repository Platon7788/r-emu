//! X86-RECALL S3-L output adapter (not frozen). It runs the two references
//! from the frozen laboratory (`x86_recall.rs`: S2-eh and R-inh-sb-ehu) and
//! the instrumentation guard and anchored-only route, and writes one
//! JSONL row per image and variant to the caller's local file. Rows carry
//! RVAs and aggregates, never corpus bytes; field digests are SHA-256 over
//! each result field's `Debug` text, so two runs, or the copy and the
//! frozen file, are compared field for field without keeping both results.
use super::{Sample, Truth, x86_recall, x86_recall_s3 as s3};
use rdex::evidence::Tier;
use rdex::function_map::FunctionMap;
use rdex::pe_image::PeImage;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

/// The measured plan: (module, variant, row label). The references first,
/// so every S3 row can be compared with them.
const PLAN: [(&str, &str, &str); 6] = [
    ("frozen", "S2-eh", "S2-eh"),
    ("frozen", "R-inh-sb-ehu", "R-inh-sb-ehu"),
    ("s3", "S2-eh", "S2-eh@s3"),
    ("s3", "S3-off", "S3-off"),
    ("s3", "R-inh-sb-ehu", "R-inh-sb-ehu@reverse"),
    ("s3", "R-inh-sb-ehu", "R-inh-sb-ehu@anchored-only"),
];

/// `routes` measures just the frozen oracle, its guard, and anchored route.
pub(super) fn labels() -> Vec<&'static str> {
    PLAN.iter()
        .map(|p| p.2)
        .chain(["none", "routes", "measure"])
        .collect()
}

struct HashWriter(Sha256);
impl std::fmt::Write for HashWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.update(s.as_bytes());
        Ok(())
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
/// SHA-256 of `value`'s `Debug` text, streamed: no copy of the text is made.
fn digest<T: Debug + ?Sized>(value: &T) -> String {
    let mut w = HashWriter(Sha256::new());
    std::fmt::write(&mut w, format_args!("{value:?}")).unwrap();
    hex(&w.0.finalize())
}

/// Every field of the frozen `ResultSet`, digested. Instrumentation counters
/// are recorded separately from the fields checked for faithfulness.
macro_rules! frozen_fields {
    ($r:expr) => {{
        let r = $r;
        vec![
            ("accepted", digest(&r.accepted)),
            ("refused", digest(&r.refused)),
            (
                "no_relocations_would_accept",
                digest(&r.no_relocations_would_accept),
            ),
            ("jump_demotions", digest(&r.jump_demotions)),
            ("funclets", digest(&r.funclets)),
            ("direct_targets", digest(&r.direct_targets)),
            ("cf", digest(&r.cf)),
            ("branch_targets", digest(&r.branch_targets)),
            ("ceilings", digest(&r.ceilings)),
            ("convergence", digest(&r.convergence)),
            ("round_state", digest(&r.round_state)),
            ("first_proposers", digest(&r.first_proposers)),
            ("walked", digest(&r.walked)),
            ("body_failures", digest(&r.body_failures)),
            ("refusal_instructions", digest(&r.refusal_instructions)),
            ("weak_data_proposals", digest(&r.weak_data_proposals)),
            ("invalid_paths", digest(&r.invalid_paths)),
            ("rounds", digest(&r.rounds)),
            ("decoded", digest(&r.decoded)),
            ("budget", digest(&r.budget)),
            ("cut_walks", digest(&r.cut_walks)),
            ("capped", digest(&r.capped)),
            ("cancelled", digest(&r.cancelled)),
            ("asks", digest(&r.asks)),
            ("max_table", digest(&r.max_table)),
            ("containment_cycles", digest(&r.containment_cycles)),
            ("support_residue", digest(&r.support_residue)),
            ("unique_bytes", digest(&r.unique_bytes)),
            (
                "relation_instruction_scans",
                digest(&r.relation_instruction_scans),
            ),
            ("round_bytes", digest(&r.round_bytes)),
            ("top_walks", digest(&r.top_walks)),
            ("inside_edges", digest(&r.inside_edges)),
            ("eh4", digest(&r.eh4)),
            ("cxx_eh", digest(&r.cxx_eh)),
            ("cxx_slot_refusals", digest(&r.cxx_slot_refusals)),
            ("cxx_routes", digest(&r.cxx_routes)),
            ("cxx_route_status", digest(&r.cxx_route_status)),
            ("cxx_anchors", digest(&r.cxx_anchors)),
            ("scope_records_read", digest(&r.scope_records_read)),
            ("cxx_forwarded_refusals", digest(&r.cxx_forwarded_refusals)),
            ("rule", digest(&r.rule)),
        ]
    }};
}

/// What a row needs from either module's result, with types erased.
struct Summary {
    fields: Vec<(&'static str, String)>,
    /// Start -> sources; refusal -> reason; rule.
    accepted: BTreeMap<u32, Vec<String>>,
    refused: BTreeMap<u32, String>,
    rule: BTreeMap<u32, &'static str>,
    first_source: BTreeMap<u32, String>,
    walked: BTreeSet<u32>,
    slot_targets: BTreeSet<u32>,
    numbers: Value,
    s3: Option<Value>,
    jump_tables: Vec<(u32, u32, u32, usize)>,
    recorded_tables: BTreeSet<u32>,
}

macro_rules! summary {
    ($r:expr) => {{
        let r = $r;
        let mut reasons: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let round_bytes: u64 = r.round_bytes.iter().flat_map(|b| b.values()).sum();
        Summary {
            fields: frozen_fields!(r),
            accepted: r
                .accepted
                .iter()
                .map(|(&at, s)| (at, s.iter().map(|s| format!("{s:?}")).collect()))
                .collect(),
            refused: r
                .refused
                .iter()
                .map(|(&at, why)| {
                    reasons.entry(why.name().to_string()).or_default().0 += 1;
                    (at, format!("{why:?}"))
                })
                .collect(),
            rule: r.rule.clone(),
            first_source: r
                .first_proposers
                .iter()
                .map(|(&at, p)| (at, p.2.clone()))
                .collect(),
            walked: r.walked.clone(),
            slot_targets: r.cxx_slot_refusals.iter().map(|s| s.2).collect(),
            numbers: json!({"rounds":r.rounds,"convergence":r.convergence,"decoded":r.decoded,
                "budget":r.budget,"unique_bytes":r.unique_bytes,"round_bytes_sum":round_bytes,
                "round_state_len":r.round_state.len(),"cut_walks":r.cut_walks,"capped":r.capped,
                "cancelled":r.cancelled,"ceilings":r.ceilings,"asks":r.asks,
                "scope_records_read":r.scope_records_read,"max_table":r.max_table,
                "judged_nodes":r.accepted.len()+r.refused.len(),
                "relation_instruction_scans":r.relation_instruction_scans,
                "cxx_slot_refusals":r.cxx_slot_refusals.len(),
                "cxx_forwarded_refusals":r.cxx_forwarded_refusals.len(),
                "reasons_count":reasons}),
            s3: None,
            jump_tables: Vec::new(),
            recorded_tables: BTreeSet::new(),
        }
    }};
}

#[cfg(all(test, feature = "serde"))]
fn frozen_variant(v: &s3::Variant) -> x86_recall::Variant {
    x86_recall::Variant {
        name: v.name,
        tail_all: v.tail_all,
        weak_after_call: v.weak_after_call,
        inherit_weak: v.inherit_weak,
        path_strength: v.path_strength,
        weak_boundaries: v.weak_boundaries,
        cxx_eh: v.cxx_eh,
        cxx_site: v.cxx_site,
        s2_scope: v.s2_scope,
        s2_eh: v.s2_eh,
        cxx_unified: v.cxx_unified,
        cxx_scan_skip: v.cxx_scan_skip,
        cxx_scope_start: v.cxx_scope_start,
        weak_evidence: v.weak_evidence,
        memo: v.memo,
        relations: v.relations,
        stop_any: v.stop_any,
        withhold_cf: v.withhold_cf,
        follow_jcc: v.follow_jcc,
        r9: v.r9,
        mark_data: v.mark_data,
        demote: v.demote,
        thunk_inheritance: v.thunk_inheritance,
        stop_tail: v.stop_tail,
        reverse: v.reverse,
        tail_as_owned: v.tail_as_owned,
        bytes: v.bytes,
        rounds: v.rounds,
    }
}

fn differing(a: &[(&'static str, String)], b: &[(&'static str, String)]) -> Vec<&'static str> {
    assert_eq!(a.len(), b.len());
    a.iter()
        .zip(b)
        .filter(|(x, y)| x != y)
        .map(|(x, _)| x.0)
        .collect()
}

#[cfg(all(test, feature = "serde"))]
std::thread_local! {
    static CROSS_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
/// Test-only: the copy runs this thread checked against the frozen file.
#[cfg(all(test, feature = "serde"))]
pub(super) fn cross_checks() -> u64 {
    CROSS_CHECKS.with(std::cell::Cell::get)
}

/// Test-only: a run of the copy with the scan seam off must equal the
/// frozen file's run of the same variant on the same seeds, in every field.
/// Called from the copy's `run_seeded`, so every frozen fixture checks it.
#[cfg(all(test, feature = "serde"))]
pub(super) fn cross_check(
    image: &PeImage,
    map: &FunctionMap,
    v: &s3::Variant,
    seeds: Option<&BTreeSet<u32>>,
    polls: &[bool],
    r: &s3::ResultSet,
) {
    if v.s3_scan_skip_all {
        return;
    }
    let seeded;
    let map = if let Some(seeds) = seeds {
        let mut wire = serde_json::to_value(map).unwrap();
        wire["functions"] = json!(
            seeds
                .iter()
                .map(|&start| json!({"start":start,"extent":null,"fragments":[],
                    "name":rdex::function_map::Name::Synthetic,
                    "source":rdex::function_map::NameSource::Address,"aliases":[],
                    "evidence":[rdex::function_map::Evidence::Seed(rdex::pe_seeds::EntryKind::EntryPoint)],
                    "code":rdex::function_map::FunctionCode::Native}))
                .collect::<Vec<_>>()
        );
        seeded = serde_json::from_value::<FunctionMap>(wire).unwrap();
        &seeded
    } else {
        map
    };
    let mut replay = polls.iter();
    let frozen = x86_recall::run(image, map, frozen_variant(v), &mut || {
        *replay
            .next()
            .expect("the frozen run polled more often than the copy")
    })
    .unwrap();
    assert!(
        replay.next().is_none(),
        "the copy polled more often than the frozen run"
    );
    let diff = differing(&frozen_fields!(&frozen), &frozen_fields!(r));
    assert!(
        diff.is_empty(),
        "{}: the copy differs from the frozen file in {diff:?}",
        v.name
    );
    CROSS_CHECKS.with(|n| n.set(n.get() + 1));
}

/// `cmp idx, imm` then `ja`/`jae` right before the indirect jump: the number
/// of cases the code admits, or None when that shape is not there (F4).
fn switch_bound(image: &PeImage, jmp: u32) -> Option<u32> {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
    let decode = |at: u32| {
        let bytes = image
            .image()
            .get(at as usize..(at as usize + 15).min(image.image().len()))?;
        let mut d = Decoder::with_ip(
            32,
            &bytes,
            image.base() + u64::from(at),
            DecoderOptions::NONE,
        );
        let i = d.decode();
        (!i.is_invalid()).then_some(i)
    };
    let index = decode(jmp)?.memory_index();
    for k in [2u32, 6] {
        let at = jmp.checked_sub(k)?;
        let Some(ja) = decode(at).filter(|i| i.len() as u32 == k) else {
            continue;
        };
        if !matches!(ja.mnemonic(), Mnemonic::Ja | Mnemonic::Jae) {
            continue;
        }
        for m in [3u32, 5, 6] {
            let Some(cmp) = at
                .checked_sub(m)
                .and_then(decode)
                .filter(|i| i.len() as u32 == m)
            else {
                continue;
            };
            if cmp.mnemonic() == Mnemonic::Cmp
                && cmp.op0_kind() == OpKind::Register
                && cmp.op0_register().full_register32() == index.full_register32()
                && matches!(cmp.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32)
            {
                let imm = cmp.immediate32();
                return Some(if ja.mnemonic() == Mnemonic::Ja {
                    imm.saturating_add(1)
                } else {
                    imm
                });
            }
        }
    }
    None
}

fn pointer(image: &PeImage, site: u32) -> Option<u32> {
    let raw = image.image().read_array::<4>(site as usize)?;
    u64::from(u32::from_le_bytes(raw))
        .checked_sub(image.base())
        .and_then(|v| u32::try_from(v).ok())
}

/// F4: each table's entries read past its `cmp`/`ja` bound, and the starts
/// those entries refute (a pointer start refused Data at an excess slot, or
/// an excess label refused InsideBody of the table's owner).
fn f4(image: &PeImage, s: &Summary, gt: &BTreeSet<u32>) -> Value {
    let (mut bounded, mut excess_tables, mut excess, mut refuted) = (0, 0, 0usize, Vec::new());
    for &(table, owner, jmp, entries) in &s.jump_tables {
        let Some(bound) = switch_bound(image, jmp) else {
            continue;
        };
        bounded += 1;
        if entries as u64 <= u64::from(bound) {
            continue;
        }
        excess_tables += 1;
        excess += entries - bound as usize;
        for n in bound as usize..entries {
            let Some(target) = pointer(image, table + 4 * n as u32) else {
                continue;
            };
            let why = s.refused.get(&target);
            if why.is_some_and(|w| w == "Data" || *w == format!("InsideBody({owner})")) {
                refuted.push(
                    json!({"table":table,"owner":owner,"slot":table + 4 * n as u32,
                    "target":target,"reason":why,"gt":gt.contains(&target),
                    "first_source":s.first_source.get(&target)}),
                );
            }
        }
    }
    let refuted_gt = refuted.iter().filter(|r| r["gt"] == true).count();
    json!({"tables":s.jump_tables.len(),"bounded":bounded,"tables_with_excess":excess_tables,
        "excess_entries":excess,"refuted":refuted.len(),"refuted_gt":refuted_gt,
        "refuted_rows":refuted.into_iter().take(200).collect::<Vec<_>>()})
}

fn describe(s: &Summary, at: u32) -> String {
    if let Some(sources) = s.accepted.get(&at) {
        format!("accepted {sources:?}")
    } else if let Some(why) = s.refused.get(&at) {
        format!("refused {why} {}", s.rule.get(&at).copied().unwrap_or("-"))
    } else {
        "absent".to_string()
    }
}

/// Every decision difference from R-inh-sb-ehu, each classified by the
/// late-slot route: `slot` (the variant refuses a slot target ehu did not),
/// `forward` (a forwarded proposal of such a slot), `side effect` (ehu's
/// decision rests on a walk of an address the variant refuses by slot or
/// forward), else `unexplained`.
fn decision_diff(
    image: &PeImage,
    ehu: &Summary,
    off: Option<&Summary>,
    v: &Summary,
    gt: &BTreeSet<u32>,
) -> Value {
    let addresses: BTreeSet<u32> = ehu
        .accepted
        .keys()
        .chain(ehu.refused.keys())
        .chain(v.accepted.keys())
        .chain(v.refused.keys())
        .copied()
        .collect();
    let differs = |at: &u32| {
        ehu.accepted.get(at) != v.accepted.get(at)
            || ehu.refused.get(at) != v.refused.get(at)
            || ehu.rule.get(at) != v.rule.get(at)
    };
    let changed: Vec<u32> = addresses.into_iter().filter(differs).collect();
    let slot_like = |at: u32| {
        v.refused.get(&at).is_some_and(|w| {
            w.starts_with("ScopeFunclet(")
                || (w.starts_with("ProposerDemoted(") && {
                    let origin = w["ProposerDemoted(".len()..w.len() - 1].parse::<u32>().ok();
                    origin.is_some_and(|o| v.slot_targets.contains(&o))
                })
        })
    };
    let late: BTreeSet<u32> = changed
        .iter()
        .copied()
        .filter(|&at| slot_like(at) && ehu.walked.contains(&at))
        .collect();
    let labels: BTreeSet<u32> = off
        .map(|off| {
            off.jump_tables
                .iter()
                .filter(|t| late.contains(&t.1))
                .flat_map(|&(table, _, _, n)| {
                    (0..n).filter_map(move |k| pointer(image, table + 4 * k as u32))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rows = Vec::new();
    for &at in &changed {
        let class = if v
            .refused
            .get(&at)
            .is_some_and(|w| w.starts_with("ScopeFunclet("))
        {
            "slot"
        } else if slot_like(at) {
            "forward"
        } else if ehu.refused.get(&at).is_some_and(|w| {
            (w == "Data" && labels.contains(&at))
                || late.iter().any(|o| {
                    *w == format!("InsideBody({o})")
                        || *w == format!("ProposerDemoted({o})")
                        || *w == format!("Overlap({o})")
                })
        }) || v
            .refused
            .get(&at)
            .is_some_and(|w| late.iter().any(|o| *w == format!("ProposerDemoted({o})")))
        {
            "side effect"
        } else {
            "unexplained"
        };
        *classes.entry(class).or_default() += 1;
        rows.push(
            json!({"rva":at,"gt":gt.contains(&at),"ehu":describe(ehu, at),
            "variant":describe(v, at),"class":class}),
        );
    }
    let start = |s: &Summary, at: &u32| s.accepted.contains_key(at);
    let gained: Vec<_> = changed
        .iter()
        .filter(|at| start(v, at) && !start(ehu, at))
        .collect();
    let lost: Vec<_> = changed
        .iter()
        .filter(|at| !start(v, at) && start(ehu, at))
        .collect();
    json!({"count":changed.len(),"classes":classes,
        "starts_gained":gained.len(),"starts_gained_gt":gained.iter().filter(|at| gt.contains(at)).count(),
        "starts_lost":lost.len(),"starts_lost_gt":lost.iter().filter(|at| gt.contains(at)).count(),
        "rows":rows})
}

pub(super) fn measure(
    path: &Path,
    sample: &Sample,
    image: &PeImage,
    map: &FunctionMap,
    truth: &Truth,
    only: Option<&str>,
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
    let inferred_seeds: BTreeSet<u32> = map
        .functions()
        .iter()
        .filter(|f| f.tier() == Tier::Inferred)
        .map(|f| f.start)
        .collect();
    let mut s2eh_false: Option<BTreeSet<u32>> = None;
    let mut ehu: Option<Summary> = None;
    let mut off: Option<Summary> = None;
    let mut frozen_s2eh: Option<Vec<(&'static str, String)>> = None;
    for &(module, name, label) in &PLAN {
        if only.is_some_and(|o| {
            if o == "measure" {
                !matches!(label, "S2-eh" | "R-inh-sb-ehu" | "S2-eh@s3" | "S3-off")
            } else if o == "routes" {
                !matches!(
                    label,
                    "R-inh-sb-ehu"
                        | "S3-off"
                        | "R-inh-sb-ehu@reverse"
                        | "R-inh-sb-ehu@anchored-only"
                )
            } else {
                o != label
            }
        }) {
            continue;
        }
        let began = Instant::now();
        let mut s = if module == "frozen" {
            let v = x86_recall::variants()
                .into_iter()
                .find(|v| v.name == name)
                .unwrap();
            let r = x86_recall::run(image, map, v, &mut || false)?;
            let seconds = began.elapsed().as_secs_f64();
            (summary!(&r), seconds)
        } else {
            let mut v = s3::variants().into_iter().find(|v| v.name == name).unwrap();
            v.s3_scan_skip_all = label.ends_with("@anchored-only");
            v.reverse = label.ends_with("@reverse");
            let r = s3::run(image, map, v, &mut || false)?;
            let seconds = began.elapsed().as_secs_f64();
            let mut s = summary!(&r);
            s.s3 = Some(
                json!({"proposals_by_source":r.proposals_by_source,"relation_rows":r.relation_rows,
                "relation_rows_total":r.relation_rows.iter().sum::<usize>()}),
            );
            s.jump_tables = r.jump_tables.clone();
            s.recorded_tables = r.recorded_tables.clone();
            (s, seconds)
        };
        let seconds = s.1;
        let summary = &mut s.0;
        let mut starts = baseline.clone();
        starts.extend(summary.accepted.keys());
        let tp = starts.intersection(&gt).count();
        let discovery: Vec<u32> = summary.accepted.keys().copied().collect();
        let discovery_gt: Vec<u32> = discovery
            .iter()
            .copied()
            .filter(|at| gt.contains(at))
            .collect();
        let mut sources: BTreeMap<String, [usize; 4]> = BTreeMap::new();
        for (at, kinds) in &summary.accepted {
            for kind in kinds {
                let e = sources.entry(kind.clone()).or_default();
                e[0] += 1;
                e[1] += usize::from(gt.contains(at));
                if kinds.len() == 1 {
                    e[2] += 1;
                    e[3] += usize::from(gt.contains(at));
                }
            }
        }
        let inferred: BTreeSet<u32> = inferred_seeds.iter().chain(&discovery).copied().collect();
        let false_starts: BTreeSet<u32> = starts.difference(&gt).copied().collect();
        let mut added = BTreeMap::<String, usize>::new();
        let mut added_rows = Vec::new();
        if let Some(reference) = &s2eh_false {
            for &at in false_starts.difference(reference) {
                let first = summary
                    .first_source
                    .get(&at)
                    .cloned()
                    .unwrap_or_else(|| "baseline".into());
                *added.entry(first.clone()).or_default() += 1;
                if added_rows.len() < 200 {
                    added_rows.push(
                        json!({"rva":at,"first_source":first,"sources":summary.accepted.get(&at)}),
                    );
                }
            }
        }
        let proven: Vec<u32> = starts
            .difference(&discovery.iter().copied().collect())
            .copied()
            .collect();
        let mut row = json!({"sample":sample.label(),"variant":label,"module":module,
            "gt":gt.len(),"reported":starts.len(),"tp":tp,
            "baseline_reported":baseline.len(),"baseline_tp":baseline.intersection(&gt).count(),
            "g3_scope":if gt.len() >= 1_000 && baseline.len() >= 300 { "image" } else { "small-image-pool" },
            "discovery":discovery,"discovery_gt":discovery_gt,"proven_digest":digest(&proven),
            "sources_count_gt_sole_sole_gt":sources,"inferred_count_tp":[inferred.len(),inferred.intersection(&gt).count()],
            "added_false_vs_s2eh":added,"added_false_rows":added_rows,
            "numbers":summary.numbers,"s3":summary.s3,
            "fields":summary.fields.iter().map(|(k, v)| (k.to_string(), v.clone())).collect::<BTreeMap<_, _>>(),
            "decisions_digest":digest(&(&summary.accepted, &summary.refused, &summary.rule)),
            "seconds":seconds});
        if module == "s3" {
            row["f4"] = f4(image, summary, &gt);
        }
        match label {
            "S2-eh" => {
                s2eh_false = Some(false_starts);
                frozen_s2eh = Some(summary.fields.clone());
            }
            "S2-eh@s3" => {
                if let Some(frozen) = &frozen_s2eh {
                    row["copy_differs_from_frozen"] = json!(differing(frozen, &summary.fields));
                }
            }
            _ => {}
        }
        if label == "S3-off"
            && let Some(ehu) = &ehu
        {
            row["copy_differs_from_frozen"] = json!(differing(&ehu.fields, &summary.fields));
        }
        if label == "R-inh-sb-ehu@reverse" {
            let normal = off.as_ref().expect("order guard");
            let mut diff = decision_diff(image, normal, None, summary, &gt);
            let mut e2 = 0;
            let mut other = 0;
            for item in diff["rows"].as_array_mut().unwrap() {
                let at = item["rva"].as_u64().unwrap() as u32;
                let kind = |r: Option<&String>| r.map(|s| s.split('(').next().unwrap().to_owned());
                let allowed = normal.accepted.get(&at) == summary.accepted.get(&at)
                    && normal.refused.contains_key(&at) == summary.refused.contains_key(&at)
                    && kind(normal.refused.get(&at)) == kind(summary.refused.get(&at))
                    && normal.rule.get(&at) == summary.rule.get(&at);
                if allowed {
                    e2 += 1;
                } else {
                    other += 1;
                }
                item["class"] = json!(if allowed { "E2" } else { "other" });
            }
            diff["E2"] = json!(e2);
            diff["other"] = json!(other);
            row["order_diff"] = diff;
        }
        if label == "R-inh-sb-ehu@anchored-only"
            && let Some(ehu) = &ehu
        {
            let normal = off.as_ref().expect("route guard");
            let mut diff = decision_diff(image, ehu, off.as_ref(), summary, &gt);
            let mut counts = [0usize; 4];
            let mut d1_gt = 0usize;
            let mut decision_differences = 0usize;
            for item in diff["rows"].as_array_mut().unwrap() {
                let at = item["rva"].as_u64().unwrap() as u32;
                let decision_equal = normal.accepted.get(&at) == summary.accepted.get(&at)
                    && normal.refused.contains_key(&at) == summary.refused.contains_key(&at);
                if !decision_equal {
                    decision_differences += 1;
                }
                let scope = |r: Option<&String>| {
                    r.and_then(|r| r.strip_prefix("ScopeFunclet("))
                        .and_then(|r| r.strip_suffix(')'))
                        .and_then(|r| r.parse::<u32>().ok())
                };
                let n = scope(normal.refused.get(&at));
                let a = scope(summary.refused.get(&at));
                let class = if !decision_equal
                    && !normal.accepted.contains_key(&at)
                    && n.is_some_and(|t| !summary.recorded_tables.contains(&t))
                    && (summary.accepted.contains_key(&at)
                        || summary.refused.get(&at) != normal.refused.get(&at))
                {
                    d1_gt += usize::from(gt.contains(&at));
                    0
                } else if decision_equal && n.is_some_and(|t| !summary.recorded_tables.contains(&t))
                {
                    1
                } else if decision_equal
                    && n.is_some()
                    && a.is_some_and(|t| {
                        !normal.recorded_tables.contains(&t)
                            && !summary.recorded_tables.contains(&t)
                    })
                    && normal.rule.get(&at) == summary.rule.get(&at)
                {
                    2
                } else {
                    3
                };
                counts[class] += 1;
                item["class"] = json!(["D1", "E1", "E2", "U"][class]);
            }
            diff["D1"] = json!(counts[0]);
            diff["D1_GT"] = json!(d1_gt);
            diff["E1"] = json!(counts[1]);
            diff["E2"] = json!(counts[2]);
            diff["U"] = json!(counts[3]);
            diff["decision_differences"] = json!(decision_differences);
            diff["normal_tables"] = json!(normal.recorded_tables);
            diff["anchored_tables"] = json!(summary.recorded_tables);
            row["decision_diff_vs_ehu"] = diff;
        }
        writeln!(file, "{row}")?;
        file.flush()?;
        eprintln!(
            "S3 {} {label}: {tp}/{} true/reported, {:.2}s",
            sample.label(),
            starts.len(),
            seconds
        );
        if row
            .get("copy_differs_from_frozen")
            .is_some_and(|d| d.as_array().is_some_and(|v| !v.is_empty()))
        {
            anyhow::bail!("instrumentation guard differs: {} {label}", sample.label());
        }
        if row
            .get("order_diff")
            .is_some_and(|d| d["other"].as_u64().unwrap_or(0) != 0)
        {
            anyhow::bail!(
                "order decisions differ: {}: {}",
                sample.label(),
                row["order_diff"]
            );
        }
        match label {
            "R-inh-sb-ehu" => ehu = Some(s.0),
            "S3-off" => off = Some(s.0),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    fn lab(name: &str) -> String {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join("funcpeval")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .replace("\r\n", "\n")
    }

    /// The five frozen laboratory files at 777cc5ba (S2a close), SHA-256 of
    /// their text with CRLF read as LF.
    #[test]
    fn the_five_frozen_lab_files_are_byte_identical() {
        for (name, sha) in [
            (
                "lab.rs",
                "1e0166cba5ad8a66c2500e06a155c6582ba2b7bed702a4a0f0a099f5040d88ea",
            ),
            (
                "x86_recall.rs",
                "42539b19170fb4e5a5de202dacf653bc7d174aef4af053b3b5f884cc5d372dc1",
            ),
            (
                "x86_recall_tests.rs",
                "d629d30e70270ae489c1a609e560f9bef45327e4ebba04ab65444074aaeedf34",
            ),
            (
                "x86_cxx.rs",
                "8dc59216a138773377f6861bd1f246a86dd114349c333fc9862abffc4b55b98f",
            ),
            (
                "x86_trace.rs",
                "5842a59dda4d70d2cb2e319e142a185151561df6d249212ca1e195cb481cd0b6",
            ),
        ] {
            assert_eq!(
                super::hex(&Sha256::digest(lab(name).as_bytes())),
                sha,
                "{name} moved"
            );
        }
    }

    /// Apply a unified diff to `text`, strictly: every context and removed
    /// line must match, and the hunks must be in order.
    fn apply(text: &str, patch: &str) -> String {
        let old: Vec<&str> = text.split_inclusive('\n').collect();
        let mut out = String::new();
        let mut at = 0;
        let mut lines = patch.split_inclusive('\n').peekable();
        while let Some(line) = lines.next() {
            let Some(header) = line.strip_prefix("@@ -") else {
                continue;
            };
            let start: usize = header.split([',', ' ']).next().unwrap().parse().unwrap();
            let start = start.max(1) - 1;
            assert!(start >= at, "hunks out of order at old line {start}");
            out.extend(old[at..start].iter().copied());
            at = start;
            while let Some(&body) = lines.peek() {
                if body.starts_with("@@ ") {
                    break;
                }
                lines.next();
                let (kind, rest) = body.split_at(1);
                match kind {
                    " " => {
                        assert_eq!(old[at], rest, "context at old line {}", at + 1);
                        out.push_str(rest);
                        at += 1;
                    }
                    "-" => {
                        assert_eq!(old[at], rest, "removed line at old line {}", at + 1);
                        at += 1;
                    }
                    "+" => out.push_str(rest),
                    "\\" => {}
                    _ => panic!("unexpected patch line {body:?}"),
                }
            }
        }
        out.extend(old[at..].iter().copied());
        out
    }

    /// The S3 oracle is the frozen `x86_recall.rs` plus one reviewed patch,
    /// and every line the patch adds carries `s3:`.
    #[test]
    fn the_s3_copy_is_the_frozen_lab_plus_its_patch() {
        let patch = lab("x86_recall_s3.patch");
        assert_eq!(
            apply(&lab("x86_recall.rs"), &patch),
            lab("x86_recall_s3.rs")
        );
        let added: Vec<&str> = patch
            .lines()
            .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
            .collect();
        assert!(added.len() >= 50, "{}", added.len());
        for line in added {
            assert!(
                line.contains("s3:"),
                "an added line without its marker: {line}"
            );
        }
        let removed = patch
            .lines()
            .filter(|l| l.starts_with('-') && !l.starts_with("---"))
            .count();
        assert_eq!(removed, 1, "only the instrumented entry point is renamed");
    }
}
