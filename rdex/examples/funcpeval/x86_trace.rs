//! Post-judgement diagnostics only. Reuse charged instruction extents and raw
//! bytes; no new decoder, discovery evidence, GT input or budget override.
use super::{Node, PeImage, Reason, Relations, Walk};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn bytes(image: &PeImage, at: u32, len: u8) -> Option<String> {
    image
        .image()
        .get(at as usize..at as usize + usize::from(len))
        .map(|b| b.iter().map(|b| format!("{b:02x}")).collect())
}

pub(super) fn refusals(
    image: &PeImage,
    nodes: &BTreeMap<u32, Node>,
    walks: &BTreeMap<u32, Walk>,
    relations: &Relations,
) -> BTreeMap<u32, Value> {
    let mut result = BTreeMap::new();
    let mut queries = BTreeMap::<u32, BTreeMap<u32, Vec<u32>>>::new();
    for (&target, node) in nodes {
        let Some(reason) = &node.reason else { continue };
        let request = match *reason {
            Reason::InsideBody(owner) => Some((owner, target)),
            Reason::BodyInconsistent(at) => Some((target, at)),
            Reason::Overlap(_) => None,
            _ => continue,
        };
        result.insert(
            target,
            json!({"reason":format!("{reason:?}"),"covering":[],"requested":[]}),
        );
        if let Some((owner, at)) = request {
            queries
                .entry(owner)
                .or_default()
                .entry(at)
                .or_default()
                .push(target);
        }
    }
    // Final R5 / cross-walk conflict causes retain the actual owning walk.
    // The uncached test seam does not populate this cache; mark absent evidence
    // explicitly instead of inventing an owner for it.
    for (&(owner, target), reason) in &relations.alignment {
        if nodes[&owner].accepted && nodes[&target].reason.as_ref() == Some(reason) {
            let at = match *reason {
                Reason::Overlap(_) => target,
                Reason::BodyInconsistent(at) => at,
                _ => continue,
            };
            queries
                .entry(owner)
                .or_default()
                .entry(at)
                .or_default()
                .push(target);
        }
    }
    for (owner, mut points) in queries {
        for targets in points.values_mut() {
            targets.sort_unstable();
            targets.dedup();
        }
        for (&at, targets) in &points {
            for target in targets {
                result.get_mut(target).unwrap()["requested"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"owner":owner,"query":at,"walked":walks.contains_key(&owner)}));
            }
        }
        let Some(walk) = walks.get(&owner) else {
            continue;
        };
        // Replay each run's own charged boundaries, advancing once over its
        // prefix for sorted queries. Byte coverage alone cannot assign an
        // instruction from a different decode path to this run.
        for run in if walk.provenance.is_empty() {
            &walk.runs
        } else {
            &walk.provenance
        } {
            let mut cursor = run.lo;
            for (&at, targets) in points.range(run.lo..run.hi) {
                while cursor < run.hi {
                    let Ok(index) = walk
                        .instructions
                        .binary_search_by_key(&cursor, |&(site, _)| site)
                    else {
                        break;
                    };
                    let (site, len) = walk.instructions[index];
                    if site + u32::from(len) <= at {
                        cursor += u32::from(len);
                        continue;
                    }
                    let origin_bytes = run.origin.and_then(|origin| {
                        walk.instructions
                            .binary_search_by_key(&origin, |&(site, _)| site)
                            .ok()
                            .and_then(|i| bytes(image, origin, walk.instructions[i].1))
                    });
                    let witness = json!({"owner":owner,"query":at,"address":site,"bytes":bytes(image,site,len),"weak":run.weak,"tail":run.tail,"edge":run.edge,"edge_from":run.origin,"edge_from_bytes":origin_bytes,"first_call":run.first_call});
                    for target in targets {
                        result.get_mut(target).unwrap()["covering"]
                            .as_array_mut()
                            .unwrap()
                            .push(witness.clone());
                    }
                    break;
                }
            }
        }
    }
    result
}
