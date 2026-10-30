//! X86-FINALLY output adapter (not frozen). Runs the frozen laboratory's
//! R-inh-sb-ehu and the X86-FINALLY revision's variants on one image's
//! pre-discovery seeds and writes one JSONL row per image and variant:
//! start precision and recall, precision per accepting source (each
//! promotion rule), and the starts each revision adds or drops against the
//! frozen reference with their ground-truth verdicts. Rows carry RVAs and
//! counts, never corpus bytes.
use super::{Sample, Truth, x86_recall, x86_recall_fin as fin};
use rdex::function_map::FunctionMap;
use rdex::pe_image::PeImage;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

/// The revision's variants measured beside the frozen reference.
pub(super) const VARIANTS: &[&str] = &["fin-tail"];

pub(super) fn measure(
    path: &Path,
    sample: &Sample,
    image: &PeImage,
    seeds: &FunctionMap,
    truth: &Truth,
) -> anyhow::Result<()> {
    let mut file = std::io::BufWriter::new(std::fs::OpenOptions::new().append(true).open(path)?);
    let gt: BTreeSet<u32> = truth.starts.iter().copied().collect();
    let baseline: BTreeSet<u32> = seeds.functions().iter().map(|f| f.start).collect();
    if image.is_64_bit() {
        return Ok(());
    }
    let began = Instant::now();
    let frozen_variant = x86_recall::variants()
        .into_iter()
        .find(|v| v.name == "R-inh-sb-ehu")
        .expect("frozen variant");
    let frozen = x86_recall::run(image, seeds, frozen_variant, &mut || false)?;
    let frozen_seconds = began.elapsed().as_secs_f64();
    anyhow::ensure!(!frozen.cancelled, "frozen laboratory cancelled");
    let accepted: BTreeMap<u32, Vec<String>> = frozen
        .accepted
        .iter()
        .map(|(&at, s)| (at, s.iter().map(|s| format!("{s:?}")).collect()))
        .collect();
    let mut rows = vec![("R-inh-sb-ehu", accepted.clone(), frozen_seconds, None)];
    for &name in VARIANTS {
        let v = fin::variants()
            .into_iter()
            .find(|v| v.name == name)
            .expect("revision variant");
        let began = Instant::now();
        let r = fin::run(image, seeds, v, &mut || false)?;
        let seconds = began.elapsed().as_secs_f64();
        anyhow::ensure!(!r.cancelled, "revision cancelled");
        let a: BTreeMap<u32, Vec<String>> = r
            .accepted
            .iter()
            .map(|(&at, s)| (at, s.iter().map(|s| format!("{s:?}")).collect()))
            .collect();
        let refused: BTreeMap<u32, String> = r
            .refused
            .iter()
            .map(|(&at, why)| (at, format!("{why:?}")))
            .collect();
        rows.push((name, a, seconds, Some((refused, r.rule.clone()))));
    }
    for (name, accepted, seconds, refusals) in &rows {
        let mut starts = baseline.clone();
        starts.extend(accepted.keys());
        let tp = starts.intersection(&gt).count();
        // Per source: [accepted, of them ground truth, sole source, sole and gt].
        let mut sources: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
        for (at, kinds) in accepted {
            for kind in kinds {
                let e = sources.entry(kind.as_str()).or_default();
                e[0] += 1;
                e[1] += usize::from(gt.contains(at));
                if kinds.len() == 1 {
                    e[2] += 1;
                    e[3] += usize::from(gt.contains(at));
                }
            }
        }
        let dropped: Vec<_> = rows[0]
            .1
            .keys()
            .filter(|at| !accepted.contains_key(at))
            .map(|&at| {
                let why = refusals
                    .as_ref()
                    .and_then(|(r, rule)| r.get(&at).map(|w| (w.clone(), rule.get(&at).copied())));
                json!({"rva":at,"gt":gt.contains(&at),"refusal":why})
            })
            .collect();
        let added: Vec<_> = accepted
            .keys()
            .filter(|at| !rows[0].1.contains_key(at))
            .map(|&at| json!({"rva":at,"gt":gt.contains(&at)}))
            .collect();
        writeln!(
            file,
            "{}",
            json!({"sample":sample.label(),"variant":name,"gt":gt.len(),"reported":starts.len(),
                "tp":tp,"baseline_reported":baseline.len(),"baseline_tp":baseline.intersection(&gt).count(),
                "sources_count_gt_sole_sole_gt":sources,"dropped_vs_frozen":dropped,
                "added_vs_frozen":added,"seconds":seconds})
        )?;
    }
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    /// X86-FINALLY-PORT: the revision is the decision oracle and frozen from
    /// here on (as `x86_recall.rs` is), at the text c6971d02 committed: the
    /// SHA-256 of its text with CRLF read as LF.
    #[test]
    fn the_decision_revision_is_byte_identical() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("examples/funcpeval/x86_recall_fin.rs");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .replace("\r\n", "\n");
        let digest: String = Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest, "1de22cab7501caac068dd4277b3f24719d03c613fbb55e99629f6cce3efec0e5",
            "x86_recall_fin.rs moved"
        );
    }
}
