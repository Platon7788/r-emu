//! S3 trace driver for a target and its first proposer.
// The frozen laboratory plus its instrumentation patch, kept in the frozen
// file's layout (rustfmt would move the patch's markers), as funcpeval.rs does.
#[rustfmt::skip]
#[path = "funcpeval/x86_recall_s3.rs"]
#[allow(dead_code)]
mod x86_recall_s3;
use rdex::{function_map::FunctionMap, pe_image::PeImage};
fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).expect("image path");
    let bytes = std::fs::read(path)?;
    let image = PeImage::load(&bytes)?;
    let map = FunctionMap::of_with_type_recovery(&image);
    let mut v = x86_recall_s3::variants()
        .into_iter()
        .find(|v| v.name == "R-inh-sb-ehu")
        .unwrap();
    v.s3_scan_skip_all = true;
    let anchor = x86_recall_s3::run(&image, &map, v, &mut || false)?;
    let target = 0x7d08;
    let proposer = anchor.first_proposers.get(&target);
    println!("anchor target={target:#x} proposer={proposer:?}");
    v.s3_scan_skip_all = false;
    let normal = x86_recall_s3::run(&image, &map, v, &mut || false)?;
    if let Some((Some(owner), site, _)) = proposer {
        println!(
            "owner={owner:#x} site={site:#x} normal accepted={:?} refused={:?} rule={:?} walked={} proposer={:?}",
            normal.accepted.get(owner),
            normal.refused.get(owner),
            normal.rule.get(owner),
            normal.walked.contains(owner),
            normal.first_proposers.get(owner)
        );
        println!(
            "anchor owner accepted={:?} refused={:?} rule={:?} walked={}",
            anchor.accepted.get(owner),
            anchor.refused.get(owner),
            anchor.rule.get(owner),
            anchor.walked.contains(owner)
        );
    }
    println!(
        "normal target proposer={:?} accepted={:?} refused={:?}",
        normal.first_proposers.get(&target),
        normal.accepted.get(&target),
        normal.refused.get(&target)
    );
    Ok(())
}
