//! The off-line evidence for task WOW64-CTX: every thread of every 64-bit
//! writer's cell of the dump corpus's x86 witness legs, its 32-bit context
//! read by `MinidumpLoader::thread_context_of_width` (out of the WOW64 CPU
//! area), against the `CONTEXT_X86` the 32-bit writers recorded for the same
//! thread at the same moment.
//!
//! ```text
//! cargo run -p rdex --example wow64_context_corpus -- D:\rdex-corpus
//! ```
//!
//! The corpus is not in the repository and this is not a gate step: it is
//! run once and its table is quoted, dated, in the task's report. Cells are
//! paired by the manifest's `moment` column (`mid` with `mid`); the 32-bit
//! side's own cells are first held to each other, so a disagreement between
//! two 32-bit writers is not mistaken for a finding about the reader.

use std::collections::BTreeMap;
use std::path::Path;

use rdex::minidump_loader::MinidumpLoader;
use rdex::teb_worlds::TebWidth;
use rdex::wow64_context::ContextSource;

/// The registers compared: EIP, the eight GPRs in encoding order, EFLAGS,
/// MXCSR and XMM0..7.
type Registers = (u64, Vec<u64>, u64, u32, Vec<u128>);

fn registers(context: &rdex::ThreadContext) -> Registers {
    (
        context.rip,
        context.gprs().to_vec(),
        context.rflags,
        context.mxcsr,
        context.xmms().to_vec(),
    )
}

fn main() {
    let root = std::env::args()
        .nth(1)
        .unwrap_or_else(|| r"D:\rdex-corpus".to_string());
    let root = Path::new(&root);
    let manifest = std::fs::read_to_string(root.join("manifest.tsv")).expect("manifest.tsv");
    // leg -> [(cell path, writer, moment)]
    let mut legs: BTreeMap<String, Vec<(String, String, String)>> = BTreeMap::new();
    for line in manifest.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 9 || !fields[0].starts_with("witness/x86") {
            continue;
        }
        let leg = fields[0]
            .rsplit_once('/')
            .expect("a cell path")
            .0
            .to_string();
        legs.entry(leg).or_default().push((
            fields[0].to_string(),
            fields[3].to_string(),
            fields[7].to_string(),
        ));
    }

    let mut totals: BTreeMap<String, usize> = BTreeMap::new();
    for (leg, cells) in &legs {
        // The 32-bit writers' record of each thread, per moment.
        let mut truth: BTreeMap<(String, u32), (Registers, String)> = BTreeMap::new();
        let mut truth_disagreements = 0usize;
        for (path, writer, moment) in cells {
            if !(writer == "dbghelp32" || writer == "cdb-x86") {
                continue;
            }
            let loader = MinidumpLoader::load(root.join(path)).expect("a 32-bit cell loads");
            for tid in loader.thread_ids() {
                let Ok(answer) = loader.thread_context_of_width(tid, TebWidth::Bits32) else {
                    continue;
                };
                assert_eq!(answer.source, ContextSource::Recorded);
                let got = registers(&answer.context);
                match truth.get(&(moment.clone(), tid)) {
                    Some((seen, by)) if *seen != got => {
                        truth_disagreements += 1;
                        println!(
                            "{leg}: 32-bit writers disagree on thread {tid} at {moment}: {by} vs {path}"
                        );
                    }
                    Some(_) => {}
                    None => {
                        truth.insert((moment.clone(), tid), (got, path.clone()));
                    }
                }
            }
        }
        println!(
            "== {leg}: {} (moment, thread) references from 32-bit writers, {truth_disagreements} disagreements among them",
            truth.len()
        );

        for (path, writer, moment) in cells {
            if !(writer == "dbghelp64" || writer == "cdb-x64") {
                continue;
            }
            let loader =
                MinidumpLoader::load_native_view_of_wow64(root.join(path)).expect("a 64-bit cell");
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for tid in loader.thread_ids() {
                let verdict = match loader.thread_context_of_width(tid, TebWidth::Bits32) {
                    Err(refusal) => format!("refused {}", refusal.code()),
                    Ok(answer) => match truth.get(&(moment.clone(), tid)) {
                        None => "no reference".to_string(),
                        Some((expected, _)) => {
                            let source = match answer.source {
                                ContextSource::CpuArea { .. } => "cpu-area",
                                ContextSource::CompatibilityModeFrame => "compat-frame",
                                _ => "other",
                            };
                            if registers(&answer.context) == *expected {
                                format!("match ({source})")
                            } else {
                                println!(
                                    "  MISMATCH {path} thread {tid}: got {:x?} expected {:x?}",
                                    registers(&answer.context),
                                    expected
                                );
                                format!("mismatch ({source})")
                            }
                        }
                    },
                };
                println!("  {path} thread {tid}: {verdict}");
                *counts.entry(verdict.clone()).or_default() += 1;
                *totals.entry(verdict).or_default() += 1;
            }
            println!("  {path} [{moment}]: {counts:?}");
        }
    }
    println!("TOTAL over every 64-bit cell and thread: {totals:?}");
}
