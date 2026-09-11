//! The measurement `cargo xtask bench` compares against `benches/perf.recorded`.
//!
//! Run it directly with `cargo bench -p remu64 --bench ratios`, or through
//! `cargo xtask bench`, which parses this program's stdout and does the
//! comparing. It is a plain `main` rather than a criterion target for one
//! reason: criterion has no public API that hands its estimate back to the
//! program that produced it, and a record that cannot be compared against
//! automatically is a diary.
//!
//! # The protocol, which is what the record is a record of
//!
//! One discarded warm-up pass, then [`MEASURED_PASSES`] measured passes. **A
//! pass runs every workload once, in the same order** — the workloads are
//! interleaved rather than each being measured to completion in turn, and that
//! is the whole design.
//!
//! The reason is that no absolute figure taken here is reproducible. Measured
//! on the reference host with the machine nominally idle, four consecutive runs
//! of an earlier, non-interleaved version put `hot_loop` at 141.8, 140.4, 169.0
//! and 141.4 ns per instruction. A number that moves 20% between runs cannot be
//! a ratchet. What *can* be one is a ratio between two workloads measured
//! within a second of each other, because whatever the host was doing to the
//! clock rate was doing it to both. Interleaving is what makes that true;
//! measuring workload A to completion and then workload B does not.
//!
//! So this program emits **every sample**, and `xtask` forms each ratio
//! per-pass before taking a median across passes. Handing over medians only
//! would throw away exactly the pairing that makes the ratio worth having.
//!
//! # Output
//!
//! Machine-readable lines on **stdout**, one per workload, and a human table on
//! **stderr**. Keeping them apart is what lets `xtask` capture the numbers
//! while the person watching still sees progress.

mod common;

use std::time::Instant;

use remu64::{Engine, OwnedMemory};

/// Passes kept, after one warm-up pass is discarded.
///
/// Odd, so a median over passes is a measured value and not the mean of two.
const MEASURED_PASSES: usize = 9;

/// The version tag on the machine-readable stream. `xtask` refuses a stream it
/// does not recognise rather than parsing an older or newer shape as if it were
/// this one.
const STREAM_VERSION: &str = "remu64-bench 1";

/// The instruction counts, chosen so that one repetition of each workload takes
/// roughly a third of a second on the reference host. They are constants rather
/// than a calibration pass because they are part of the protocol: a harness
/// that picks its own iteration count from a pilot run measures a slightly
/// different thing on every host, and then the record is of nothing in
/// particular.
mod counts {
    /// `hot_loop`, `straight_line` and `cold_line`.
    pub const ENGINE: usize = 3_000_000;
    /// `decode`, the most expensive of the components.
    pub const DECODE: usize = 12_000_000;
    /// `inst_bytes_buf`, which is cheap enough to need a count of its own if a
    /// pass over it is to last long enough to be worth timing.
    pub const BUF: usize = 100_000_000;
    /// `fetch`.
    pub const FETCH: usize = 30_000_000;
    /// `exec_check`, the cheapest.
    pub const CHECK: usize = 50_000_000;
}

/// One workload: what to call it, how many instructions a pass runs it for, and
/// how to run it.
struct Workload {
    name: &'static str,
    insns: usize,
    run: Box<dyn FnMut(usize) -> u64>,
    samples: Vec<f64>,
}

fn workloads() -> Vec<Workload> {
    let hot_code = common::hot_loop_code();
    let straight_code = common::straight_line_code(common::STRAIGHT_LINE_BODY);
    let cold_code = common::cold_line_code(counts::ENGINE);
    let stream = common::component_stream();
    let offsets = common::component_offsets(stream.len());

    let mut hot: Engine<OwnedMemory> = common::engine_with(&hot_code);
    let mut straight: Engine<OwnedMemory> = common::engine_with(&straight_code);
    let mut cold: Engine<OwnedMemory> = common::engine_with(&cold_code);

    // The component engine has the whole stream mapped, not just one copy of
    // the loop: `fetch` and `exec_check` walk the same offsets `decode` does.
    let component_engine: Engine<OwnedMemory> = common::engine_with(&stream);

    let decode_stream = stream.clone();
    let decode_offsets = offsets.clone();
    let buf_stream = stream.clone();
    let buf_offsets = offsets.clone();
    let fetch_engine = component_engine;
    let fetch_offsets = offsets.clone();
    let check_engine: Engine<OwnedMemory> = common::engine_with(&stream);
    let check_offsets = offsets;

    let make = |name, insns, run| Workload {
        name,
        insns,
        run,
        samples: Vec::new(),
    };

    vec![
        make(
            "hot_loop",
            counts::ENGINE,
            Box::new(move |n| common::run_engine(&mut hot, n)) as Box<dyn FnMut(usize) -> u64>,
        ),
        make(
            "straight_line",
            counts::ENGINE,
            Box::new(move |n| common::run_engine(&mut straight, n)),
        ),
        make(
            "cold_line",
            counts::ENGINE,
            Box::new(move |n| common::run_engine(&mut cold, n)),
        ),
        make(
            "decode",
            counts::DECODE,
            Box::new(move |n| common::decode_only(&decode_stream, &decode_offsets, n)),
        ),
        make(
            "fetch",
            counts::FETCH,
            Box::new(move |n| common::fetch_only(&fetch_engine, &fetch_offsets, n)),
        ),
        make(
            "inst_bytes_buf",
            counts::BUF,
            Box::new(move |n| common::inst_bytes_buf(&buf_stream, &buf_offsets, n)),
        ),
        make(
            "exec_check",
            counts::CHECK,
            Box::new(move |n| common::exec_check_only(&check_engine, &check_offsets, n)),
        ),
    ]
}

/// Nanoseconds per instruction for one pass over one workload.
fn one_pass(workload: &mut Workload) -> f64 {
    let started = Instant::now();
    let sink = (workload.run)(workload.insns);
    let elapsed = started.elapsed();
    // The accumulator every workload returns exists so the optimiser cannot
    // delete the loop that produced it. Consuming it here is the last link in
    // that chain: `black_box` inside the workload keeps the value alive, and
    // this keeps the call itself from being folded away.
    std::hint::black_box(sink);
    elapsed.as_secs_f64() * 1e9 / workload.insns as f64
}

/// The median of an already-sorted-on-demand copy of `samples`.
fn median(samples: &[f64]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).expect("no NaN in a duration"));
    sorted[sorted.len() / 2]
}

fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    let passes = if quick { 3 } else { MEASURED_PASSES };

    let mut workloads = workloads();

    // Discarded: the first pass pays for the page faults on the freshly written
    // code regions and for whatever the branch predictors have not learned yet.
    for workload in &mut workloads {
        one_pass(workload);
    }

    for _ in 0..passes {
        for workload in &mut workloads {
            let ns = one_pass(workload);
            workload.samples.push(ns);
        }
    }

    println!("{STREAM_VERSION}");
    println!("protocol: warmup=1 passes={passes} interleaved=1");

    eprintln!();
    eprintln!(
        "{:<16} {:>12} {:>10} {:>10} {:>9}",
        "workload", "insns/pass", "ns/insn", "M insn/s", "spread"
    );
    eprintln!("{}", "-".repeat(61));

    for workload in &workloads {
        let mid = median(&workload.samples);
        let lo = workload
            .samples
            .iter()
            .copied()
            .fold(f64::INFINITY, f64::min);
        let hi = workload
            .samples
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        let samples: Vec<String> = workload.samples.iter().map(|s| format!("{s:.4}")).collect();

        println!(
            "workload: {} insns={} samples={}",
            workload.name,
            workload.insns,
            samples.join(",")
        );
        eprintln!(
            "{:<16} {:>12} {:>10.2} {:>10.2} {:>8.1}%",
            workload.name,
            workload.insns,
            mid,
            1000.0 / mid,
            (hi - lo) / mid * 100.0
        );
    }
    eprintln!();
}
