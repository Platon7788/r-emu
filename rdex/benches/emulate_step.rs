//! The cost of one guest step on the path VectRE runs (task V.0,
//! `openspec/changes/engine-speed-tiers`).
//!
//!     cargo xtask host-lock -- cargo bench -p rdex --bench emulate_step
//!
//! VectRE never runs the plain interpreter that `cargo xtask bench` measures.
//! Every emulation goes through the `rdex::emulate` facade:
//! `EmulationEnvironment::new`, then `call`, with all four `Budget` limits set
//! and no trace. Under it every step runs through rdex's hooks, over a
//! copy-on-write memory on a shared base. On 2026-12-09 that step cost 266 ns
//! (`jmp $`) against 27 ns for the plain engine's hot loop. This file measures
//! that number, so a change to it is seen.
//!
//! What is printed, per workload:
//! - **ns per step as a slope** over two step limits, so environment build and
//!   report are excluded. The fastest of seven runs at each limit;
//! - the same **without the wall-time limit**, interleaved in the same run.
//!   Their ratio is the share the wall clock takes, and it is dimensionless.
//!
//! Absolute nanoseconds are dated in `emulate_step.recorded` and not compared;
//! the host's clock moves them. Not a gate step: it wants an idle host.

#[path = "../tests/pe_fixture/mod.rs"]
mod pe_fixture;

use rdex::emulate::{Call, EmulateLimits, EmulateOptions, EmulationEnvironment};
use rdex::function_probe::ProbeAbi;
use std::time::{Duration, Instant};

const LOW: u64 = 500_000;
const HIGH: u64 = 2_500_000;
const RUNS: usize = 7;

/// `jmp $`: the step itself, no data access.
const JMP_SELF: &[u8] = &[0xEB, 0xFE];
/// `mov rax,[rsp-8]; add rax,1; mov [rsp-8],rax; jmp` back: one load, one
/// store per three instructions, the shape of a decryptor's inner loop.
const MEM_LOOP: &[u8] = &[
    0x48, 0x8B, 0x44, 0x24, 0xF8, 0x48, 0x83, 0xC0, 0x01, 0x48, 0x89, 0x44, 0x24, 0xF8, 0xEB, 0xF0,
];

struct Workload {
    process: &'static rdex::PeProcess,
    entry: u64,
}

impl Workload {
    fn new(code: &[u8]) -> Self {
        let bytes = pe_fixture::Fixture::x64()
            .section(pe_fixture::Section::text(code.to_vec()))
            .build();
        let process: &'static rdex::PeProcess = Box::leak(Box::new(
            rdex::PeProcess::from_bytes("emulate_step.dll", &bytes).expect("fixture loads"),
        ));
        let entry = process.image().base() + u64::from(pe_fixture::TEXT_RVA);
        Self { process, entry }
    }

    /// Nanoseconds for one call that stops at `steps`, environment included.
    fn once(&self, steps: u64, wall: bool) -> f64 {
        let budget = rdex::Budget {
            instructions: Some(1 << 40),
            wall_time: wall.then_some(Duration::from_secs(3600)),
            calls: Some(1 << 30),
            host_bytes: Some(1 << 34),
        };
        let options = EmulateOptions::new().with_budget(budget);
        let mut limits = EmulateLimits::default();
        limits.max_steps = steps;
        let call = Call::new(self.entry, ProbeAbi::Win64).limits(limits);
        let t = Instant::now();
        let mut env = EmulationEnvironment::new(self.process, self.process.image(), &options)
            .expect("environment builds");
        let report = env.call(&call, &options).expect("call runs");
        let ns = t.elapsed().as_nanos() as f64;
        assert_eq!(report.steps, steps, "the run stopped before its step limit");
        ns
    }

    /// Slope in ns per step, with and without the wall-time limit, interleaved.
    fn slopes(&self) -> (f64, f64) {
        let mut best = [[f64::MAX; 2]; 2];
        for _ in 0..RUNS {
            for (w, wall) in [true, false].into_iter().enumerate() {
                for (s, steps) in [LOW, HIGH].into_iter().enumerate() {
                    best[w][s] = best[w][s].min(self.once(steps, wall));
                }
            }
        }
        let slope = |b: [f64; 2]| (b[1] - b[0]) / (HIGH - LOW) as f64;
        (slope(best[0]), slope(best[1]))
    }
}

fn main() {
    println!(
        "emulate_step: rdex::emulate, four budget limits, no trace; ns/step as a slope over {LOW}..{HIGH} steps, fastest of {RUNS}"
    );
    for (name, code) in [("jmp_self", JMP_SELF), ("mem_loop", MEM_LOOP)] {
        let (wall, nowall) = Workload::new(code).slopes();
        println!(
            "{name:<9} with wall_time {wall:>7.1} ns/step | without {nowall:>7.1} ns/step | wall share {:.2}",
            1.0 - nowall / wall
        );
    }
}
