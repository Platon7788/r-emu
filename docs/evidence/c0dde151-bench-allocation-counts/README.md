# Is extra allocation on the measured path behind the performance drift?

No additional Rust global-allocator traffic appeared in these seven stock workloads. This is a count of operations, **not elapsed time**, a whole-process allocation trace, or a relative speed claim.

| Release builds | Passes x shapes | Warm-up counter rows differing | Subsequent counter rows differing |
|---|---:|---:|---:|
| Performance record revision 4657ff17 vs c0dde151 | 3 x 7 per build | 0/7 | 0/14 |

Identical inputs: Cargo.lock, workspace Cargo.toml, benches/ratios.rs, benches/common/mod.rs and benches/perf.recorded. Receipt includes their hashes, both source commits, different executable hashes, identical driver digest, the per-pass public workload sinks and all four allocator counters. One process per revision. Workload creation is outside the counted interval. The first hot pass includes lazy initialization (7,696 allocations and one reallocation on either revision); the first straight and cold passes each allocate once. All seven workloads then run twice with zero allocation, reallocation, deallocation or requested bytes. A cold streaming guest is not a fresh host process. Counts exclude anything outside the Rust global allocator and say nothing about cache misses, memory copies or instruction count inside the emulator.

## How the observation was produced

On Windows x64, at each pinned source revision in a detached checkout, construct a temporary Rust example using the unchanged preamble, counts and complete workloads() from remu64/benches/ratios.rs. Replace its mod common; declaration with #[path = "../benches/common/mod.rs"] mod common; and replace the section beginning at one_pass (including its doc comment) with the attached counter-fragment.rs.txt. Build as remu64/examples/alloc_observer.rs using cargo +stable build --release --offline --locked -p remu64 --example alloc_observer --message-format=json. Run the executable named by the Cargo artifact. The observer only executes the repository's fixed arithmetic workloads. Reject mismatching source hashes, workload name, instruction limit or sink before comparing counters. Use the original uninstrumented benchmark, not this binary, for timing.

Separate evidence: the checkout's unmodified nine-window admission rule stopped in window two (1.815%, 2.271%; ceiling 2%, no builder processes). No timed Unicorn samples were collected in this check. The performance record and bands were not changed.
