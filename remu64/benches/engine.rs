//! Criterion benches for the interpreter's per-instruction cost.
//!
//! Run with `cargo bench -p remu64 --bench engine`. This target is for a human
//! changing the engine: criterion samples, detects outliers, and compares
//! against the previous run in `target/criterion/`. The number that
//! `cargo xtask bench` checks against `benches/perf.recorded` comes from the
//! sibling `ratios` target, which drives these same workloads through a fixed
//! protocol; see `remu64/Cargo.toml` for why there are two.
//!
//! # What these measure, and why these shapes
//!
//! These shapes were chosen to decide whether a decode cache was worth
//! building: how much of an instruction's cost is decode — the ceiling on what
//! a cache can return — and how much of a real workload re-executes addresses,
//! which is how much of that ceiling it reaches. So the `engine` group runs
//! three address-reuse shapes, from total reuse to none at all, and the
//! `component` group takes the decode path apart into the pieces a cache would
//! and would not remove.
//!
//! **The cache exists now** (`src/engine/decode_cache.rs`, P4.1), and the same
//! three shapes are what say what it did: `hot_loop` and `straight_line` got
//! about 1.38x faster and `cold_line`, which never repeats an address, got 11%
//! slower. The `component` group did not move at all, which is how the win is
//! known to be in the engine rather than in the host. `benches/perf.recorded`
//! is the record; the numbers are not repeated here, because a figure in a
//! comment is a figure nothing re-takes.

mod common;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};

/// Instructions per iteration for the engine workloads.
const INSNS: usize = 100_000;

/// Instructions per iteration for `cold_line`, which needs three bytes of
/// mapped code per instruction and is the one workload that must not repeat an
/// address. Larger than [`INSNS`] so that "no reuse" means something: a body of
/// a hundred thousand would still be a small enough working set to flatter a
/// cache.
const COLD_INSNS: usize = 1_000_000;

/// Instructions per iteration for the component workloads, which are between
/// four and twenty-five times cheaper each.
const COMPONENT_INSNS: usize = 1_000_000;

fn engine_shapes(c: &mut Criterion) {
    let mut group = c.benchmark_group("engine");

    group.throughput(Throughput::Elements(INSNS as u64));

    let mut hot = common::engine_with(&common::hot_loop_code());
    group.bench_function("hot_loop", |b| {
        b.iter(|| common::run_engine(&mut hot, INSNS))
    });

    let mut straight = common::engine_with(&common::straight_line_code(common::STRAIGHT_LINE_BODY));
    group.bench_function("straight_line", |b| {
        b.iter(|| common::run_engine(&mut straight, INSNS))
    });

    group.throughput(Throughput::Elements(COLD_INSNS as u64));
    let mut cold = common::engine_with(&common::cold_line_code(COLD_INSNS));
    group.bench_function("cold_line", |b| {
        b.iter(|| common::run_engine(&mut cold, COLD_INSNS))
    });

    group.finish();
}

fn components(c: &mut Criterion) {
    let mut group = c.benchmark_group("component");
    group.throughput(Throughput::Elements(COMPONENT_INSNS as u64));

    let stream = common::component_stream();
    let offsets = common::component_offsets(stream.len());
    let engine = common::engine_with(&stream);

    group.bench_function("decode", |b| {
        b.iter(|| common::decode_only(&stream, &offsets, COMPONENT_INSNS))
    });
    group.bench_function("fetch", |b| {
        b.iter(|| common::fetch_only(&engine, &offsets, COMPONENT_INSNS))
    });
    group.bench_function("inst_bytes_buf", |b| {
        b.iter(|| common::inst_bytes_buf(&stream, &offsets, COMPONENT_INSNS))
    });
    group.bench_function("exec_check", |b| {
        b.iter(|| common::exec_check_only(&engine, &offsets, COMPONENT_INSNS))
    });

    group.finish();
}

criterion_group!(benches, engine_shapes, components);
criterion_main!(benches);
