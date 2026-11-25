//! Typed cancellation during a finite guest loop. No wall clock or racing thread.
#[path = "../../../rdex/tests/pe_fixture/mod.rs"]
mod pe_fixture;
use pe_fixture::{DATA_RVA, Fixture, Section, TEXT_RVA};
use rdex::function_probe::{
    ProbeAbi, ProbeEnding, ProbeEnvironment, ProbeInput, ProbeOptions, ProbeRefusal, ProbeReport,
    probe_function_with,
};
use rdex::{PeProcess, ProcessTrait};
use std::fmt::Write;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn run_width(wide: bool) {
    // CALL/POP obtains a position-independent base at TEXT_RVA + 5 on either ISA.
    // Load the original byte, increment the guest's copy, add 100 to EAX, return.
    let disp = (DATA_RVA - TEXT_RVA - 5).to_le_bytes();
    let mut text = vec![0xe8, 0, 0, 0, 0, 0x5a, 0x0f, 0xb6, 0x82];
    text.extend(disp);
    text.extend([0xfe, 0x82]);
    text.extend(disp);
    text.extend([0xb9, 100, 0, 0, 0, 0xff, 0xc0, 0xff, 0xc9, 0x75, 0xfa, 0xc3]);
    let fixture = if wide { Fixture::x64() } else { Fixture::x86() };
    let bytes = fixture
        .section(Section::text(text))
        .section(Section::data(vec![7]))
        .build();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in &bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    println!("image bits={} hex={hex}", if wide { 64 } else { 32 });
    let process = PeProcess::from_bytes("finite-counter.bin", &bytes).unwrap();
    let base = process.image().base();
    let source = process.create_memory().unwrap();
    let source_byte = || source.read_u8(base + u64::from(DATA_RVA)).unwrap();
    assert_eq!(source_byte(), 7);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let abi = if wide {
        ProbeAbi::Win64
    } else {
        ProbeAbi::Cdecl
    };
    let input = ProbeInput::new(base + u64::from(TEXT_RVA), abi);
    let mut run = |cap: u64, at: usize| {
        let mut input = input.clone();
        input.limits.max_steps = cap;
        let calls = Arc::new(AtomicUsize::new(0));
        let n = Arc::clone(&calls);
        let options = ProbeOptions::new().with_cancel(Arc::new(move || {
            n.fetch_add(1, Ordering::Relaxed) + 1 == at
        }));
        let result = probe_function_with(&mut env, &input, &options);
        (result, calls.load(Ordering::Relaxed))
    };
    let data = base + u64::from(DATA_RVA);
    let marker = |r: &ProbeReport| {
        r.writes
            .iter()
            .any(|w| w.start == data && w.end == data + 1 && w.first_step == 4)
    };
    let (baseline, asks) = run(512, 0);
    let baseline = baseline.unwrap();
    assert!(matches!(baseline.ending, ProbeEnding::Returned));
    assert!(marker(&baseline));
    assert_eq!((baseline.regs_after.gpr[0], baseline.steps), (107, 306));
    let (early, n) = run(512, 1);
    assert!(matches!(early, Err(ProbeRefusal::Cancelled)));
    assert_eq!(n, 1);
    for (k, cut) in [(2, 64), (3, 128)] {
        // Identical cancellation predicate and input. One fewer admitted step
        // must return a report with the real guest write, not a cancellation.
        let (short, n) = run(cut - 1, k);
        let short = short.unwrap();
        assert!(matches!(short.ending, ProbeEnding::StepLimit { .. }) && marker(&short));
        assert_eq!((short.steps, n), (cut - 1, k - 1));
        let (at_boundary, n) = run(cut, k);
        assert!(matches!(at_boundary, Err(ProbeRefusal::Cancelled)));
        assert_eq!(n, k);
        let (mid, n) = run(512, k);
        assert!(matches!(mid, Err(ProbeRefusal::Cancelled)));
        assert_eq!(n, k);
        println!(
            "cancel bits={} prefix={} marker_step=4 next_cap={} poll={} result=Cancelled",
            if wide { 64 } else { 32 },
            short.steps,
            cut,
            n
        );
    }
    assert_eq!(source_byte(), 7);
    let (again, n) = run(512, 0);
    let again = again.unwrap();
    assert_eq!(again, baseline);
    assert_eq!(n, asks);
    let mut plain_input = input.clone();
    plain_input.limits.max_steps = 512;
    let plain = rdex::function_probe::probe_function(&mut env, &plain_input).unwrap();
    assert_eq!(plain, again);
    assert_eq!(source_byte(), 7);
    println!(
        "reuse bits={} polls={} steps={} returned={} fresh_marker={} same_report=true plain_equal=true source={}",
        if wide { 64 } else { 32 },
        n,
        again.steps,
        again.regs_after.gpr[0],
        marker(&again),
        source_byte()
    );
}
fn main() {
    run_width(false);
    run_width(true);
}
