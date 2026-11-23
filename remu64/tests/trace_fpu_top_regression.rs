//! Parsed traces must not admit an impossible physical x87 stack slot.
use remu64::EngineMode;
use remu64::cpu::{CpuState, FpuState};
use remu64::trace::{InstructionDelta, StateWrite, Trace};
use std::io::ErrorKind;

fn encoded(top: u8, delta: bool) -> Vec<u8> {
    let mut initial = CpuState::new();
    if !delta {
        initial.fpu.top = top;
    }
    let writes = if delta {
        vec![StateWrite::Fpu(FpuState {
            top,
            ..FpuState::default()
        })]
    } else {
        Vec::new()
    };
    Trace {
        mode: EngineMode::Mode64,
        initial,
        deltas: vec![InstructionDelta {
            index: 0,
            rip: 0x1000,
            length: 1,
            writes,
            accesses: Vec::new(),
        }],
        unattributed_accesses: 0,
    }
    .to_bytes()
    .expect("finite public trace")
}

fn valid(top: u8, delta: bool) {
    let bytes = encoded(top, delta);
    let trace = Trace::from_bytes(&bytes).expect("physical TOP is valid");
    assert_eq!(trace.replay().fpu.top, top);
    assert_eq!(trace.to_bytes().expect("round trip"), bytes);
}
fn invalid(top: u8, delta: bool) {
    let error = Trace::from_bytes(&encoded(top, delta))
        .expect_err("out-of-range physical TOP must be rejected");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}
#[test]
fn initial_top_zero_round_trips() {
    valid(0, false);
}
#[test]
fn initial_top_seven_round_trips() {
    valid(7, false);
}
#[test]
fn delta_top_zero_round_trips() {
    valid(0, true);
}
#[test]
fn delta_top_seven_round_trips() {
    valid(7, true);
}
#[test]
fn initial_top_eight_is_rejected() {
    invalid(8, false);
}
#[test]
fn initial_top_255_is_rejected() {
    invalid(255, false);
}
#[test]
fn delta_top_eight_is_rejected() {
    invalid(8, true);
}
#[test]
fn delta_top_255_is_rejected() {
    invalid(255, true);
}
