use remu64::{
    CpuState, EngineMode,
    trace::{InstructionDelta, StateWrite, Trace},
};
use std::ops::ControlFlow::{Break, Continue};

fn trace(n: usize) -> Trace {
    let mut initial = CpuState::new();
    initial.rip = 0x1000;
    initial.regs[0] = 7;
    Trace {
        mode: EngineMode::Mode64,
        initial,
        deltas: (0..n)
            .map(|i| InstructionDelta {
                index: i as u64,
                rip: 0x1000,
                length: 2,
                // Repeated RIP and an empty write set still mark instruction boundaries.
                writes: if i % 2 == 1 {
                    vec![]
                } else {
                    vec![StateWrite::Gpr {
                        index: 0,
                        value: 100 + i as u64,
                    }]
                },
                accesses: vec![],
            })
            .collect(),
        unattributed_accesses: 0,
    }
}

#[test]
fn empty_trace_visits_its_only_state() {
    let t = trace(0);
    let mut seen = vec![];
    assert_eq!(
        t.visit_states(|i, s| {
            seen.push((i, s.rip, s.regs[0]));
            Continue::<(), _>(())
        }),
        Continue(())
    );
    assert_eq!(seen, [(0, 0x1000, 7)]);
}

#[test]
fn boundaries_include_no_write_records_and_final_state() {
    let t = trace(4);
    let mut seen = vec![];
    assert_eq!(
        t.visit_states(|i, s| {
            seen.push((i, s.rip, s.regs[0]));
            Continue::<(), _>(())
        }),
        Continue(())
    );
    assert_eq!(
        seen,
        [
            (0, 0x1000, 7),
            (1, 0x1000, 100),
            (2, 0x1000, 100),
            (3, 0x1000, 102),
            (4, 0x1000, 102)
        ]
    );
    for (i, ip, value) in seen {
        let sampled = t.state_before(i);
        assert_eq!((ip, value), (sampled.rip, sampled.regs[0]));
    }
    assert_eq!(t.initial.regs[0], 7);
    assert_eq!(t.replay().regs[0], 102);
}

#[test]
fn break_at_initial_middle_or_final_returns_the_callers_value() {
    let t = trace(4);
    for stop in [0, 2, 4] {
        let mut seen = Vec::new();
        let outcome = t.visit_states(|i, s| {
            seen.push(i);
            if i == stop {
                Break((i, s.regs[0]))
            } else {
                Continue(())
            }
        });
        let expected = match stop {
            0 => 7,
            2 => 100,
            _ => 102,
        };
        assert_eq!(outcome, Break((stop, expected)));
        assert_eq!(seen, (0..=stop).collect::<Vec<_>>());
    }
}
