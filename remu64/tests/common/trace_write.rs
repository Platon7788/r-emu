use remu64::{
    CpuState, EngineMode,
    trace::{AccessDirection, InstructionDelta, MemoryAccess, StateWrite, Trace},
};
use std::io::{self, Write};

fn fixture(n: usize) -> Trace {
    Trace {
        mode: EngineMode::Mode64,
        initial: CpuState::new(),
        unattributed_accesses: 0,
        deltas: (0..n)
            .map(|i| InstructionDelta {
                index: i as u64,
                rip: 0x1000,
                length: 2,
                writes: vec![StateWrite::Gpr {
                    index: 0,
                    value: i as u64,
                }],
                accesses: vec![MemoryAccess {
                    direction: AccessDirection::Write,
                    address: 0x2000,
                    data: vec![i as u8; 64],
                }],
            })
            .collect(),
    }
}

#[derive(Default)]
struct Short {
    bytes: Vec<u8>,
    interrupted: bool,
}
impl Write for Short {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = data.len().min(3);
        self.bytes.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        panic!("caller owns flushing")
    }
}

#[test]
fn short_writes_and_interruption_preserve_every_byte() {
    for n in [0, 1, 17] {
        let trace = fixture(n);
        let mut out = Short::default();
        let sink: &mut dyn Write = &mut out;
        trace.write_to(sink).unwrap();
        assert!(out.interrupted);
        assert_eq!(out.bytes, trace.to_bytes().unwrap());
        let parsed = Trace::from_bytes(&out.bytes).unwrap();
        assert_eq!(parsed.deltas, trace.deltas);
    }
}

struct Limited {
    left: usize,
    bytes: Vec<u8>,
    zero: bool,
}
impl Write for Limited {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.left == 0 {
            return if self.zero {
                Ok(0)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "fixture sink closed",
                ))
            };
        }
        let n = self.left.min(data.len());
        self.bytes.extend_from_slice(&data[..n]);
        self.left -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        panic!("encoder must not flush")
    }
}
#[test]
fn a_failed_sink_keeps_only_the_accepted_prefix() {
    let trace = fixture(2);
    let expected = trace.to_bytes().unwrap();
    for limit in [0, 11, expected.len() - 1] {
        for zero in [false, true] {
            let mut out = Limited {
                left: limit,
                bytes: vec![],
                zero,
            };
            let err = trace.write_to(&mut out).unwrap_err();
            assert_eq!(
                err.kind(),
                if zero {
                    io::ErrorKind::WriteZero
                } else {
                    io::ErrorKind::BrokenPipe
                }
            );
            if !zero {
                assert_eq!(err.to_string(), "fixture sink closed");
            }
            assert_eq!(out.bytes, expected[..limit]);
        }
    }
}

#[derive(Default)]
struct Count {
    total: usize,
    max_offer: usize,
}
impl Write for Count {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.total += data.len();
        self.max_offer = self.max_offer.max(data.len());
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        panic!("encoder must not flush")
    }
}
#[test]
fn non_collecting_sink_handles_many_records() {
    let trace = fixture(256);
    let mut sink = Count::default();
    trace.write_to(&mut sink).unwrap();
    assert_eq!(sink.total, trace.to_bytes().unwrap().len());
    assert!(sink.total > 16384 && sink.max_offer < sink.total);
}
