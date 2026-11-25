//! Untimed acceptance for the code and run boundary used by the engine benchmarks.
//! Keep the expectation independent of the decoder and engine flag helpers.
#[path = "../common/mod.rs"]
pub mod workloads;

use remu64::{Engine, OwnedMemory, Permission, Register, memory::MemoryTrait as _};

#[derive(Clone, Copy, Debug)]
pub enum Shape {
    Hot,
    Straight,
    Cold,
}

const PAGE: usize = 4096;
const BASE: u64 = 0x1000;
const BODY: usize = 1024;
const GPRS: [Register; 16] = {
    use Register::*;
    [
        RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15,
    ]
};

impl Shape {
    // Check every opcode byte (including the signed displacement), not merely
    // the total length: INC RBX instead of INC RAX costs the same three bytes.
    fn code(self, count: usize) -> Vec<u8> {
        assert_eq!(workloads::CODE_BASE, BASE);
        let (code, increments) = match self {
            Self::Hot => {
                let code = workloads::hot_loop_code();
                assert_eq!(code, [0x48, 0xff, 0xc0, 0x48, 0xff, 0xc3, 0xeb, 0xf8]);
                return code;
            }
            Self::Straight => {
                assert_eq!(workloads::STRAIGHT_LINE_BODY, BODY);
                let code = workloads::straight_line_code(workloads::STRAIGHT_LINE_BODY);
                assert_eq!(code.len(), BODY * 3 + 5);
                assert_eq!(&code[BODY * 3..], &[0xe9, 0xfb, 0xf3, 0xff, 0xff]);
                (code, BODY)
            }
            Self::Cold => (workloads::cold_line_code(count), count),
        };
        assert_eq!(
            code.len(),
            increments * 3 + if matches!(self, Self::Straight) { 5 } else { 0 }
        );
        assert!(
            code[..increments * 3]
                .as_chunks::<3>()
                .0
                .iter()
                .all(|i| *i == [0x48, 0xff, 0xc0])
        );
        code
    }

    // INC/INC/JMP, INC*1024/JMP, or INC only. A jump consumes a slot but
    // does not update flags. At each new start the IP resets, the GPRs do not.
    fn step(self, count: u64, regs: &mut [u64; 16], flags: &mut u64) -> u64 {
        let (a, b, ip, last_reg) = match self {
            Self::Hot => {
                let (cycles, rem) = (count / 3, count % 3);
                (
                    cycles + u64::from(rem >= 1),
                    cycles + u64::from(rem == 2),
                    3 * rem,
                    usize::from(rem != 1),
                )
            }
            Self::Straight => {
                let cycle = BODY as u64 + 1;
                (count - count / cycle, 0, 3 * (count % cycle), 0)
            }
            Self::Cold => (count, 0, 3 * count, 0),
        };
        regs[0] = regs[0].wrapping_add(a);
        regs[1] = regs[1].wrapping_add(b);
        let result = regs[last_reg];
        // INC writes PF, AF, ZF, SF and OF, but not CF or control bits.
        *flags = (*flags & !0x8d4)
            | (u64::from((result as u8).count_ones().is_multiple_of(2)) << 2)
            | (u64::from(result & 0xf == 0) << 4)
            | (u64::from(result == 0) << 6)
            | ((result >> 63) << 7)
            | (u64::from(result == 1 << 63) << 11);
        BASE + ip
    }
}

fn check_image(e: &Engine<OwnedMemory>, code: &[u8]) {
    for (index, chunk) in code.chunks(PAGE).enumerate() {
        let address = BASE + (index * PAGE) as u64;
        assert_eq!(
            e.memory.permissions(address).unwrap().bits(),
            Permission::ALL.bits()
        );
        let mut actual = [0; PAGE];
        e.memory.read(address, &mut actual).unwrap();
        assert!(actual.starts_with(chunk), "code changed on page {index}");
        assert!(
            actual[chunk.len()..].iter().all(|&v| v == 0),
            "padding changed on page {index}"
        );
    }
    assert!(
        !e.memory
            .is_mapped(BASE + (code.len().div_ceil(PAGE) * PAGE) as u64)
    );
}

/// Architectural state observed through the engine API, in GPRS order.
pub struct State {
    pub rip: u64,
    pub gprs: [u64; 16],
    pub rflags: u64,
}

impl State {
    fn read(e: &Engine<OwnedMemory>) -> Self {
        Self {
            rip: e.reg_read(Register::RIP),
            gprs: GPRS.map(|reg| e.reg_read(reg)),
            rflags: e.reg_read(Register::RFLAGS),
        }
    }
}

pub struct Verified {
    pub image: Vec<u8>,
    pub initial: State,
    pub after: Vec<State>,
}

/// A fresh mapped engine for a sequence of starts. `None` uses the benchmark's
/// ordinary initial register state; `Some` seeds a carry and wraparound witness.
/// Return the actual mapped code payload and the complete observed GPR states.
pub fn verify(shape: Shape, counts: &[usize], seed: Option<(u64, u64)>) -> Verified {
    assert!(
        !counts.is_empty() && !counts.contains(&0),
        "count zero would be unlimited"
    );
    let code = shape.code(*counts.iter().max().unwrap());
    let mut e = workloads::engine_with(&code);
    let mut regs = [0; 16];
    let mut flags = 0x202;
    if let Some((a, b)) = seed {
        for (i, v) in regs.iter_mut().enumerate() {
            *v = 0x5a00 + i as u64;
        }
        regs[0] = a;
        regs[1] = b;
        flags |= 0x401; // CF and DF are not INC outputs
        for (reg, val) in GPRS.into_iter().zip(regs) {
            e.reg_write(reg, val);
        }
        e.reg_write(Register::RFLAGS, flags);
    }
    assert_eq!(GPRS.map(|r| e.reg_read(r)), regs);
    assert_eq!(e.reg_read(Register::RFLAGS), flags);
    let initial = State::read(&e);
    check_image(&e, &code);
    let mut after = Vec::with_capacity(counts.len());
    for (pass, &n) in counts.iter().enumerate() {
        let ip = shape.step(n as u64, &mut regs, &mut flags);
        let sink = workloads::run_engine(&mut e, n);
        assert_eq!(
            (sink, e.reg_read(Register::RIP)),
            (ip, ip),
            "{shape:?} pass {pass} count {n}"
        );
        let state = State::read(&e);
        assert_eq!(state.gprs, regs, "{shape:?} pass {pass} count {n}");
        assert_eq!(state.rflags, flags, "{shape:?} pass {pass} count {n}");
        check_image(&e, &code);
        after.push(state);
    }
    Verified {
        image: code,
        initial,
        after,
    }
}
