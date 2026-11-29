use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, RunStop, f80::F80, hooks::NoHooks,
    memory::MemoryTrait as _,
};

const PC: u64 = 0x1000;
const J: u64 = 1 << 63;
const B: u16 = 16383;
const CC: u16 = 0x4700;

fn engine(mode: EngineMode, bytes: &[u8]) -> Engine<OwnedMemory> {
    let mut e: Engine<OwnedMemory> = Engine::new(mode);
    e.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory.write_code(PC, bytes).unwrap();
    e
}

#[test]
fn finite_remainder_preserves_low_bits_and_reports_the_completed_quotient() {
    let f = |exp, sig| F80::new(false, exp, sig);
    let tiny = f(0, 1);
    // Dividend, divisor, and (remainder, low quotient bits) for truncation
    // and nearest-even. C0/C3/C1 carry Q2/Q1/Q0, respectively.
    let cases = [
        (f(0, J + 1), F80::ONE, [(f(1, J + 1), 0); 2]), // pseudo-denormal input
        (f(0, J + 1), F80::INFINITY, [(f(1, J + 1), 0); 2]),
        (F80::ZERO, F80::ONE, [(F80::ZERO, 0); 2]),
        (f(B, J + 1), F80::ONE, [(f(B - 63, J), 1); 2]),
        (f(B + 63, J + 7), F80::ONE, [(F80::ZERO, 7); 2]),
        (f(0, 3), f(0, 2), [(tiny, 1), (-tiny, 2)]),
        (f(B - 1, J), F80::ONE, [(f(B - 1, J), 0); 2]),
        (
            f(B - 1, J + 1),
            F80::ONE,
            [(f(B - 1, J + 1), 0), (-f(B - 2, (J - 1) << 1), 1)],
        ),
    ];
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e = engine(mode, &[0xd9, 0xf8, 0xd9, 0xf5]);
        for (a, b, answers) in cases {
            for (op, (rem, q)) in answers.into_iter().enumerate() {
                for (a_neg, b_neg) in [(false, false), (true, false), (false, true), (true, true)] {
                    let a = if a_neg { -a } else { a };
                    let b = if b_neg { -b } else { b };
                    let want = if a_neg { -rem } else { rem };
                    for pc_bits in [0u16, 2, 3] {
                        for rc in 0u16..4 {
                            e.cpu.fpu.control_word = 0x007f | (pc_bits << 8) | (rc << 10);
                            e.cpu.fpu.push(b);
                            e.cpu.fpu.push(a);
                            e.cpu.fpu.status_word |= CC | 0x20; // prior condition codes and a sticky flag
                            let start = PC + 2 * op as u64;
                            assert_eq!(
                                e.emu_start_with_reason(start, start + 2, 0, 1, &mut NoHooks)
                                    .unwrap(),
                                RunStop::Until
                            );
                            assert_eq!(
                                e.cpu.fpu.read_st(0),
                                want,
                                "{mode:?} op={op} {a:?} / {b:?}"
                            );
                            assert_eq!(e.cpu.fpu.read_st(1), b);
                            let cc = ((q & 4) << 6) | ((q & 2) << 13) | ((q & 1) << 9);
                            assert_eq!(e.cpu.fpu.status_word & (CC | 0x20), cc | 0x20);
                            assert_eq!(e.cpu.fpu.top, 6);
                            e.cpu.fpu.pop();
                            e.cpu.fpu.pop();
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn partial_reduction_survives_a_slice_and_finishes_via_the_guest_c2_loop() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for opcode in [0xf8, 0xf5] {
            // FPREM[1]; FNSTSW AX; SAHF; JP back to FPREM[1].
            let mut e = engine(mode, &[0xd9, opcode, 0xdf, 0xe0, 0x9e, 0x7a, 0xf9]);
            let three = F80::new(false, B + 1, J | J >> 1);
            let large = F80::new(false, B + 128, J);
            e.cpu.fpu.push(three);
            e.cpu.fpu.push(large);
            e.set_instruction_budget(Some(32)).unwrap();
            let end = PC + 7;
            assert_eq!(
                e.emu_start_with_reason(PC, end, 0, 1, &mut NoHooks)
                    .unwrap(),
                RunStop::InstructionLimit
            );
            assert_eq!(e.cpu.rip, PC + 2);
            assert_eq!(e.instruction_budget(), Some((32, 1)));
            assert_ne!(e.cpu.fpu.status_word & 0x0400, 0);
            let partial = e.cpu.fpu.read_st(0);
            assert!(partial.biased_exponent() <= large.biased_exponent() - 32);
            assert_eq!(e.cpu.fpu.read_st(1), three);
            let saved = e.cpu.rip;
            assert_eq!(
                e.emu_start_with_reason(saved, end, 0, 0, &mut NoHooks)
                    .unwrap(),
                RunStop::Until
            );
            // 2^128 = 3*q + 1; q mod 8 = 5. Do not prescribe a particular
            // intermediate significand or a vendor-specific number of passes.
            assert_eq!(e.cpu.fpu.read_st(0), F80::ONE);
            assert_eq!(e.cpu.fpu.status_word & CC, 0x0300);
            assert_eq!(e.cpu.fpu.read_st(1), three);
            assert_eq!(e.cpu.fpu.top, 6);
            let (_, retired) = e.instruction_budget().unwrap();
            assert!(retired >= 8 && retired.is_multiple_of(4));
        }
    }
}
