use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, RunStop, f80::F80, hooks::NoHooks,
    memory::MemoryTrait as _,
};

/// Each row is (log2(x), exponent of |y|). The exact answer is an integer
/// scaled by a power of two; no floating-point library is used as the oracle.
#[test]
fn fyl2x_retains_extended_exponents_on_exact_powers() {
    const BIAS: i32 = 16383;
    const J: u64 = 1 << 63;
    let mut wrong = 0;
    let mut first = None;
    for guest in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut eng: Engine<OwnedMemory> = Engine::new(guest);
        eng.memory
            .map(0x1000, 4096, Permission::READ | Permission::EXEC)
            .unwrap();
        eng.memory.write_code(0x1000, &[0xd9, 0xf1]).unwrap();
        for pc in [0u16, 2, 3] {
            for rc in 0..4 {
                eng.cpu.fpu.control_word = 0x007f | (pc << 8) | (rc << 10);
                for n in [-16445i32, -16382, -8192, -1075, -1, 1, 1024, 4096, 16383] {
                    let x = if n < -16382 {
                        F80::new(false, 0, 1 << (n + 16445))
                    } else {
                        F80::new(false, (BIAS + n) as u16, J)
                    };
                    let k = n.unsigned_abs().ilog2() as i32;
                    for ye in [-4000, 0, 4000] {
                        for ys in [false, true] {
                            let y = F80::new(ys, (BIAS + ye) as u16, J);
                            eng.cpu.fpu.push(y);
                            eng.cpu.fpu.push(x);
                            assert_eq!(
                                eng.emu_start_with_reason(0x1000, 0x1002, 0, 1, &mut NoHooks)
                                    .unwrap(),
                                RunStop::Until
                            );
                            assert_eq!(eng.cpu.fpu.top, 7);
                            let expected = F80::new(
                                ys ^ (n < 0),
                                (BIAS + ye + k) as u16,
                                u64::from(n.unsigned_abs()) << (63 - k),
                            );
                            let actual = eng.cpu.fpu.read_st(0);
                            if expected != actual {
                                wrong += 1;
                                first.get_or_insert((n, ye, ys, pc, rc, expected, actual));
                            }
                            eng.cpu.fpu.pop();
                        }
                    }
                }
            }
        }
    }
    assert_eq!(wrong, 0, "wrong extended FYL2X results; first: {first:?}");
}
