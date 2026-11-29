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

// Raw extended encodings, including the two immediate neighbours of one.
// Finite expectations: 150-digit ln(x)/ln(2) times y, rounded to nearest.
// Keep the expected values independent of the emulator's log implementation.
#[test]
fn fyl2x_keeps_the_full_domain_and_signed_special_values() {
    #[rustfmt::skip]
    let rows: &[(u16, u64, u16, u64, u16, u64)] = &[
        (0x3fff, 0x8000000000000001, 0x3fff, 0x8000000000000000, 0x3fc0, 0xb8aa3b295c17f0bb),
        (0x3ffe, 0xffffffffffffffff, 0x3fff, 0x8000000000000000, 0xbfbf, 0xb8aa3b295c17f0bc),
        (0x3fff, 0xc000000000000000, 0x3fff, 0x8000000000000000, 0x3ffe, 0x95c01a39fbd687a0),
        (0x3fff, 0xc000000000000001, 0x3fff, 0x8000000000000000, 0x3ffe, 0x95c01a39fbd687a2),
        (0x3fff, 0xbfffffffffffffff, 0x3fff, 0x8000000000000000, 0x3ffe, 0x95c01a39fbd6879e),
        (0x305f, 0x8000000000000001, 0x4f9f, 0x8000000000000000, 0xcfaa, 0xfa00000000000000),
        (0x4f9f, 0xffffffffffffffff, 0x305f, 0x8000000000000000, 0x306a, 0xfa10000000000000),
        (0x0000, 0x0000000000000003, 0x7ffe, 0x800000000000007b, 0xffff, 0x8000000000000000),
        (0x0001, 0xffffffffffffffff, 0x0000, 0x0000000000000003, 0x8000, 0x000000000000bff7),
        (0x7ffe, 0xffffffffffffffff, 0x0000, 0x0000000000000001, 0x0000, 0x0000000000004000),
        (0x3fff, 0x8000000000000001, 0x7ffe, 0xffffffffffffffff, 0x7fc0, 0xb8aa3b295c17f0ba),
        (0x3ffe, 0xffffffffffffffff, 0x8001, 0x8000000000000000, 0x0000, 0x0000000000000001),
        (0x3fff, 0xc000000000000000, 0xbfff, 0xffffffffffffffff, 0xbfff, 0x95c01a39fbd6879f),
        (0x400b, 0xc000000000000000, 0x7ffe, 0x8000000000000000, 0x7fff, 0x8000000000000000),
        (0x3ffe, 0xffffffffffffffff, 0x0000, 0x0000000000000001, 0x8000, 0x0000000000000000),
        (0x0000, 0x0000000000000000, 0x305f, 0x8000000000000000, 0xffff, 0x8000000000000000),
        (0x8000, 0x0000000000000000, 0xb05f, 0x8000000000000000, 0x7fff, 0x8000000000000000),
        (0x7fff, 0x8000000000000000, 0x305f, 0x8000000000000000, 0x7fff, 0x8000000000000000),
        (0x7fff, 0x8000000000000000, 0x0000, 0x0000000000000000, 0xffff, 0xc000000000000000),
        (0x8000, 0x0000000000000001, 0x3fff, 0x8000000000000000, 0xffff, 0xc000000000000000),
        (0x7fff, 0xc00000000000002a, 0x3fff, 0x8000000000000000, 0x7fff, 0xc00000000000002a),
        (0x3fff, 0x8000000000000000, 0x7fff, 0x8000000000000000, 0xffff, 0xc000000000000000),
        (0x3fff, 0x8000000000000001, 0x7fff, 0x8000000000000000, 0x7fff, 0x8000000000000000),
        (0x3ffe, 0xffffffffffffffff, 0x8000, 0x0000000000000000, 0x0000, 0x0000000000000000),
    ];
    check_log_rows(0xf1, rows);
}

// Independent high-precision log1p(x)/ln(2), rounded to nearest.
// Includes the nearest in-domain points at both ends, signed zero, tiny
// subnormals and opposing exponents that would first overflow or underflow f64.
#[test]
fn fyl2xp1_keeps_tiny_inputs_until_the_final_product() {
    #[rustfmt::skip]
    let rows = &[
        (0x305f, 0x8000000000000000, 0x4f9f, 0x8000000000000000, 0x3fff, 0xb8aa3b295c17f0bc),
        (0xb05f, 0x8000000000000000, 0x4f9f, 0x8000000000000000, 0xbfff, 0xb8aa3b295c17f0bc),
        (0x3ffd, 0xd413cccfe7799211, 0x3fff, 0x8000000000000000, 0x3ffe, 0x8000000000000000),
        (0xbffd, 0x95f619980c4336f7, 0x3fff, 0x8000000000000000, 0xbffd, 0xffffffffffffffff),
        (0x0000, 0x0000000000000001, 0x7ffe, 0x8000000000000000, 0x3fc1, 0xb8aa3b295c17f0bc),
        (0x8000, 0x0000000000000001, 0x7ffe, 0x8000000000000001, 0xbfc1, 0xb8aa3b295c17f0bd),
        (0x0001, 0x8000000000000000, 0x0001, 0x8000000000000000, 0x0000, 0x0000000000000000),
        (0x3ffc, 0x8000000000000001, 0x0000, 0x0000000000000001, 0x0000, 0x0000000000000000),
        (0x3feb, 0x8000000000000001, 0x4002, 0xffffffffffffffff, 0x3fef, 0xb8aa35640a7c33ed),
        (0x3fbe, 0x8000000000000000, 0x3fff, 0x8000000000000000, 0x3fbe, 0xb8aa3b295c17f0bc),
        (0x3f9f, 0x8000000000000000, 0xbfff, 0x8000000000000000, 0xbf9f, 0xb8aa3b295c17f0bc),
        (0x3f9e, 0xffffffffffffffff, 0x3fff, 0x8000000000000000, 0x3f9f, 0xb8aa3b295c17f0bb),
        (0x0000, 0x0000000000000000, 0x3fff, 0x8000000000000000, 0x0000, 0x0000000000000000),
        (0x8000, 0x0000000000000000, 0x3fff, 0x8000000000000000, 0x8000, 0x0000000000000000),
        (0x0000, 0x0000000000000000, 0x7fff, 0x8000000000000000, 0xffff, 0xc000000000000000),
        (0xb05f, 0x8000000000000000, 0x7fff, 0x8000000000000000, 0xffff, 0x8000000000000000),
        (0x305f, 0x8000000000000000, 0x8000, 0x0000000000000000, 0x8000, 0x0000000000000000),
    ];
    check_log_rows(0xf9, rows);
}

fn check_log_rows(opcode: u8, rows: &[(u16, u64, u16, u64, u16, u64)]) {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e: Engine<OwnedMemory> = Engine::new(mode);
        e.memory
            .map(4096, 4096, Permission::READ | Permission::EXEC)
            .unwrap();
        e.memory.write_code(4096, &[0xd9, opcode]).unwrap();
        for &(xe, xs, ye, ys, ze, zs) in rows {
            let reg = |se: u16, s| F80::new(se >> 15 != 0, se & 0x7fff, s);
            e.cpu.fpu.push(reg(ye, ys));
            e.cpu.fpu.push(reg(xe, xs));
            assert_eq!(
                e.emu_start_with_reason(4096, 4098, 0, 1, &mut NoHooks)
                    .unwrap(),
                RunStop::Until
            );
            assert_eq!(
                e.cpu.fpu.read_st(0),
                reg(ze, zs),
                "x={xe:04x}:{xs:016x}, y={ye:04x}:{ys:016x}"
            );
            assert_eq!(e.cpu.fpu.top, 7);
            e.cpu.fpu.pop();
        }
    }
}
