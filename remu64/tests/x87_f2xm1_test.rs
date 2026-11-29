use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, RunStop, f80::F80, hooks::NoHooks,
    memory::MemoryTrait as _,
};

#[test]
fn f2xm1_preserves_extended_inputs_until_final_rounding() {
    const J: u64 = 1 << 63;
    // (input exponent, input mantissa, output exponent, four output
    // mantissas: nearest-even, down, up, toward zero). Exponents carry sign.
    // At ±2^-2000 the non-linear correction to x*ln(2) is much smaller
    // than a binary80 ulp; at ±1/2 the answers are sqrt(2)-1 and 1/sqrt(2)-1.
    let lo = 0xb172_17f7_d1cf_79ab;
    let pos = 0xd413_cccf_e779_9211;
    let neg = 0x95f6_1998_0c43_36f7;
    let rows: &[(u16, u64, u16, [u64; 4])] = &[
        (0, 0, 0, [0; 4]),
        (0x8000, 0, 0x8000, [0; 4]),
        (0, 1, 0, [1, 0, 1, 0]),
        (0x8000, 1, 0x8000, [1, 1, 0, 0]),
        (0x382f, J, 0x382e, [lo + 1, lo, lo + 1, lo]),
        (0xb82f, J, 0xb82e, [lo + 1, lo + 1, lo, lo]),
        (0x3ffe, J, 0x3ffd, [pos, pos, pos + 1, pos]),
        (0xbffe, J, 0xbffd, [neg, neg + 1, neg, neg]),
        (0x3fff, J, 0x3fff, [J; 4]),
        (0xbfff, J, 0xbffe, [J; 4]),
    ];
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e: Engine<OwnedMemory> = Engine::new(mode);
        e.memory
            .map(0x1000, 4096, Permission::READ | Permission::EXEC)
            .unwrap();
        e.memory.write_code(0x1000, &[0xd9, 0xf0]).unwrap();
        for &(se, sig, os, expected) in rows {
            for (rc, m) in expected.into_iter().enumerate() {
                e.cpu.fpu.control_word = 0x037f | ((rc as u16) << 10);
                e.cpu.fpu.push(F80::new(se >> 15 != 0, se & 32767, sig));
                assert_eq!(
                    e.emu_start_with_reason(0x1000, 0x1002, 0, 1, &mut NoHooks)
                        .unwrap(),
                    RunStop::Until
                );
                assert_eq!(e.cpu.fpu.top, 7);
                let z = e.cpu.fpu.read_st(0);
                assert_eq!(
                    (z.sign_exponent, z.significand),
                    (os, m),
                    "input {se:04x}:{sig:016x}, RC={rc}, {mode:?}"
                );
                e.cpu.fpu.pop();
            }
        }
    }
}
