use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, Register, RunStop, hooks::NoHooks,
    memory::MemoryTrait as _,
};

#[test]
fn loads_take_the_live_direction_not_the_precision_width() {
    // Low/high are adjacent extended values read from the x87 ROM with
    // round-down/up. Exact constants have identical endpoints.
    let cases: [(u8, u16, u64, u64, bool); 7] = [
        (
            0xe8,
            0x3fff,
            0x8000_0000_0000_0000,
            0x8000_0000_0000_0000,
            false,
        ),
        (
            0xe9,
            0x4000,
            0xd49a_784b_cd1b_8afe,
            0xd49a_784b_cd1b_8aff,
            false,
        ),
        (
            0xea,
            0x3fff,
            0xb8aa_3b29_5c17_f0bb,
            0xb8aa_3b29_5c17_f0bc,
            true,
        ),
        (
            0xeb,
            0x4000,
            0xc90f_daa2_2168_c234,
            0xc90f_daa2_2168_c235,
            true,
        ),
        (
            0xec,
            0x3ffd,
            0x9a20_9a84_fbcf_f798,
            0x9a20_9a84_fbcf_f799,
            true,
        ),
        (
            0xed,
            0x3ffe,
            0xb172_17f7_d1cf_79ab,
            0xb172_17f7_d1cf_79ac,
            true,
        ),
        (0xee, 0, 0, 0, false),
    ];
    let mut bad_value = 0;
    let mut bad_status = 0;
    for guest in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e: Engine<OwnedMemory> = Engine::new(guest);
        e.memory
            .map(0x1000, 4096, Permission::READ | Permission::EXEC)
            .unwrap();
        e.memory
            .map(0x3000, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
        e.reg_write(Register::EDX, 0x3000);
        e.reg_write(Register::ECX, 0x3010);
        for (i, &(op, exp, low, high, near_high)) in cases.iter().enumerate() {
            let start = 0x1000 + 16 * i as u64;
            // FLDCW [edx]; FLD constant; FNSTSW AX; FSTP tbyte [ecx].
            let code = [0xd9, 0x2a, 0xd9, op, 0xdf, 0xe0, 0xdb, 0x39];
            e.memory.write_code(start, &code).unwrap();
            for pc in [0u16, 2, 3] {
                for (rc, expected) in [if near_high { high } else { low }, low, high, low]
                    .into_iter()
                    .enumerate()
                {
                    let cw = 0x007f | (pc << 8) | ((rc as u16) << 10);
                    let sticky = if pc == 2 { 0x20 } else { 0 };
                    // A successful load clears old C1 but must not raise or clear PE.
                    e.cpu.fpu.status_word = sticky | 0x200;
                    e.memory.write_u16(0x3000, cw).unwrap();
                    assert_eq!(
                        e.emu_start_with_reason(start, start + 8, 0, 4, &mut NoHooks)
                            .unwrap(),
                        RunStop::Until
                    );
                    if (
                        e.memory.read_u64(0x3010).unwrap(),
                        e.memory.read_u16(0x3018).unwrap(),
                    ) != (expected, exp)
                    {
                        bad_value += 1;
                    }
                    if (e.reg_read(Register::AX) as u16 & 0x3a20) != (0x3800 | sticky) {
                        bad_status += 1;
                    }
                    assert_eq!(
                        (e.cpu.fpu.control_word, e.cpu.fpu.top, e.cpu.fpu.tag_word),
                        (cw, 0, 0xffff)
                    );
                }
            }
        }
    }
    assert_eq!(
        (bad_value, bad_status),
        (0, 0),
        "incorrect ROM values / status words across 168 loads"
    );
}
