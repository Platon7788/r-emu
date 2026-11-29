//! The same immediate selects different counts for 32- and 64-bit RORX.
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait};

#[test]
fn operand_width_controls_count_and_destination_writeback() {
    let src = 0xfedc_ba98_1234_5678_u64;
    for (vex, expected) in [
        (0x7b, u64::from((src as u32).rotate_right(36))),
        (0xfb, src.rotate_right(36)),
    ] {
        let mut engine = Engine::new(EngineMode::Mode64);
        // rorx ebx, eax, 36 / rorx rbx, rax, 36
        let code = [0xc4, 0xe3, vex, 0xf0, 0xd8, 36];
        engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
        engine.memory.write_code(0x1000, &code).unwrap();
        engine.reg_write(Register::RAX, src);
        engine.reg_write(Register::RBX, u64::MAX);
        engine
            .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 1)
            .unwrap();
        assert_eq!(
            engine.reg_read(Register::RBX),
            expected,
            "VEX byte {vex:#x}"
        );
        assert_eq!(engine.reg_read(Register::RAX), src);
    }
}
