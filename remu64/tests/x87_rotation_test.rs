//! A masked integer store can set C1 without importing any artificial state.
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};
#[test]
fn rotations_clear_rounded_up_c1_and_fnop_preserves_it() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e: Engine<OwnedMemory> = Engine::new(mode);
        e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
        e.memory
            .map(0x6000, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        e.reg_write(Register::RSI, 0x6000);
        let mut errors = Vec::new();
        for (opcode, after_top) in [(0xf6u8, 6), (0xf7, 0), (0xd0, 7)] {
            // FNINIT; FLD qword [RSI]; FIST dword [RSI+8];
            // FNSTSW [RSI+12]; FDECSTP/FINCSTP/FNOP; FNSTSW AX.
            let code = [
                0xdb, 0xe3, 0xdd, 0x06, 0xdb, 0x56, 0x08, 0xdd, 0x7e, 0x0c, 0xd9, opcode, 0xdf,
                0xe0,
            ];
            e.memory.write(0x1000, &code).unwrap();
            for (value, rounded, up) in [
                (1.75f64, 2i32, true),
                (-1.75, -2, true),
                (1.25, 1, false),
                (-1.25, -1, false),
            ] {
                e.memory.write(0x6000, &value.to_le_bytes()).unwrap();
                e.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
                    .unwrap();
                let mut out = [0; 6];
                e.memory.read(0x6008, &mut out).unwrap();
                assert_eq!(i32::from_le_bytes(out[..4].try_into().unwrap()), rounded);
                let before = u16::from_le_bytes([out[4], out[5]]);
                let after = e.reg_read(Register::RAX) as u16;
                assert_eq!(before & 0x3a20, 0x3820 | (u16::from(up) << 9));
                // TOP, C1 and sticky PE only, not the undefined C0/C2/C3 bits.
                let want = (after_top << 11) | 0x20 | (u16::from(up && opcode == 0xd0) << 9);
                if after & 0x3a20 != want {
                    errors.push((opcode, value, after, want));
                }
            }
        }
        assert!(errors.is_empty(), "{mode:?}: {errors:?}");
    }
}
