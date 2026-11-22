use remu64::{
    EmulatorError, Engine, EngineMode, HookManager, Permission, Register,
    memory::{MemoryTrait, OwnedMemory},
};

#[derive(Default)]
struct Reads(Vec<(u64, usize)>);

impl HookManager<OwnedMemory> for Reads {
    fn on_mem_read(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<()> {
        self.0.push((address, size));
        Ok(())
    }
}

#[test]
fn cmov_memory_source_is_read_for_both_outcomes() {
    const CODE: u64 = 0x1000;
    const DATA: u64 = 0x8000;
    const INITIAL: u64 = 0xdead_beef_1234_5678;
    const MEMORY_VALUE: u32 = 0x8765_4321;
    const PROGRAM: [u8; 5] = [0x85, 0xc9, 0x0f, 0x45, 0x06]; // test ecx,ecx; cmovne eax,[rsi]

    for (mapped, condition, expected) in [
        (false, 0, INITIAL),
        (false, 1, INITIAL),
        (true, 0, 0x1234_5678),
        (true, 1, u64::from(MEMORY_VALUE)),
    ] {
        let mut engine = Engine::new(EngineMode::Mode64);
        engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        engine.memory.write(CODE, &PROGRAM).unwrap();
        if mapped {
            engine.memory.map(DATA, 0x1000, Permission::ALL).unwrap();
            engine
                .memory
                .write(DATA, &MEMORY_VALUE.to_le_bytes())
                .unwrap();
        }
        engine.reg_write(Register::RAX, INITIAL);
        engine.reg_write(Register::RCX, condition);
        engine.reg_write(Register::RSI, DATA);

        let mut hooks = Reads::default();
        let result =
            engine.emu_start_with_hooks(CODE, CODE + PROGRAM.len() as u64, 0, 0, &mut hooks);
        if mapped {
            result.unwrap();
        } else {
            assert!(
                matches!(
                    result,
                    Err(EmulatorError::UnmappedMemory {
                        address: DATA,
                        size: 4,
                        ..
                    })
                ),
                "condition input {condition}: the source must fault even when the move is not taken: {result:?}",
            );
        }
        assert_eq!(
            hooks.0,
            [(DATA, 4)],
            "mapped={mapped}, condition={condition}"
        );
        assert_eq!(
            engine.reg_read(Register::RAX),
            expected,
            "mapped={mapped}, condition={condition}",
        );
    }
}
