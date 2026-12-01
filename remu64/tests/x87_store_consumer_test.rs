//! Offline kit contract. The client never plants flags or edits x87 state:
//! it observes the stopped address and the bytes written by guest code.
use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};

#[test]
fn pending_store_can_be_inspected_cleared_and_resumed_without_replaying_it() {
    const PC: u64 = 0x1000;
    const DATA: u64 = 0x6000;
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for (opcode, width) in [([0xdf, 0x76, 0x20], 10), ([0xdf, 0x7e, 0x20], 8)] {
            for invalid in [false, true] {
                let mut e: Engine<OwnedMemory> = Engine::new(mode);
                e.memory.map(PC, 4096, Permission::ALL).unwrap();
                e.memory
                    .map(DATA, 4096, Permission::READ | Permission::WRITE)
                    .unwrap();
                e.reg_write(Register::RSI, DATA);
                let cw: u16 = if invalid { 0x037e } else { 0x035f };
                e.memory.write(DATA, &cw.to_le_bytes()).unwrap();
                let value: f64 = if invalid { 1e25 } else { 1.75 };
                e.memory.write(DATA + 8, &value.to_le_bytes()).unwrap();
                e.memory.write(DATA + 32, &[0xa5; 10]).unwrap();
                // FNINIT; FLDCW [ESI]; FLD qword [ESI+8]; FBSTP/FISTP
                // [ESI+32]; FNSTSW [ESI+16]; FWAIT; MOV byte [ESI+64],1.
                let mut code = vec![0xdb, 0xe3, 0xd9, 0x2e, 0xdd, 0x46, 8];
                code.extend(opcode);
                code.extend([0xdd, 0x7e, 16]);
                let wait = PC + code.len() as u64;
                code.extend([0x9b, 0xc6, 0x46, 64, 1]);
                let end = PC + code.len() as u64;
                e.memory.write(PC, &code).unwrap();
                let stop = e.emu_start(PC, end, 0, 0);
                assert!(
                    matches!(stop,Err(EmulatorError::FaultsInUserMode(ref why)) if why.contains("#MF"))
                );
                let resume = e.reg_read(Register::RIP);
                assert_eq!(resume, wait);
                let mut sw = [0; 2];
                e.memory.read(DATA + 16, &mut sw).unwrap();
                assert_eq!(
                    u16::from_le_bytes(sw) & 0xbaff,
                    if invalid { 0xb881 } else { 0x82a0 }
                );
                let mut out = [0; 10];
                e.memory.read(DATA + 32, &mut out).unwrap();
                let mut expected = [0xa5; 10];
                if !invalid {
                    expected[..width].fill(0);
                    expected[0] = 2;
                }
                assert_eq!(out, expected);
                assert_eq!(e.memory.read_u8(DATA + 64).unwrap(), 0);
                // Overwrite the result deliberately: resuming must not reissue
                // the store, including the precision-pending store that popped.
                e.memory.write(DATA + 32, &[0x5a; 10]).unwrap();
                e.memory.write(PC + 128, &[0xdb, 0xe2]).unwrap(); // FNCLEX
                e.emu_start(PC + 128, PC + 130, 0, 1).unwrap();
                e.emu_start(resume, end, 0, 0).unwrap();
                assert_eq!(e.memory.read_u8(DATA + 64).unwrap(), 1);
                e.memory.read(DATA + 32, &mut out).unwrap();
                assert_eq!(out, [0x5a; 10]);
            }
        }
    }
}
