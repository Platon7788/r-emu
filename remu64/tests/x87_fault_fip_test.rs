use remu64::error::AccessKind;
use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};

const DATA: u64 = 0x240000;
const ENV: u64 = 0x250000;
const PAGE: usize = 4096;

fn fixture(mode: EngineMode) -> (Engine<OwnedMemory>, u64) {
    let pc = if mode == EngineMode::Mode64 {
        // Distinguish the full CPU snapshot from FNSTENV's 32-bit offset.
        0x1_0018_0000
    } else {
        0x0018_0000
    };
    let mut e = Engine::new(mode);
    e.memory
        .map(pc, PAGE, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(ENV, PAGE, Permission::READ | Permission::WRITE)
        .unwrap();
    e.reg_write(Register::RCX, DATA);
    e.reg_write(Register::RDX, ENV);
    (e, pc)
}

fn check_fip(e: &mut Engine<OwnedMemory>, observer: u64, expected: u64) {
    assert_eq!(e.context_save().fpu.last_instruction_pointer, expected);
    e.memory.write_code(observer, &[0xd9, 0x32]).unwrap(); // FNSTENV [E/RDX]
    e.emu_start(observer, observer + 2, 0, 1).unwrap();
    assert_eq!(e.memory.read_u32(ENV + 12).unwrap(), expected as u32);
    assert_eq!(e.context_save().fpu.last_instruction_pointer, expected);
}

#[test]
fn rejected_operand_access_keeps_previous_fip_and_successful_retry_records_its_own() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for (opcode, access, size) in [
            ([0xdb, 0x19], AccessKind::Write, 4), // FISTP m32 [E/RCX]
            ([0xdd, 0x01], AccessKind::Read, 8),  // FLD m64 [E/RCX]
        ] {
            for mapped in [false, true] {
                let (mut e, pc) = fixture(mode);
                let prior = pc + 2;
                let subject = pc + 4;
                let observer = pc + 64;
                e.memory
                    .write_code(pc, &[0xdb, 0xe3, 0xd9, 0xe8, opcode[0], opcode[1]])
                    .unwrap(); // FNINIT; FLD1; subject
                if mapped {
                    e.memory.map(DATA, PAGE, Permission::NONE).unwrap();
                }
                e.emu_start(pc, subject, 0, 0).unwrap();
                check_fip(&mut e, observer, prior);
                let got = e.emu_start(subject, subject + 2, 0, 1);
                match got {
                    Err(EmulatorError::PermissionDenied {
                        address,
                        size: actual,
                        kind,
                    }) if mapped => {
                        assert_eq!((address, actual, kind), (DATA, size, access));
                    }
                    Err(EmulatorError::UnmappedMemory {
                        address,
                        size: actual,
                        kind,
                    }) if !mapped => {
                        assert_eq!((address, actual, kind), (DATA, size, access));
                    }
                    _ => panic!("{mode:?}, {opcode:02x?}, mapped={mapped}: {got:?}"),
                }
                check_fip(&mut e, observer, prior);

                let rw = Permission::READ | Permission::WRITE;
                if mapped {
                    e.memory.protect(DATA, PAGE, rw).unwrap();
                } else {
                    e.memory.map(DATA, PAGE, rw).unwrap();
                }
                e.memory.write_u64(DATA, 2.0_f64.to_bits()).unwrap();
                // Retry the known instruction address; this test does not
                // redefine the engine's generic memory-error RIP policy.
                e.emu_start(subject, subject + 2, 0, 1).unwrap();
                check_fip(&mut e, observer, subject);
                if access == AccessKind::Write {
                    assert_eq!(e.memory.read_u32(DATA).unwrap(), 1);
                }
            }
        }
    }
}

#[test]
fn deferred_x87_exception_records_the_producer_but_not_the_waiting_instruction() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let (mut e, pc) = fixture(mode);
        e.memory
            .map(DATA, PAGE, Permission::READ | Permission::WRITE)
            .unwrap();
        e.memory.write_u16(ENV, 0x037e).unwrap(); // unmask invalid operation
        e.memory.write_u32(DATA, 0xa5a5_a5a5).unwrap();
        let producer = pc + 4;
        let waiting = pc + 6;
        e.memory
            .write_code(pc, &[0xdb, 0xe3, 0xd9, 0x2a, 0xdb, 0x19, 0xd9, 0xe8])
            .unwrap(); // FNINIT; FLDCW [E/RDX]; FISTP from empty ST(0); FLD1
        e.emu_start(pc, waiting, 0, 0).unwrap();
        assert_eq!(e.memory.read_u32(DATA).unwrap(), 0xa5a5_a5a5);
        assert_eq!(e.context_save().fpu.last_instruction_pointer, producer);
        assert!(
            matches!(e.emu_start(waiting, waiting + 2, 0, 1), Err(EmulatorError::FaultsInUserMode(ref why)) if why.contains("#MF"))
        );
        assert_eq!(e.reg_read(Register::RIP), waiting);
        check_fip(&mut e, pc + 64, producer);
    }
}

#[test]
fn repair_hook_observes_prior_fip_and_only_a_successful_access_commits() {
    use remu64::{HookManager, RunStop, error::Result, hooks::FaultOutcome};

    struct Repair {
        prior: u64,
        repair: bool,
        calls: usize,
    }

    impl HookManager<OwnedMemory> for Repair {
        fn on_prot_fault(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            kind: AccessKind,
            address: u64,
            size: usize,
        ) -> Result<FaultOutcome> {
            assert_eq!((kind, address, size), (AccessKind::Read, DATA, 8));
            assert_eq!(e.context_save().fpu.last_instruction_pointer, self.prior);
            self.calls += 1;
            if self.repair {
                e.memory.protect(DATA, PAGE, Permission::READ)?;
                Ok(FaultOutcome::Handled)
            } else {
                Ok(FaultOutcome::Stop)
            }
        }
    }

    for repair in [false, true] {
        let (mut e, pc) = fixture(EngineMode::Mode64);
        let prior = pc;
        let subject = pc + 2;
        e.memory.map(DATA, PAGE, Permission::NONE).unwrap();
        e.memory.write_code(pc, &[0xd9, 0xe8, 0xdd, 0x01]).unwrap();
        e.emu_start(prior, subject, 0, 1).unwrap();
        let mut hook = Repair {
            prior,
            repair,
            calls: 0,
        };
        let outcome = e
            .emu_start_with_reason(subject, subject + 2, 0, 0, &mut hook)
            .unwrap();
        assert_eq!(
            outcome,
            if repair {
                RunStop::Until
            } else {
                RunStop::Stopped
            }
        );
        assert_eq!(hook.calls, 1);
        check_fip(&mut e, pc + 64, if repair { subject } else { prior });
    }
}
