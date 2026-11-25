use remu64::{
    Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, Register, RunStop,
    hooks::NoHooks, memory::MemoryTrait as _,
};

const IP: u64 = 0x1000;
const DATA: u64 = 0x2000;
const MASKED: u32 = 0x1f80;
const WITHOUT_INVALID: u32 = MASKED & !(1 << 7);

fn engine() -> Engine<OwnedMemory> {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory
        .map(IP, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(DATA, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    // LDMXCSR [rax]; CVTSD2SI ecx,xmm1. Only guest state changes.
    e.memory
        .write_code(IP, &[0x0f, 0xae, 0x10, 0xf2, 0x0f, 0x2d, 0xc9])
        .unwrap();
    e.memory.write_u32(DATA, WITHOUT_INVALID).unwrap();
    e.reg_write(Register::RAX, DATA);
    e.reg_write(Register::RCX, 73);
    e.xmm_write(Register::XMM1, (2147483648.0_f64).to_bits() as u128);
    e
}

#[test]
fn guest_unmask_between_instructions_blocks_the_conversion() {
    let mut e = engine();
    let stop = e.emu_start_checked_mxcsr(IP, IP + 7, 0, 2, &mut NoHooks);
    assert!(
        stop.is_err(),
        "unmasked out-of-range conversion was admitted: {stop:?}"
    );
    assert_eq!(
        (
            e.reg_read(Register::RIP),
            e.reg_read(Register::RCX),
            e.cpu.mxcsr
        ),
        (IP + 3, 73, WITHOUT_INVALID)
    );
    e.cpu.mxcsr = MASKED;
    assert_eq!(
        e.emu_start_checked_mxcsr(IP + 3, IP + 7, 0, 1, &mut NoHooks)
            .unwrap(),
        RunStop::Until
    );
    assert_eq!(
        (e.reg_read(Register::RCX), e.cpu.mxcsr),
        (0x8000_0000, MASKED | 1)
    );
}

#[test]
fn completed_last_slot_is_not_reclassified_but_checked_restart_refuses() {
    let mut e = engine();
    assert_eq!(
        e.emu_start_checked_mxcsr(IP, IP + 7, 0, 1, &mut NoHooks)
            .unwrap(),
        RunStop::InstructionLimit
    );
    assert_eq!(
        e.emu_start_checked_mxcsr(IP + 3, IP + 3, 0, 1, &mut NoHooks)
            .unwrap(),
        RunStop::Until
    );
    assert!(
        e.emu_start_checked_mxcsr(IP + 3, IP + 7, 0, 1, &mut NoHooks)
            .is_err()
    );
    assert_eq!(e.reg_read(Register::RCX), 73);
    // Legacy mode remains permissive, as before; this is not guest #XM delivery.
    e.emu_start(IP + 3, IP + 7, 0, 1).unwrap();
    assert_eq!(
        (e.reg_read(Register::RCX), e.cpu.mxcsr),
        (0x8000_0000, WITHOUT_INVALID | 1)
    );
}

#[test]
fn every_unmasked_exception_is_detected_before_fetch() {
    let mut e = engine();
    #[derive(Default)]
    struct Count(u32);
    impl HookManager<OwnedMemory> for Count {
        fn on_pre_code(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            _: u64,
        ) -> remu64::Result<HookAction> {
            self.0 += 1;
            Ok(HookAction::Continue)
        }
    }
    let mut hook = Count::default();
    for bits in 1..=63 {
        // Sticky flags, DAZ, FTZ and RC are not exception masks.
        e.cpu.mxcsr = 0xe07f | (MASKED & !(bits << 7));
        let err = e.emu_start_checked_mxcsr(IP, IP + 7, 0, 2, &mut hook);
        assert!(err.is_err(), "missing exception mask set {bits:#x}");
        assert_eq!(hook.0, 0, "unsupported entry must precede callbacks");
        assert_eq!(e.reg_read(Register::RIP), IP);
    }
}

#[test]
fn code_hook_cannot_accidentally_admit_an_unmasked_conversion() {
    struct Edit;
    impl HookManager<OwnedMemory> for Edit {
        fn on_code(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            _: u64,
            _: usize,
        ) -> remu64::Result<HookAction> {
            e.cpu.mxcsr = WITHOUT_INVALID;
            Ok(HookAction::Continue)
        }
    }
    let mut e = engine();
    assert!(
        e.emu_start_checked_mxcsr(IP + 3, IP + 7, 0, 1, &mut Edit)
            .is_err()
    );
    assert_eq!(
        (
            e.reg_read(Register::RIP),
            e.reg_read(Register::RCX),
            e.cpu.mxcsr
        ),
        (IP + 3, 73, WITHOUT_INVALID)
    );
}
