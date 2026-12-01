use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, Register,
    error::{AccessKind, EmulatorError},
    memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x4000;
const PAGE: usize = 4096;
const EDGE: u64 = DATA + PAGE as u64;
// VEX.128 VPGATHERDD with a dword index and scale four, the instruction
// assembled in the independently observed native arithmetic fixture.
const GATHER: [u8; 6] = [0xc4, 0xe2, 0x69, 0x90, 0x04, 0x89];
const OLD: [u32; 4] = [700, 701, 702, 703];
const UPPER: u128 = 0x8899_aabb_ccdd_eeff_0011_2233_4455_6677;
const MASK_UPPER: u128 = 0x7ffe_abcd_1234_5678_fedc_dead_beef_9876;

fn packed(values: [u32; 4]) -> u128 {
    values
        .into_iter()
        .enumerate()
        .fold(0, |acc, (i, v)| acc | (u128::from(v) << (32 * i)))
}

fn lanes(value: u128) -> [u32; 4] {
    std::array::from_fn(|i| (value >> (32 * i)) as u32)
}

fn begin(mode: EngineMode, lane: usize, active: bool) -> Engine<OwnedMemory> {
    let mut e = Engine::new(mode);
    e.memory
        .map(CODE, PAGE, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory.write_code(CODE, &GATHER).unwrap();
    e.memory
        .map(DATA, PAGE * 2, Permission::READ | Permission::WRITE)
        .unwrap();
    for i in 0..4 {
        e.memory
            .write_u32(DATA + 4 * u64::from(i), 100 + i)
            .unwrap();
    }
    e.memory.write_u32(EDGE, 404).unwrap();
    e.memory.protect(EDGE, PAGE, Permission::NONE).unwrap();
    let mut indices = [0, 1, 2, 3];
    indices[lane] = PAGE as u32 / 4;
    let mut mask = [u32::MAX; 4];
    if !active {
        mask[lane] = 0;
    }
    e.ymm_write(Register::YMM0, [packed(OLD), UPPER]);
    e.xmm_write(Register::XMM1, packed(indices));
    e.ymm_write(Register::YMM2, [packed(mask), MASK_UPPER]);
    e.reg_write(Register::RCX, DATA);
    e.set_instruction_budget(Some(1)).unwrap();
    e
}

#[test]
fn gather_preserves_completed_lanes_and_unretired_pc_for_restart() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for lane in 0..4 {
            let mut e = begin(mode, lane, true);
            let stop = e.emu_start(CODE, CODE + GATHER.len() as u64, 0, 1);
            assert!(
                matches!(
                    stop,
                    Err(EmulatorError::PermissionDenied {
                        address: EDGE,
                        size: 4,
                        kind: AccessKind::Read
                    })
                ),
                "{mode:?} lane {lane}: {stop:?}"
            );
            assert_eq!(e.ymm_read(Register::YMM0)[1], UPPER);
            let value = lanes(e.xmm_read(Register::XMM0));
            let mask = lanes(e.xmm_read(Register::XMM2));
            // The architecture requires completion below the fault. The
            // hardware need not pick the same order above it.
            for i in 0..lane {
                assert_eq!(
                    (value[i], mask[i]),
                    (100 + i as u32, 0),
                    "{mode:?} fault lane {lane}, prior lane {i}"
                );
            }
            assert_eq!((value[lane], mask[lane]), (OLD[lane], u32::MAX));
            assert_eq!(e.reg_read(Register::RIP), CODE);
            assert_eq!(e.budget_spent().unwrap().instructions, 0);
            e.memory
                .protect(EDGE, PAGE, Permission::READ | Permission::WRITE)
                .unwrap();
            e.memory.write_u32(DATA, 900).unwrap();
            e.emu_start(e.reg_read(Register::RIP), CODE + GATHER.len() as u64, 0, 1)
                .unwrap();
            let mut expected = [100, 101, 102, 103];
            expected[lane] = 404;
            assert_eq!(lanes(e.xmm_read(Register::XMM0)), expected);
            assert_eq!(e.ymm_read(Register::YMM0)[1], 0);
            assert_eq!(e.ymm_read(Register::YMM2), [0, 0]);
            assert_eq!(e.budget_spent().unwrap().instructions, 1);
        }
    }
}

#[test]
fn gather_with_disabled_element_does_not_read_its_data() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for lane in 0..4 {
            let mut e = begin(mode, lane, false);
            e.emu_start(CODE, CODE + GATHER.len() as u64, 0, 1).unwrap();
            let mut want = [100, 101, 102, 103];
            want[lane] = OLD[lane];
            assert_eq!(lanes(e.xmm_read(Register::XMM0)), want);
            assert_eq!(e.ymm_read(Register::YMM2), [0, 0]);
            assert_eq!(e.budget_spent().unwrap().instructions, 1);
        }
    }
}

#[test]
fn gather_fault_hook_sees_the_completed_prefix_and_can_stop() {
    use remu64::{HookManager, RunStop, error::Result, hooks::FaultOutcome};

    struct Observer {
        calls: usize,
        redirect: Option<u64>,
    }

    impl HookManager<OwnedMemory> for Observer {
        fn on_prot_fault(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            kind: AccessKind,
            address: u64,
            size: usize,
        ) -> Result<FaultOutcome> {
            assert_eq!((kind, address, size), (AccessKind::Read, EDGE, 4));
            assert_eq!(lanes(e.xmm_read(Register::XMM0)), [100, 701, 702, 703]);
            assert_eq!(
                lanes(e.xmm_read(Register::XMM2)),
                [0, u32::MAX, u32::MAX, 0]
            );
            self.calls += 1;
            if let Some(target) = self.redirect {
                e.reg_write(Register::RIP, target);
            }
            Ok(FaultOutcome::Stop)
        }
    }

    for redirect in [None, Some(CODE + 0x80)] {
        let mut e = begin(EngineMode::Mode64, 1, true);
        e.xmm_write(
            Register::XMM2,
            packed([0x80000001, 0x80000002, u32::MAX, 1]),
        );
        let mut observer = Observer { calls: 0, redirect };
        let outcome = e
            .emu_start_with_reason(CODE, CODE + GATHER.len() as u64, 0, 1, &mut observer)
            .unwrap();
        assert_eq!(outcome, RunStop::Stopped);
        assert_eq!(observer.calls, 1);
        assert_eq!(e.reg_read(Register::RIP), redirect.unwrap_or(CODE));
        assert_eq!(e.budget_spent().unwrap().instructions, 0);
    }
}
