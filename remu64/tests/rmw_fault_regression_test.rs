//! Scalar dword RMW precommit-state regressions; no host execution oracle.
//! Literal vectors use one-bit shifts/rotates only. AF is excluded from
//! successful logical/shift comparisons because it is architecturally undefined.
//! Refused writes must preserve every incoming flag, including AF.
#![forbid(unsafe_code)]

use remu64::memory::MemoryTrait as _;
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, HookManager, OwnedMemory,
    Permission, Register,
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0xa000;
const PAGE: usize = 0x1000;
const COMMON: u64 = 0x0602; // reserved bit 1, IF and DF, all preserved
const CF: u64 = 1;
const AF: u64 = 0x10;

#[derive(Clone, Copy, Debug)]
struct Case {
    name: &'static str,
    code: &'static [u8],
    initial: u32,
    source: u32,
    result: u32,
    entry_status: u64,
    result_status: u64,
    defined_mask: u64,
}

// These are explicit scalar expectations, not engine flag-helper output.
// Rotates preserve PF/AF/ZF/SF even when their result would suggest otherwise.
const NEG: Case = Case {
    name: "NEG",
    code: &[0xf7, 0x1f],
    initial: 1,
    source: 0,
    result: 0xffff_ffff,
    entry_status: 0x0840,
    result_status: 0x0095,
    defined_mask: u64::MAX,
};
const ADC: Case = Case {
    name: "ADC",
    code: &[0x83, 0x17, 1],
    initial: 0x7fff_ffff,
    source: 0,
    result: 0x8000_0001,
    entry_status: 0x0045,
    result_status: 0x0890,
    defined_mask: u64::MAX,
};
const SBB: Case = Case {
    name: "SBB",
    code: &[0x83, 0x1f, 1],
    initial: 0,
    source: 0,
    result: 0xffff_fffe,
    entry_status: 0x0845,
    result_status: 0x0091,
    defined_mask: u64::MAX,
};
const XOR: Case = Case {
    name: "XOR",
    code: &[0x31, 0x37],
    initial: 0xaaaa_aaaa,
    source: 0xaaaa_aaaa,
    result: 0,
    entry_status: 0x0881,
    result_status: 0x0044,
    defined_mask: !AF,
};
const AND: Case = Case {
    name: "AND",
    code: &[0x21, 0x37],
    initial: 0x8000_0001,
    source: 0xffff_ffff,
    result: 0x8000_0001,
    entry_status: 0x0845,
    result_status: 0x0080,
    defined_mask: !AF,
};
const OR: Case = Case {
    name: "OR",
    code: &[0x09, 0x37],
    initial: 0,
    source: 0x8000_0000,
    result: 0x8000_0000,
    entry_status: 0x0841,
    result_status: 0x0084,
    defined_mask: !AF,
};
const SAR: Case = Case {
    name: "SAR",
    code: &[0xd1, 0x3f],
    initial: 0x8000_0001,
    source: 0,
    result: 0xc000_0000,
    entry_status: 0x0840,
    result_status: 0x0085,
    defined_mask: !AF,
};
const SHR: Case = Case {
    name: "SHR",
    code: &[0xd1, 0x2f],
    initial: 0x8000_0001,
    source: 0,
    result: 0x4000_0000,
    entry_status: 0x00c0,
    result_status: 0x0805,
    defined_mask: !AF,
};
const SHL: Case = Case {
    name: "SHL",
    code: &[0xd1, 0x27],
    initial: 0x8000_0000,
    source: 0,
    result: 0,
    entry_status: 0x0090,
    result_status: 0x0845,
    defined_mask: !AF,
};
const ROL: Case = Case {
    name: "ROL",
    code: &[0xd1, 0x07],
    initial: 0x8000_0000,
    source: 0,
    result: 1,
    entry_status: 0x00d4,
    result_status: 0x08d5,
    defined_mask: u64::MAX,
};
const ROR: Case = Case {
    name: "ROR",
    code: &[0xd1, 0x0f],
    initial: 1,
    source: 0,
    result: 0x8000_0000,
    entry_status: 0x0054,
    result_status: 0x0855,
    defined_mask: u64::MAX,
};
const RCL: Case = Case {
    name: "RCL",
    code: &[0xd1, 0x17],
    initial: 0x8000_0000,
    source: 0,
    result: 0,
    entry_status: 0x0094,
    result_status: 0x0895,
    defined_mask: u64::MAX,
};
const RCR: Case = Case {
    name: "RCR",
    code: &[0xd1, 0x1f],
    initial: 1,
    source: 0,
    result: 0,
    entry_status: 0x0894,
    result_status: 0x0095,
    defined_mask: u64::MAX,
};
const SHLD: Case = Case {
    name: "SHLD",
    code: &[0x0f, 0xa4, 0x37, 1],
    initial: 0x8000_0000,
    source: 0x8000_0000,
    result: 1,
    entry_status: 0x00d4,
    result_status: 0x0801,
    defined_mask: !AF,
};
const SHRD: Case = Case {
    name: "SHRD",
    code: &[0x0f, 0xac, 0x37, 1],
    initial: 1,
    source: 1,
    result: 0x8000_0000,
    entry_status: 0x0050,
    result_status: 0x0885,
    defined_mask: !AF,
};
const NOT: Case = Case {
    name: "NOT_CONTROL",
    code: &[0xf7, 0x17],
    initial: 0x7fff_ffff,
    source: 0,
    result: 0x8000_0000,
    entry_status: 0x08d5,
    result_status: 0x08d5,
    defined_mask: u64::MAX,
};
const CASES: [Case; 15] = [
    NEG, ADC, SBB, XOR, AND, OR, SAR, SHR, SHL, ROL, ROR, RCL, RCR, SHLD, SHRD,
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Success,
    Refuse,
    Repair,
    RepairFlipCarry,
    RepairFlipDirection,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Backing {
    ReadOnly,
    UnmappedAfterOperandRead,
}
#[derive(Debug)]
struct View {
    flags: u64,
    rip: u64,
    value: Option<u32>,
    address: u64,
    size: usize,
}
struct Hooks {
    mode: Mode,
    backing: Backing,
    initial: u32,
    unmapped: bool,
    writes: Vec<View>,
    faults: Vec<View>,
    pending: Vec<Vec<u8>>,
}
impl Hooks {
    fn view(engine: &Engine<OwnedMemory>, address: u64, size: usize) -> View {
        View {
            flags: engine.reg_read(Register::RFLAGS),
            rip: engine.reg_read(Register::RIP),
            value: engine.memory.read_u32(DATA).ok(),
            address,
            size,
        }
    }
    fn fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
        unmapped: bool,
    ) -> remu64::Result<FaultOutcome> {
        assert_eq!(kind, AccessKind::Write);
        assert_eq!(unmapped, self.backing == Backing::UnmappedAfterOperandRead);
        self.faults.push(Self::view(engine, address, size));
        if self.mode == Mode::Refuse {
            return Ok(FaultOutcome::Declined);
        }
        if unmapped {
            engine
                .memory
                .map(DATA, PAGE, Permission::READ | Permission::WRITE)?;
            // A repair services only this write: it must not re-read operands.
            let mut decoy = [0xa5u8; 12];
            decoy[..4].copy_from_slice(&0xd15e_a5edu32.to_le_bytes());
            engine.memory.write(DATA, &decoy)?;
        } else {
            engine
                .memory
                .protect(DATA, PAGE, Permission::READ | Permission::WRITE)?;
        }
        let flip = match self.mode {
            Mode::RepairFlipCarry => CF,
            Mode::RepairFlipDirection => 0x400,
            _ => 0,
        };
        if flip != 0 {
            let flags = engine.reg_read(Register::RFLAGS);
            engine.reg_write(Register::RFLAGS, flags ^ flip);
        }
        Ok(FaultOutcome::Handled)
    }
}
impl HookManager<OwnedMemory> for Hooks {
    fn on_mem_post_read(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        if self.backing == Backing::UnmappedAfterOperandRead && address == DATA {
            assert!(
                !self.unmapped,
                "exactly one operand read; repair retries the write only"
            );
            assert_eq!(data, self.initial.to_le_bytes());
            engine.memory.unmap(DATA, PAGE)?;
            self.unmapped = true;
        }
        Ok(())
    }
    fn on_mem_write(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        self.writes.push(Self::view(engine, address, data.len()));
        self.pending.push(data.to_vec());
        Ok(())
    }
    fn on_prot_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.fault(engine, kind, address, size, false)
    }
    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.fault(engine, kind, address, size, true)
    }
}
fn run(case: Case, mode: Mode, backing: Backing) {
    assert!(mode != Mode::Success || backing == Backing::ReadOnly);
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, PAGE, Permission::ALL).unwrap();
    engine.memory.write(CODE, case.code).unwrap();
    engine
        .memory
        .map(
            DATA - PAGE as u64,
            PAGE * 2,
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
    let mut before = [0xa5u8; 20];
    before[8..12].copy_from_slice(&case.initial.to_le_bytes());
    engine.memory.write(DATA - 8, &before).unwrap();
    if mode != Mode::Success && backing == Backing::ReadOnly {
        engine.memory.protect(DATA, PAGE, Permission::READ).unwrap();
    }
    let entry = COMMON | case.entry_status;
    engine.reg_write(Register::RDI, DATA);
    engine.reg_write(Register::ESI, case.source as u64);
    engine.reg_write(Register::RFLAGS, entry);
    let mut hooks = Hooks {
        mode,
        backing,
        initial: case.initial,
        unmapped: false,
        writes: vec![],
        faults: vec![],
        pending: vec![],
    };
    let result = engine.emu_start_with_hooks(CODE, CODE + case.code.len() as u64, 0, 1, &mut hooks);
    let flags = engine.reg_read(Register::RFLAGS);
    let rip = engine.reg_read(Register::RIP);
    let destination = engine.memory.read_u32(DATA);
    println!(
        "ROW family={} backing={backing:?} mode={mode:?} outcome={result:?} entry_flags={entry:#x} after_flags={flags:#x} rip={rip:#x} destination={destination:?} writes={:?} faults={:?}",
        case.name, hooks.writes, hooks.faults
    );
    let expected_rip = if result.is_err() {
        CODE
    } else {
        CODE + case.code.len() as u64
    };
    assert_eq!(
        rip, expected_rip,
        "a refused access leaves RIP on the instruction"
    );
    assert_eq!(hooks.writes.len(), 1);
    assert_eq!(
        hooks.pending,
        [case.result.to_le_bytes().to_vec()],
        "independent literal pending result"
    );
    assert_eq!(hooks.unmapped, backing == Backing::UnmappedAfterOperandRead);
    let prevalue = if backing == Backing::ReadOnly {
        Some(case.initial)
    } else {
        None
    };
    for view in hooks.writes.iter().chain(&hooks.faults) {
        assert_eq!(
            (view.address, view.size, view.value, view.rip),
            (DATA, 4, prevalue, CODE + case.code.len() as u64)
        );
    }
    let mut low_guard = [0u8; 8];
    engine.memory.read(DATA - 8, &mut low_guard).unwrap();
    assert_eq!(low_guard, [0xa5; 8]);
    if mode == Mode::Refuse {
        match backing {
            Backing::ReadOnly => {
                assert!(matches!(
                    result,
                    Err(EmulatorError::PermissionDenied {
                        address: DATA,
                        size: 4,
                        kind: AccessKind::Write
                    })
                ));
                let mut after = [0u8; 20];
                engine.memory.read(DATA - 8, &mut after).unwrap();
                assert_eq!(after, before, "refused mapped store changes no bytes");
            }
            Backing::UnmappedAfterOperandRead => {
                assert!(matches!(
                    result,
                    Err(EmulatorError::UnmappedMemory {
                        address: DATA,
                        size: 4,
                        kind: AccessKind::Write
                    })
                ));
                assert!(
                    matches!(
                        destination,
                        Err(EmulatorError::UnmappedMemory {
                            address: DATA,
                            size: 4,
                            kind: AccessKind::Read
                        })
                    ),
                    "destination remains absent after refused unmapped store"
                );
            }
        }
    } else {
        result.unwrap();
        assert_eq!(destination.unwrap(), case.result);
        let mut after = [0u8; 20];
        engine.memory.read(DATA - 8, &mut after).unwrap();
        let mut expected = before;
        expected[8..12].copy_from_slice(&case.result.to_le_bytes());
        assert_eq!(
            after, expected,
            "commit only four bytes; write-only repair must not re-read its decoy"
        );
        let common = if mode == Mode::RepairFlipDirection {
            COMMON ^ 0x400
        } else {
            COMMON
        };
        assert_eq!(
            flags & case.defined_mask,
            (common | case.result_status) & case.defined_mask,
            "literal result flags; capture input CF before repair, retain callback-owned DF"
        );
    }
    assert_eq!(hooks.faults.len(), usize::from(mode != Mode::Success));
    if mode != Mode::Success {
        assert_eq!(
            hooks.writes[0].flags, entry,
            "write callback must see entry flags"
        );
        assert_eq!(
            hooks.faults[0].flags, entry,
            "fault callback must see entry flags"
        );
    }
    if mode == Mode::Refuse {
        assert_eq!(
            flags, entry,
            "failed instruction must not commit result flags"
        );
    }
}
#[test]
fn successful_scalar_controls_match_independent_literals() {
    for case in CASES {
        run(case, Mode::Success, Backing::ReadOnly);
    }
}
#[test]
fn not_control_keeps_flags_for_all_store_outcomes_and_backings() {
    run(NOT, Mode::Success, Backing::ReadOnly);
    for backing in [Backing::ReadOnly, Backing::UnmappedAfterOperandRead] {
        for mode in [Mode::Refuse, Mode::Repair] {
            run(NOT, mode, backing);
        }
    }
}
macro_rules! family {
    ($ro_fail:ident, $ro_fix:ident, $um_fail:ident, $um_fix:ident, $case:ident) => {
        #[test]
        fn $ro_fail() {
            run($case, Mode::Refuse, Backing::ReadOnly);
        }
        #[test]
        fn $ro_fix() {
            run($case, Mode::Repair, Backing::ReadOnly);
        }
        #[test]
        fn $um_fail() {
            run($case, Mode::Refuse, Backing::UnmappedAfterOperandRead);
        }
        #[test]
        fn $um_fix() {
            run($case, Mode::Repair, Backing::UnmappedAfterOperandRead);
        }
    };
}
family!(
    neg_ro_refused,
    neg_ro_repaired,
    neg_unmapped_refused,
    neg_unmapped_repaired,
    NEG
);
family!(
    adc_ro_refused,
    adc_ro_repaired,
    adc_unmapped_refused,
    adc_unmapped_repaired,
    ADC
);
family!(
    sbb_ro_refused,
    sbb_ro_repaired,
    sbb_unmapped_refused,
    sbb_unmapped_repaired,
    SBB
);
family!(
    xor_ro_refused,
    xor_ro_repaired,
    xor_unmapped_refused,
    xor_unmapped_repaired,
    XOR
);
family!(
    and_ro_refused,
    and_ro_repaired,
    and_unmapped_refused,
    and_unmapped_repaired,
    AND
);
family!(
    or_ro_refused,
    or_ro_repaired,
    or_unmapped_refused,
    or_unmapped_repaired,
    OR
);
family!(
    sar_ro_refused,
    sar_ro_repaired,
    sar_unmapped_refused,
    sar_unmapped_repaired,
    SAR
);
family!(
    shr_ro_refused,
    shr_ro_repaired,
    shr_unmapped_refused,
    shr_unmapped_repaired,
    SHR
);
family!(
    shl_ro_refused,
    shl_ro_repaired,
    shl_unmapped_refused,
    shl_unmapped_repaired,
    SHL
);
family!(
    rol_ro_refused,
    rol_ro_repaired,
    rol_unmapped_refused,
    rol_unmapped_repaired,
    ROL
);
family!(
    ror_ro_refused,
    ror_ro_repaired,
    ror_unmapped_refused,
    ror_unmapped_repaired,
    ROR
);
family!(
    rcl_ro_refused,
    rcl_ro_repaired,
    rcl_unmapped_refused,
    rcl_unmapped_repaired,
    RCL
);
family!(
    rcr_ro_refused,
    rcr_ro_repaired,
    rcr_unmapped_refused,
    rcr_unmapped_repaired,
    RCR
);
family!(
    shld_ro_refused,
    shld_ro_repaired,
    shld_unmapped_refused,
    shld_unmapped_repaired,
    SHLD
);
family!(
    shrd_ro_refused,
    shrd_ro_repaired,
    shrd_unmapped_refused,
    shrd_unmapped_repaired,
    SHRD
);
#[test]
fn adc_input_carry_survives_repair_cf_change() {
    run(ADC, Mode::RepairFlipCarry, Backing::ReadOnly);
}
#[test]
fn sbb_input_carry_survives_repair_cf_change() {
    run(SBB, Mode::RepairFlipCarry, Backing::ReadOnly);
}
#[test]
fn rcl_input_carry_survives_repair_cf_change() {
    run(RCL, Mode::RepairFlipCarry, Backing::ReadOnly);
}
#[test]
fn rcr_input_carry_survives_repair_cf_change() {
    run(RCR, Mode::RepairFlipCarry, Backing::ReadOnly);
}
#[test]
fn rol_retains_callback_created_df_change() {
    run(ROL, Mode::RepairFlipDirection, Backing::ReadOnly);
}
#[test]
fn not_control_retains_callback_created_df_change() {
    run(NOT, Mode::RepairFlipDirection, Backing::ReadOnly);
}
