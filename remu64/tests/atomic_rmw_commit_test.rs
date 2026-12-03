//! Interpreted-only RMW commit witnesses. Original 53 inputs are retained.
//! The v2 supplement checks callback-owned flags, scalar register controls, and
//! actual CMPXCHG8B page crossings; no native/LOCK/thread-atomicity claim.
#![forbid(unsafe_code)]
use remu64::memory::MemoryTrait as _;
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, HookManager, OwnedMemory,
    Permission, Register,
};
const CODE: u64 = 0x1000;
const DATA: u64 = 0xa000;
const PAGE: usize = 0x1000;
const COMMON: u64 = 0x602;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Regs {
    rax: u64,
    rdx: u64,
    rbx: u64,
    rcx: u64,
    rsi: u64,
    rdi: u64,
}
const R: Regs = Regs {
    rax: 0x1111_2222_0000_0001,
    rdx: 0x3333_4444_0000_0002,
    rbx: 0xaaaa_bbbb_aabb_ccdd,
    rcx: 0xcccc_dddd_1122_3344,
    rsi: 0x5555_6666_0000_0001,
    rdi: DATA,
};
impl Regs {
    fn read(e: &Engine<OwnedMemory>) -> Self {
        Self {
            rax: e.reg_read(Register::RAX),
            rdx: e.reg_read(Register::RDX),
            rbx: e.reg_read(Register::RBX),
            rcx: e.reg_read(Register::RCX),
            rsi: e.reg_read(Register::RSI),
            rdi: e.reg_read(Register::RDI),
        }
    }
    fn write(self, e: &mut Engine<OwnedMemory>) {
        for (reg, v) in [
            (Register::RAX, self.rax),
            (Register::RDX, self.rdx),
            (Register::RBX, self.rbx),
            (Register::RCX, self.rcx),
            (Register::RSI, self.rsi),
            (Register::RDI, self.rdi),
        ] {
            e.reg_write(reg, v);
        }
    }
}
#[derive(Clone, Copy, Debug)]
struct Case {
    name: &'static str,
    code: &'static [u8],
    width: usize,
    initial: u128,
    store: u128,
    before: Regs,
    after: Regs,
    entry: u64,
    post: u64,
    mask: u64,
    completion_offset: u64,
    completion_size: usize,
}
const XADD: Case = Case {
    name: "XADD",
    code: &[0x0f, 0xc1, 0x37],
    width: 4,
    initial: 0x7fff_ffff,
    store: 0x8000_0000,
    before: R,
    after: Regs {
        rsi: 0x7fff_ffff,
        ..R
    },
    entry: COMMON | 0x45,
    post: COMMON | 0x894,
    mask: u64::MAX,
    completion_offset: 0,
    completion_size: 4,
};
const CE: Regs = Regs {
    rax: 0x1122_3344_1234_5678,
    rsi: 0x5555_6666_aabb_ccdd,
    ..R
};
const CMP_EQ: Case = Case {
    name: "CMPXCHG_EQUAL",
    code: &[0x0f, 0xb1, 0x37],
    width: 4,
    initial: 0x1234_5678,
    store: 0xaabb_ccdd,
    before: CE,
    after: CE,
    entry: COMMON | 0x881,
    post: COMMON | 0x44,
    mask: u64::MAX,
    completion_offset: 0,
    completion_size: 4,
};
const CM: Regs = Regs {
    rax: 0x1122_3344_0000_0001,
    rsi: 0x5555_6666_aabb_ccdd,
    ..R
};
const CMP_NE: Case = Case {
    name: "CMPXCHG_MISMATCH",
    code: &[0x0f, 0xb1, 0x37],
    width: 4,
    initial: 2,
    store: 2,
    before: CM,
    after: Regs { rax: 2, ..CM },
    entry: COMMON | 0x840,
    post: COMMON | 0x95,
    mask: u64::MAX,
    completion_offset: 0,
    completion_size: 4,
};
const C8E: Regs = Regs {
    rax: 0x1357_2468_0000_0001,
    rdx: 0x2468_1357_0000_0002,
    ..R
};
const C8M: Regs = Regs {
    rax: 0x1357_2468_0000_0000,
    rdx: 0x2468_1357_0000_0000,
    ..R
};
const C8_EQ: Case = Case {
    name: "CMPXCHG8B_EQUAL",
    code: &[0x0f, 0xc7, 0x0f],
    width: 8,
    initial: 0x0000_0002_0000_0001,
    store: 0x1122_3344_aabb_ccdd,
    before: C8E,
    after: C8E,
    entry: COMMON | 0x881,
    post: COMMON | 0x8c1,
    mask: u64::MAX,
    completion_offset: 4,
    completion_size: 4,
};
const C8_NE: Case = Case {
    name: "CMPXCHG8B_MISMATCH",
    code: &[0x0f, 0xc7, 0x0f],
    width: 8,
    initial: 0x0000_0002_0000_0001,
    store: 0x0000_0002_0000_0001,
    before: C8M,
    after: Regs {
        rax: 1,
        rdx: 2,
        ..C8M
    },
    entry: COMMON | 0x8c1,
    post: COMMON | 0x881,
    mask: u64::MAX,
    completion_offset: 4,
    completion_size: 4,
};
const M16: u128 = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00;
const S16: u128 = 0xfedc_ba98_7654_3210_0123_4567_89ab_cdef;
const C16E: Regs = Regs {
    rax: 0x99aa_bbcc_ddee_ff00,
    rdx: 0x1122_3344_5566_7788,
    rbx: 0x0123_4567_89ab_cdef,
    rcx: 0xfedc_ba98_7654_3210,
    ..R
};
const C16M: Regs = Regs {
    rax: 0x1111_1111_2222_2222,
    rdx: 0x3333_3333_4444_4444,
    ..C16E
};
const C16_EQ: Case = Case {
    name: "CMPXCHG16B_EQUAL",
    code: &[0x48, 0x0f, 0xc7, 0x0f],
    width: 16,
    initial: M16,
    store: S16,
    before: C16E,
    after: C16E,
    entry: COMMON | 0x881,
    post: COMMON | 0x8c1,
    mask: u64::MAX,
    completion_offset: 0,
    completion_size: 16,
};
const C16_NE: Case = Case {
    name: "CMPXCHG16B_MISMATCH",
    code: &[0x48, 0x0f, 0xc7, 0x0f],
    width: 16,
    initial: M16,
    store: M16,
    before: C16M,
    after: C16E,
    entry: COMMON | 0x8c1,
    post: COMMON | 0x881,
    mask: u64::MAX,
    completion_offset: 0,
    completion_size: 16,
};
const BTS: Case = Case {
    name: "BTS",
    code: &[0x0f, 0xba, 0x2f, 0],
    width: 4,
    initial: 0,
    store: 1,
    before: R,
    after: R,
    entry: COMMON | 0x8d5,
    post: COMMON,
    mask: 0x603,
    completion_offset: 0,
    completion_size: 4,
};
const BTR: Case = Case {
    name: "BTR",
    code: &[0x0f, 0xba, 0x37, 0],
    width: 4,
    initial: 1,
    store: 0,
    before: R,
    after: R,
    entry: COMMON | 0x8d4,
    post: COMMON | 1,
    mask: 0x603,
    completion_offset: 0,
    completion_size: 4,
};
const BTC: Case = Case {
    name: "BTC",
    code: &[0x0f, 0xba, 0x3f, 0],
    ..BTR
};
const XA: Regs = Regs { rax: DATA, ..R };
const XADD_ALIAS: Case = Case {
    name: "XADD_SOURCE_BASE_ALIAS",
    code: &[0x0f, 0xc1, 0x00],
    width: 4,
    initial: 7,
    store: 0xa007,
    before: XA,
    after: Regs { rax: 7, ..XA },
    entry: COMMON | 0x8d5,
    post: COMMON,
    mask: u64::MAX,
    completion_offset: 0,
    completion_size: 4,
};
const CA: Regs = Regs {
    rax: DATA,
    rsi: 0x5555_6666_aabb_ccdd,
    ..R
};
const CMP_ALIAS: Case = Case {
    name: "CMPXCHG_ACCUMULATOR_BASE_ALIAS",
    code: &[0x0f, 0xb1, 0x30],
    width: 4,
    initial: 2,
    store: 2,
    before: CA,
    after: Regs { rax: 2, ..CA },
    entry: COMMON | 0x840,
    post: COMMON | 0x10,
    mask: u64::MAX,
    completion_offset: 0,
    completion_size: 4,
};
const CASES: [Case; 12] = [
    XADD, CMP_EQ, CMP_NE, C8_EQ, C8_NE, C16_EQ, C16_NE, BTS, BTR, BTC, XADD_ALIAS, CMP_ALIAS,
];
#[derive(Clone, Copy, Debug, PartialEq)]
enum Backing {
    ReadOnly,
    UnmappedAfterOperandRead,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Success,
    Refuse,
    Repair,
    RepairFlipUnowned,
}
#[derive(Debug)]
struct View {
    flags: u64,
    regs: Regs,
    rip: u64,
    address: u64,
    size: usize,
    data: Vec<u8>,
}
struct Hooks {
    case: Case,
    mode: Mode,
    backing: Backing,
    unmapped: bool,
    writes: Vec<View>,
    faults: Vec<View>,
}
impl Hooks {
    fn view(e: &Engine<OwnedMemory>, address: u64, data: Vec<u8>, size: usize) -> View {
        View {
            flags: e.reg_read(Register::RFLAGS),
            regs: Regs::read(e),
            rip: e.reg_read(Register::RIP),
            address,
            size,
            data,
        }
    }
    fn unowned_flip(&self) -> u64 {
        if self.mode != Mode::RepairFlipUnowned {
            0
        } else if self.case.width == 8 || self.case.width == 16 {
            0x401 // paired CMP owns ZF, not CF or DF
        } else {
            0x600 // BT modifications own CF, not DF or IF
        }
    }
    fn fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
        unmapped: bool,
    ) -> remu64::Result<FaultOutcome> {
        assert_eq!(
            kind,
            AccessKind::Write,
            "only a write fault is this witness, not a setup/read fault"
        );
        assert_eq!(address, DATA);
        assert_eq!(unmapped, self.backing == Backing::UnmappedAfterOperandRead);
        if self.case.width == 8 {
            assert!(size == 4 || size == 8);
        } else {
            assert_eq!(size, self.case.width);
        }
        self.faults.push(Self::view(e, address, vec![], size));
        if self.mode == Mode::Refuse {
            return Ok(FaultOutcome::Declined);
        }
        if unmapped {
            e.memory
                .map(DATA, PAGE, Permission::READ | Permission::WRITE)?;
            let mut decoy = vec![0xa5; self.case.width + 16];
            decoy[..self.case.width].fill(0xd7);
            e.memory.write(DATA, &decoy)?;
        } else {
            e.memory
                .protect(DATA, PAGE, Permission::READ | Permission::WRITE)?;
        }
        let flip = self.unowned_flip();
        e.reg_write(Register::RFLAGS, e.reg_read(Register::RFLAGS) ^ flip);
        Ok(FaultOutcome::Handled)
    }
}
impl HookManager<OwnedMemory> for Hooks {
    fn on_mem_post_read(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        if self.backing == Backing::UnmappedAfterOperandRead
            && address == DATA + self.case.completion_offset
            && data.len() == self.case.completion_size
        {
            assert!(
                !self.unmapped,
                "write repair must not restart operand reads"
            );
            let all = self.case.initial.to_le_bytes();
            let start = self.case.completion_offset as usize;
            assert_eq!(data, &all[start..start + data.len()]);
            e.memory.unmap(DATA, PAGE)?;
            self.unmapped = true;
        }
        Ok(())
    }
    fn on_mem_write(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        self.writes
            .push(Self::view(e, address, data.to_vec(), data.len()));
        Ok(())
    }
    fn on_prot_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.fault(e, kind, address, size, false)
    }
    fn on_mem_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.fault(e, kind, address, size, true)
    }
}
fn run(case: Case, mode: Mode, backing: Backing, require_write: bool) {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(CODE, PAGE, Permission::ALL).unwrap();
    e.memory.write(CODE, case.code).unwrap();
    e.memory
        .map(
            DATA - PAGE as u64,
            PAGE * 2,
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
    let mut before = vec![0xa5; 16 + case.width + 16];
    before[16..16 + case.width].copy_from_slice(&case.initial.to_le_bytes()[..case.width]);
    e.memory.write(DATA - 16, &before).unwrap();
    if mode != Mode::Success && backing == Backing::ReadOnly {
        e.memory.protect(DATA, PAGE, Permission::READ).unwrap();
    }
    case.before.write(&mut e);
    e.reg_write(Register::RFLAGS, case.entry);
    let mut h = Hooks {
        case,
        mode,
        backing,
        unmapped: false,
        writes: vec![],
        faults: vec![],
    };
    let outcome = e.emu_start_with_hooks(CODE, CODE + case.code.len() as u64, 0, 1, &mut h);
    let flags = e.reg_read(Register::RFLAGS);
    let regs = Regs::read(&e);
    let rip = e.reg_read(Register::RIP);
    let mut memory = vec![0; case.width];
    let memory_result = e.memory.read(DATA, &mut memory);
    println!(
        "ROW family={} backing={backing:?} mode={mode:?} outcome={outcome:?} flags={flags:#x} entry={:#x} regs={regs:?} rip={rip:#x} memory_result={memory_result:?} memory={memory:02x?} writes={:?} faults={:?}",
        case.name, case.entry, h.writes, h.faults
    );
    let expected_rip = if outcome.is_err() {
        CODE
    } else {
        CODE + case.code.len() as u64
    };
    assert_eq!(
        rip, expected_rip,
        "a refused access leaves RIP on the instruction"
    );
    let mut lower = [0; 16];
    e.memory.read(DATA - 16, &mut lower).unwrap();
    assert_eq!(lower, [0xa5; 16]);
    for v in &h.writes {
        let offset = (v.address - DATA) as usize;
        assert!(offset + v.size <= case.width);
        assert_eq!(v.data, &case.store.to_le_bytes()[offset..offset + v.size]);
    }
    assert_eq!(h.unmapped, backing == Backing::UnmappedAfterOperandRead);
    if mode == Mode::Refuse {
        match backing {
            Backing::ReadOnly => assert!(
                matches!(
                    outcome,
                    Err(EmulatorError::PermissionDenied {
                        address: DATA,
                        kind: AccessKind::Write,
                        ..
                    })
                ),
                "mandatory destination write must enforce permissions"
            ),
            Backing::UnmappedAfterOperandRead => assert!(
                matches!(
                    outcome,
                    Err(EmulatorError::UnmappedMemory {
                        address: DATA,
                        kind: AccessKind::Write,
                        ..
                    })
                ),
                "mandatory destination write must fault after operand read unmaps it"
            ),
        }
        assert_eq!(
            regs, case.before,
            "failed write must not commit accumulator/source register outputs"
        );
        assert_eq!(flags, case.entry, "failed write must not commit flags");
        if backing == Backing::ReadOnly {
            memory_result.unwrap();
            assert_eq!(memory, &case.initial.to_le_bytes()[..case.width]);
        } else {
            assert!(memory_result.is_err());
        }
    } else {
        outcome.unwrap();
        memory_result.unwrap();
        assert_eq!(memory, &case.store.to_le_bytes()[..case.width]);
        assert_eq!(regs, case.after);
        assert_eq!(
            flags & case.mask,
            (case.post ^ h.unowned_flip()) & case.mask
        );
        let mut after = vec![0; before.len()];
        e.memory.read(DATA - 16, &mut after).unwrap();
        let mut expected = before;
        expected[16..16 + case.width].copy_from_slice(&case.store.to_le_bytes()[..case.width]);
        assert_eq!(after, expected, "only destination bytes commit");
    }
    if require_write {
        assert!(
            !h.writes.is_empty(),
            "CMPXCHG mismatch still requires a same-value destination write cycle"
        );
    }
    if mode != Mode::Success {
        assert_eq!(h.faults.len(), 1, "exactly one repair/refusal callback");
        assert!(!h.writes.is_empty());
        for (index, v) in h.writes.iter().enumerate() {
            // The initial event precedes repair; a legacy second 4-byte event
            // occurs after repair. The desired full-width path emits only one.
            let expected = case.entry ^ if index == 0 { 0 } else { h.unowned_flip() };
            assert_eq!(v.rip, CODE + case.code.len() as u64);
            assert_eq!(v.regs, case.before);
            assert_eq!(v.flags, expected, "write callback sees live unowned flags");
        }
        for v in &h.faults {
            assert_eq!(v.rip, CODE + case.code.len() as u64);
            assert_eq!(
                v.regs, case.before,
                "callback sees entry accumulator and source registers"
            );
            assert_eq!(v.flags, case.entry, "callback sees entry flags");
        }
    }
}
#[test]
fn normal_semantic_controls_match_literal_memory_registers_and_flags() {
    for c in CASES {
        run(c, Mode::Success, Backing::ReadOnly, false);
    }
}
macro_rules! legs {
    ($ro:ident,$rr:ident,$uo:ident,$ur:ident,$c:ident) => {
        #[test]
        fn $ro() {
            run($c, Mode::Refuse, Backing::ReadOnly, true);
        }
        #[test]
        fn $rr() {
            run($c, Mode::Repair, Backing::ReadOnly, true);
        }
        #[test]
        fn $uo() {
            run($c, Mode::Refuse, Backing::UnmappedAfterOperandRead, true);
        }
        #[test]
        fn $ur() {
            run($c, Mode::Repair, Backing::UnmappedAfterOperandRead, true);
        }
    };
}
legs!(
    xadd_ro,
    xadd_repair,
    xadd_unmapped,
    xadd_unmapped_repair,
    XADD
);
legs!(
    cmp_equal_ro,
    cmp_equal_repair,
    cmp_equal_unmapped,
    cmp_equal_unmapped_repair,
    CMP_EQ
);
legs!(
    cmp_mismatch_ro,
    cmp_mismatch_repair,
    cmp_mismatch_unmapped,
    cmp_mismatch_unmapped_repair,
    CMP_NE
);
legs!(
    c8_equal_ro,
    c8_equal_repair,
    c8_equal_unmapped,
    c8_equal_unmapped_repair,
    C8_EQ
);
legs!(
    c8_mismatch_ro,
    c8_mismatch_repair,
    c8_mismatch_unmapped,
    c8_mismatch_unmapped_repair,
    C8_NE
);
legs!(
    c16_equal_ro,
    c16_equal_repair,
    c16_equal_unmapped,
    c16_equal_unmapped_repair,
    C16_EQ
);
legs!(
    c16_mismatch_ro,
    c16_mismatch_repair,
    c16_mismatch_unmapped,
    c16_mismatch_unmapped_repair,
    C16_NE
);
legs!(bts_ro, bts_repair, bts_unmapped, bts_unmapped_repair, BTS);
legs!(btr_ro, btr_repair, btr_unmapped, btr_unmapped_repair, BTR);
legs!(btc_ro, btc_repair, btc_unmapped, btc_unmapped_repair, BTC);
legs!(
    xadd_alias_ro,
    xadd_alias_repair,
    xadd_alias_unmapped,
    xadd_alias_unmapped_repair,
    XADD_ALIAS
);
legs!(
    cmp_alias_ro,
    cmp_alias_repair,
    cmp_alias_unmapped,
    cmp_alias_unmapped_repair,
    CMP_ALIAS
);
#[test]
fn cmp_mismatch_mandatory_writable_cycle() {
    run(CMP_NE, Mode::Success, Backing::ReadOnly, true);
}
#[test]
fn c8_mismatch_mandatory_writable_cycle() {
    run(C8_NE, Mode::Success, Backing::ReadOnly, true);
}
#[test]
fn c16_mismatch_mandatory_writable_cycle() {
    run(C16_NE, Mode::Success, Backing::ReadOnly, true);
}
#[test]
fn cmp_accumulator_base_alias_mandatory_writable_cycle() {
    run(CMP_ALIAS, Mode::Success, Backing::ReadOnly, true);
}

// Each callback mutates only flags the instruction does not own. A full-entry
// RFLAGS snapshot/restore would pass the old entry-state checks but fail here.
macro_rules! unowned_repair {
    ($name:ident, $case:ident) => {
        #[test]
        fn $name() {
            run($case, Mode::RepairFlipUnowned, Backing::ReadOnly, true);
        }
    };
}
unowned_repair!(c8_equal_keeps_callback_cf_df, C8_EQ);
unowned_repair!(c8_mismatch_keeps_callback_cf_df, C8_NE);
unowned_repair!(c16_equal_keeps_callback_cf_df, C16_EQ);
unowned_repair!(c16_mismatch_keeps_callback_cf_df, C16_NE);
unowned_repair!(bts_keeps_callback_df_if, BTS);
unowned_repair!(btr_keeps_callback_df_if, BTR);
unowned_repair!(btc_keeps_callback_df_if, BTC);

fn scalar_register_control(equal: bool) {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory
        .map(
            CODE,
            PAGE,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();
    // CMPXCHG RCX, RSI: 64-bit registers isolate the commit compatibility
    // control from 32-bit high-half behavior, not changed by this work package.
    let code = [0x48, 0x0f, 0xb1, 0xf1];
    e.memory.write(CODE, &code).unwrap();
    let before = Regs {
        rax: if equal { 2 } else { 1 },
        rcx: 2,
        rsi: 7,
        ..R
    };
    before.write(&mut e);
    e.reg_write(Register::RFLAGS, COMMON | 0x881);
    let outcome = e.emu_start(CODE, CODE + code.len() as u64, 0, 1);
    println!(
        "REG64 equal={equal} outcome={outcome:?} regs={:?} flags={:#x}",
        Regs::read(&e),
        e.reg_read(Register::RFLAGS)
    );
    outcome.unwrap();
    assert_eq!(
        Regs::read(&e),
        Regs {
            rax: 2,
            rcx: if equal { 7 } else { 2 },
            ..before
        }
    );
    assert_eq!(
        e.reg_read(Register::RFLAGS),
        COMMON | if equal { 0x44 } else { 0x95 }
    );
    assert_eq!(e.reg_read(Register::RIP), CODE + code.len() as u64);
}
#[test]
fn scalar_register_matched_compatibility() {
    scalar_register_control(true);
}
#[test]
fn scalar_register_mismatch_compatibility() {
    scalar_register_control(false);
}

// Tests only. Supports include! or #[path] without import clashes.
// Interpreted fault/commit witnesses, not concurrency/LOCK atomicity.
// A valid aligned 16-byte operand cannot cross a 4096-byte page boundary.
#[cfg(test)]
#[forbid(unsafe_code)]
mod wide_crossing_controls {
    use remu64::memory::MemoryTrait as _;
    use remu64::{
        AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, HookManager, OwnedMemory,
        Permission, Register,
    };
    const CODE: u64 = 0x1000;
    const LOWER: u64 = 0xa000;
    const NEXT: u64 = 0xb000;
    const ADDRESS: u64 = 0xaffc;
    const PAGE: usize = 0x1000;
    const OLD: u64 = 0x0000_0002_0000_0001;
    const NEW: u64 = 0x1122_3344_aabb_ccdd;
    const LOW_CANARY: u32 = 0x5a5a_5a5a;
    const HIGH_CANARY: u32 = 0xa5a5_a5a5;
    const DECOY_HIGH: u32 = 0xd7e8_f901;
    const RW: Permission = Permission::READ.union(Permission::WRITE);
    const GPRS: [Register; 16] = [
        Register::RAX,
        Register::RDX,
        Register::RBX,
        Register::RCX,
        Register::RSI,
        Register::RDI,
        Register::RSP,
        Register::RBP,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
        Register::R12,
        Register::R13,
        Register::R14,
        Register::R15,
    ];
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Compare {
        Match,
        Mismatch,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Backing {
        Writable,
        NextReadOnly,
        UnmapAfterRead,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Action {
        Normal,
        Refuse,
        Repair,
    }

    fn entry_regs(compare: Compare) -> [u64; 16] {
        let (rax, rdx) = match compare {
            Compare::Match => (0x1357_2468_0000_0001, 0x2468_1357_0000_0002),
            Compare::Mismatch => (0x1357_2468_0000_0000, 0x2468_1357_0000_0000),
        };
        [
            rax,
            rdx,
            0xaaaa_bbbb_aabb_ccdd,
            0xcccc_dddd_1122_3344,
            0x5555_6666_7777_8888,
            ADDRESS,
            0x9000,
            0x1234_5678_9abc_def0,
            0x0808_0808_0808_0808,
            0x0909_0909_0909_0909,
            0x1010_1010_1010_1010,
            0x1111_1111_1111_1111,
            0x1212_1212_1212_1212,
            0x1313_1313_1313_1313,
            0x1414_1414_1414_1414,
            0x1515_1515_1515_1515,
        ]
    }
    fn expected_regs(compare: Compare) -> [u64; 16] {
        let mut expected = entry_regs(compare);
        if compare == Compare::Mismatch {
            expected[0] = 1; // EAX load zero-extends RAX only on accepted mismatch.
            expected[1] = 2;
        }
        expected
    }
    fn entry_flags(compare: Compare) -> u64 {
        match compare {
            Compare::Match => 0x0e97, // ZF=0; CF/PF/AF/SF/OF/DF/IF=1.
            Compare::Mismatch => 0x0ed7,
        }
    }
    fn expected_flags(compare: Compare) -> u64 {
        match compare {
            Compare::Match => 0x0ed7,
            Compare::Mismatch => 0x0e97,
        }
    }
    fn expected_memory(compare: Compare) -> u64 {
        match compare {
            Compare::Match => NEW,
            Compare::Mismatch => OLD,
        }
    }
    fn regs(engine: &Engine<OwnedMemory>) -> [u64; 16] {
        GPRS.map(|register| engine.reg_read(register))
    }
    fn seed(memory: &mut OwnedMemory) {
        memory.map(LOWER, PAGE, RW).unwrap();
        memory.map(NEXT, PAGE, RW).unwrap();
        memory.write_u64(ADDRESS, OLD).unwrap();
        memory.write_u32(ADDRESS - 4, LOW_CANARY).unwrap();
        memory.write_u32(NEXT + 4, HIGH_CANARY).unwrap();
    }
    fn engine(compare: Compare) -> Engine<OwnedMemory> {
        let mut engine = Engine::new(EngineMode::Mode64);
        engine.memory.map(CODE, PAGE, Permission::ALL).unwrap();
        engine.memory.write(CODE, &[0x0f, 0xc7, 0x0f]).unwrap();
        seed(&mut engine.memory);
        for (register, value) in GPRS.into_iter().zip(entry_regs(compare)) {
            engine.reg_write(register, value);
        }
        engine.reg_write(Register::RFLAGS, entry_flags(compare));
        engine
    }

    #[derive(Debug)]
    struct WriteView {
        address: u64,
        data: Vec<u8>,
    }
    #[derive(Debug)]
    struct FaultView {
        kind: AccessKind,
        address: u64,
        size: usize,
        low: u32,
        registers: [u64; 16],
        flags: u64,
        rip: u64,
    }
    struct Hooks {
        backing: Backing,
        action: Action,
        reads: Vec<(u64, Vec<u8>)>,
        completions: usize,
        unmapped: bool,
        writes: Vec<WriteView>,
        faults: Vec<FaultView>,
    }
    impl Hooks {
        fn fault(
            &mut self,
            engine: &mut Engine<OwnedMemory>,
            kind: AccessKind,
            address: u64,
            size: usize,
            unmapped: bool,
        ) -> remu64::Result<FaultOutcome> {
            // Capture first. No write-hook assertion prevents the old low-half
            // store, so its partial commit remains observable at this fault.
            self.faults.push(FaultView {
                kind,
                address,
                size,
                low: engine.memory.read_u32(ADDRESS)?,
                registers: regs(engine),
                flags: engine.reg_read(Register::RFLAGS),
                rip: engine.reg_read(Register::RIP),
            });
            eprintln!(
                "fault before repair: backing={:?} action={:?} unmapped={unmapped} view={:?}",
                self.backing,
                self.action,
                self.faults.last()
            );
            // Keep hooks permissive: assert shape/state only after execution.
            if self.action != Action::Repair {
                return Ok(FaultOutcome::Declined);
            }
            if unmapped {
                engine.memory.map(NEXT, PAGE, RW)?;
            } else {
                engine.memory.protect(NEXT, PAGE, RW)?;
            }
            // Both repair kinds poison high4. Only captured full8 retry may win.
            engine.memory.write_u32(NEXT, DECOY_HIGH)?;
            engine.memory.write_u32(NEXT + 4, HIGH_CANARY)?;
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
            self.reads.push((address, data.to_vec()));
            let complete = matches!((address, data.len()), (NEXT, 4) | (ADDRESS, 8));
            if complete {
                self.completions += 1;
                if self.backing == Backing::UnmapAfterRead && !self.unmapped {
                    engine.memory.unmap(NEXT, PAGE)?;
                    self.unmapped = true;
                }
            }
            Ok(())
        }
        fn on_mem_write(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            address: u64,
            data: &[u8],
        ) -> remu64::Result<()> {
            self.writes.push(WriteView {
                address,
                data: data.to_vec(),
            });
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

    fn write_fault(error: &EmulatorError, backing: Backing) {
        match (error, backing) {
            (
                EmulatorError::PermissionDenied {
                    address: NEXT,
                    size: 4,
                    kind: AccessKind::Write,
                },
                Backing::NextReadOnly,
            )
            | (
                EmulatorError::UnmappedMemory {
                    address: NEXT,
                    size: 4,
                    kind: AccessKind::Write,
                },
                Backing::UnmapAfterRead,
            ) => {}
            other => panic!("expected upper-page four-byte write fault: {other:?}"),
        }
    }

    fn run(compare: Compare, backing: Backing, action: Action) {
        let mut engine = engine(compare);
        if backing == Backing::NextReadOnly {
            engine.memory.protect(NEXT, PAGE, Permission::READ).unwrap();
        }
        let mut hooks = Hooks {
            backing,
            action,
            reads: Vec::new(),
            completions: 0,
            unmapped: false,
            writes: Vec::new(),
            faults: Vec::new(),
        };
        let outcome = engine.emu_start_with_hooks(CODE, CODE + 3, 0, 1, &mut hooks);
        let low = engine.memory.read_u32(ADDRESS).unwrap();
        eprintln!(
            "cross8 compare={compare:?} backing={backing:?} action={action:?} \
             result={outcome:?} low={low:#010x} regs={:x?} flags={:#x} \
             rip={:#x} reads={:?} writes={:?} faults={:?}",
            regs(&engine),
            engine.reg_read(Register::RFLAGS),
            engine.reg_read(Register::RIP),
            hooks.reads,
            hooks.writes,
            hooks.faults,
        );

        // All assertions are after the instruction returns. In particular, the
        // old first4 store is permitted to reach the real second-page fault.
        if action == Action::Refuse {
            assert_eq!(low, 1, "declined whole8 write must not commit low4");
        }
        if action != Action::Normal {
            assert_eq!(
                hooks.faults.len(),
                1,
                "mandatory mismatch write must also fault"
            );
            let view = &hooks.faults[0];
            assert_eq!(view.low, 1, "fault callback observed a partial low4 commit");
            assert_eq!(view.kind, AccessKind::Write);
            assert_eq!((view.address, view.size), (NEXT, 4));
            assert_eq!(
                view.registers,
                entry_regs(compare),
                "precommit GPR publication"
            );
            assert_eq!(view.flags, entry_flags(compare), "precommit ZF publication");
            assert_eq!(view.rip, CODE + 3, "preserve postdecode RIP policy");
        }
        assert_eq!(
            engine.reg_read(Register::RIP),
            if action == Action::Refuse {
                CODE
            } else {
                CODE + 3
            }
        );
        assert_eq!(engine.memory.read_u32(ADDRESS - 4).unwrap(), LOW_CANARY);
        assert_eq!(hooks.completions, 1, "repair must not reread the operand");
        assert_eq!(hooks.unmapped, backing == Backing::UnmapAfterRead);
        let read_shapes: Vec<_> = hooks
            .reads
            .iter()
            .map(|(addr, bytes)| (*addr, bytes.len()))
            .collect();
        match read_shapes.as_slice() {
            [(ADDRESS, 8)] => {
                assert_eq!(hooks.reads[0].1.as_slice(), &[1, 0, 0, 0, 2, 0, 0, 0]);
            }
            [(ADDRESS, 4), (NEXT, 4)] => {
                assert_eq!(hooks.reads[0].1.as_slice(), &[1, 0, 0, 0]);
                assert_eq!(hooks.reads[1].1.as_slice(), &[2, 0, 0, 0]);
            }
            other => panic!("expected exactly one complete captured operand read: {other:?}"),
        }
        if action == Action::Normal {
            outcome.expect("ordinary crossing setup must execute");
            assert_eq!(
                engine.memory.read_u64(ADDRESS).unwrap(),
                expected_memory(compare)
            );
            assert_eq!(regs(&engine), expected_regs(compare));
            assert_eq!(engine.reg_read(Register::RFLAGS), expected_flags(compare));
            assert!(hooks.faults.is_empty());
            assert_eq!(engine.memory.read_u32(NEXT + 4).unwrap(), HIGH_CANARY);
            // Establish semantic setup without assuming the fixed write shape:
            // legacy match two4 / legacy mismatch no-store remain allowed here.
            let bytes = expected_memory(compare).to_le_bytes();
            for write in &hooks.writes {
                let offset = write
                    .address
                    .checked_sub(ADDRESS)
                    .expect("store below operand") as usize;
                assert!(offset <= bytes.len() && write.data.len() <= bytes.len() - offset);
                assert_eq!(
                    write.data.as_slice(),
                    &bytes[offset..offset + write.data.len()]
                );
            }
            return;
        }
        if action == Action::Refuse {
            write_fault(
                outcome
                    .as_ref()
                    .expect_err("declined write must return its typed fault"),
                backing,
            );
            assert_eq!(regs(&engine), entry_regs(compare));
            assert_eq!(engine.reg_read(Register::RFLAGS), entry_flags(compare));
            match backing {
                Backing::NextReadOnly => assert_eq!(engine.memory.read_u64(ADDRESS).unwrap(), OLD),
                Backing::UnmapAfterRead => {
                    assert!(matches!(
                        engine.memory.read_u32(NEXT),
                        Err(EmulatorError::UnmappedMemory {
                            address: NEXT,
                            size: 4,
                            kind: AccessKind::Read,
                        })
                    ));
                }
                Backing::Writable => unreachable!(),
            }
        } else {
            outcome.expect("repaired full8 retry must finish");
            assert_eq!(
                engine.memory.read_u64(ADDRESS).unwrap(),
                expected_memory(compare)
            );
            assert_eq!(regs(&engine), expected_regs(compare));
            assert_eq!(engine.reg_read(Register::RFLAGS), expected_flags(compare));
            assert_eq!(engine.memory.read_u32(NEXT + 4).unwrap(), HIGH_CANARY);
        }
        assert_eq!(
            hooks.writes.len(),
            1,
            "one whole8 attempt; raw repair retry adds no hook"
        );
        assert_eq!(hooks.writes[0].address, ADDRESS);
        assert_eq!(
            hooks.writes[0].data.as_slice(),
            &expected_memory(compare).to_le_bytes()
        );
    }

    macro_rules! crossing_case {
        ($name:ident, $compare:ident, $backing:ident, $action:ident) => {
            #[test]
            fn $name() {
                run(Compare::$compare, Backing::$backing, Action::$action);
            }
        };
    }
    crossing_case!(
        cmp8_match_next_readonly_refused,
        Match,
        NextReadOnly,
        Refuse
    );
    crossing_case!(
        cmp8_match_next_readonly_repaired,
        Match,
        NextReadOnly,
        Repair
    );
    crossing_case!(
        cmp8_match_next_unmapped_refused,
        Match,
        UnmapAfterRead,
        Refuse
    );
    crossing_case!(
        cmp8_match_next_unmapped_repaired,
        Match,
        UnmapAfterRead,
        Repair
    );
    crossing_case!(
        cmp8_mismatch_next_readonly_refused,
        Mismatch,
        NextReadOnly,
        Refuse
    );
    crossing_case!(
        cmp8_mismatch_next_readonly_repaired,
        Mismatch,
        NextReadOnly,
        Repair
    );
    crossing_case!(
        cmp8_mismatch_next_unmapped_refused,
        Mismatch,
        UnmapAfterRead,
        Refuse
    );
    crossing_case!(
        cmp8_mismatch_next_unmapped_repaired,
        Mismatch,
        UnmapAfterRead,
        Repair
    );

    #[test]
    fn cmp8_normal_crossing_literal_controls() {
        run(Compare::Match, Backing::Writable, Action::Normal);
        run(Compare::Mismatch, Backing::Writable, Action::Normal);
    }

    #[test]
    fn owned_memory_whole8_crossing_write_refuses_before_low4_commit() {
        for backing in [Backing::NextReadOnly, Backing::UnmapAfterRead] {
            let mut memory: OwnedMemory = OwnedMemory::new();
            seed(&mut memory);
            if backing == Backing::NextReadOnly {
                memory.protect(NEXT, PAGE, Permission::READ).unwrap();
            } else {
                // This is the direct backing control, not the guest read path.
                memory.unmap(NEXT, PAGE).unwrap();
            }
            let outcome = memory.write(ADDRESS, &NEW.to_le_bytes());
            let low = memory.read_u32(ADDRESS).unwrap();
            eprintln!("direct whole8 backing={backing:?} result={outcome:?} low={low:#010x}");
            write_fault(
                outcome.as_ref().expect_err("backing must refuse whole8"),
                backing,
            );
            assert_eq!(low, 1);
            assert_eq!(memory.read_u32(ADDRESS - 4).unwrap(), LOW_CANARY);
            if backing == Backing::NextReadOnly {
                assert_eq!(memory.read_u64(ADDRESS).unwrap(), OLD);
                assert_eq!(memory.read_u32(NEXT + 4).unwrap(), HIGH_CANARY);
            }
        }
    }

    #[derive(Default)]
    struct PreflightHooks {
        reads: usize,
        writes: usize,
        faults: usize,
    }
    impl HookManager<OwnedMemory> for PreflightHooks {
        fn on_mem_read(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            _: u64,
            _: usize,
        ) -> remu64::Result<()> {
            self.reads += 1;
            Ok(())
        }
        fn on_mem_write(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            _: u64,
            _: &[u8],
        ) -> remu64::Result<()> {
            self.writes += 1;
            Ok(())
        }
        fn on_mem_fault(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            _: AccessKind,
            _: u64,
            _: usize,
        ) -> remu64::Result<FaultOutcome> {
            self.faults += 1;
            Ok(FaultOutcome::Declined)
        }
        fn on_prot_fault(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            _: AccessKind,
            _: u64,
            _: usize,
        ) -> remu64::Result<FaultOutcome> {
            self.faults += 1;
            Ok(FaultOutcome::Declined)
        }
    }

    #[test]
    fn cmp16_misaligned_preflight_typed_refusal_preserves_state() {
        const MISALIGNED: u64 = 0xa008;
        const OLD16: u128 = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00;
        let mut engine = engine(Compare::Match);
        engine
            .memory
            .write(CODE, &[0x48, 0x0f, 0xc7, 0x0f])
            .unwrap();
        engine
            .memory
            .write(MISALIGNED, &OLD16.to_le_bytes())
            .unwrap();
        engine.reg_write(Register::RDI, MISALIGNED);
        let before_regs = regs(&engine);
        let before_flags = engine.reg_read(Register::RFLAGS);
        let mut hooks = PreflightHooks::default();
        let outcome = engine.emu_start_with_hooks(CODE, CODE + 4, 0, 1, &mut hooks);
        let mut after_memory = [0; 16];
        engine.memory.read(MISALIGNED, &mut after_memory).unwrap();
        eprintln!(
            "cmp16 misaligned result={outcome:?} regs={:x?} flags={:#x} rip={:#x} \
             reads={} writes={} faults={} memory={after_memory:02x?}",
            regs(&engine),
            engine.reg_read(Register::RFLAGS),
            engine.reg_read(Register::RIP),
            hooks.reads,
            hooks.writes,
            hooks.faults,
        );
        assert!(matches!(
            &outcome,
            Err(EmulatorError::UnalignedMemoryAccess(MISALIGNED))
        ));
        assert_eq!(regs(&engine), before_regs);
        assert_eq!(engine.reg_read(Register::RFLAGS), before_flags);
        assert_eq!(engine.reg_read(Register::RIP), CODE + 4);
        assert_eq!(after_memory, OLD16.to_le_bytes());
        assert_eq!((hooks.reads, hooks.writes, hooks.faults), (0, 0, 0));
    }
}
