//! Faulted ordinary stores must not publish arithmetic flags or a moved stack pointer.
//! Expectations are literal architectural state; no production flag helper supplies them.

use remu64::memory::MemoryTrait as _;
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, HookManager, OwnedMemory,
    Permission, Register,
};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x8000;
const DATA: u64 = 0xa000;
const PAGE: usize = 0x1000;
const STATE_FLAGS: u64 = 0x0cd5; // CF, PF, AF, ZF, SF, DF, OF
const BASE_FLAGS: u64 = 0x0202;
const DF: u64 = 0x0400;
const STACK_FLAGS: u64 = BASE_FLAGS | 0x0cd5;
const VALUE: u64 = 0x1122_3344_5566_7788;
const MARKER: u64 = 0xa7a7_b8b8_c9c9_dada;

#[derive(Clone, Copy)]
struct ArithmeticCase {
    name: &'static str,
    bytes: &'static [u8],
    initial: u64,
    result: u64,
    entry_status: u64,
    result_status: u64,
}

const ADD: ArithmeticCase = ArithmeticCase {
    name: "add qword [rdi],1",
    bytes: &[0x48, 0x83, 0x07, 1],
    initial: 0x7fff_ffff_ffff_ffff,
    result: 0x8000_0000_0000_0000,
    entry_status: 0x0041,
    result_status: 0x0894, // OF, SF, AF, PF; no carry or zero
};
const SUB: ArithmeticCase = ArithmeticCase {
    name: "sub qword [rdi],1",
    bytes: &[0x48, 0x83, 0x2f, 1],
    initial: 0,
    result: u64::MAX,
    entry_status: 0x0840,
    result_status: 0x0095, // borrow, SF, AF, PF; no overflow or zero
};
const INC: ArithmeticCase = ArithmeticCase {
    name: "inc qword [rdi]",
    bytes: &[0x48, 0xff, 0x07],
    initial: 0x7fff_ffff_ffff_ffff,
    result: 0x8000_0000_0000_0000,
    entry_status: 0x0041,
    result_status: 0x0895, // ADD's result flags, retaining entry CF
};
const DEC: ArithmeticCase = ArithmeticCase {
    name: "dec qword [rdi]",
    bytes: &[0x48, 0xff, 0x0f],
    initial: 0x8000_0000_0000_0000,
    result: 0x7fff_ffff_ffff_ffff,
    entry_status: 0x0841,
    result_status: 0x0815, // OF, AF, PF and retained entry CF; no SF/ZF
};

type FaultView = (AccessKind, u64, usize, u64, u64);

#[derive(Default)]
struct Faults {
    repair: bool,
    views: Vec<FaultView>,
}

impl Faults {
    fn remember(&mut self, engine: &Engine<OwnedMemory>, kind: AccessKind, at: u64, size: usize) {
        self.views.push((
            kind,
            at,
            size,
            engine.reg_read(Register::RFLAGS) & STATE_FLAGS,
            engine.reg_read(Register::RSP),
        ));
    }
}

impl HookManager<OwnedMemory> for Faults {
    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.remember(engine, kind, address, size);
        if self.repair {
            engine
                .memory
                .map(address & !0xfff, PAGE, Permission::READ | Permission::WRITE)?;
            Ok(FaultOutcome::Handled)
        } else {
            Ok(FaultOutcome::Declined)
        }
    }

    fn on_prot_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.remember(engine, kind, address, size);
        if self.repair {
            engine
                .memory
                .protect(address & !0xfff, PAGE, Permission::READ | Permission::WRITE)?;
            Ok(FaultOutcome::Handled)
        } else {
            Ok(FaultOutcome::Declined)
        }
    }
}

fn engine(bytes: &[u8]) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, PAGE, Permission::ALL).unwrap();
    engine.memory.write(CODE, bytes).unwrap();
    engine
}

fn page(engine: &mut Engine<OwnedMemory>, address: u64, permissions: Permission) {
    engine.memory.map(address, PAGE, permissions).unwrap();
}

fn seed(engine: &mut Engine<OwnedMemory>, address: u64, value: u64) {
    engine
        .memory
        .write_code(address, &value.to_le_bytes())
        .unwrap();
}

fn word(engine: &Engine<OwnedMemory>, address: u64) -> u64 {
    engine.memory.read_u64(address).unwrap()
}

fn run(engine: &mut Engine<OwnedMemory>, bytes: &[u8], faults: &mut Faults) -> remu64::Result<()> {
    engine.emu_start_with_hooks(CODE, CODE + bytes.len() as u64, 0, 1, faults)
}

#[track_caller]
fn write_fault(result: remu64::Result<()>, address: u64, protected: bool) {
    match result {
        Err(EmulatorError::PermissionDenied {
            address: actual,
            size: 8,
            kind: AccessKind::Write,
        }) if protected => assert_eq!(actual, address),
        Err(EmulatorError::UnmappedMemory {
            address: actual,
            size: 8,
            kind: AccessKind::Write,
        }) if !protected => assert_eq!(actual, address),
        other => panic!(
            "expected eight-byte write fault at {address:#x}, protected={protected}: {other:?}"
        ),
    }
}

fn arithmetic_fault(case: ArithmeticCase) {
    let mut emu = engine(case.bytes);
    page(&mut emu, DATA, Permission::READ);
    seed(&mut emu, DATA, case.initial);
    let entry_flags = BASE_FLAGS | DF | case.entry_status;
    emu.reg_write(Register::RDI, DATA);
    emu.reg_write(Register::RSP, STACK + 0x100);
    emu.reg_write(Register::RFLAGS, entry_flags);
    let mut faults = Faults::default();
    write_fault(run(&mut emu, case.bytes, &mut faults), DATA, true);
    assert_eq!(
        word(&emu, DATA),
        case.initial,
        "{}: failed store changed bytes",
        case.name
    );
    assert_eq!(
        emu.reg_read(Register::RFLAGS) & STATE_FLAGS,
        entry_flags & STATE_FLAGS,
        "{}: failed store committed arithmetic flags",
        case.name
    );
    assert_eq!(
        faults.views,
        [(
            AccessKind::Write,
            DATA,
            8,
            entry_flags & STATE_FLAGS,
            STACK + 0x100
        )],
        "{}: fault hook observed an uncommitted result",
        case.name
    );
}

#[test]
fn faulted_add_store_keeps_entry_flags() {
    arithmetic_fault(ADD);
}
#[test]
fn faulted_sub_store_keeps_entry_flags() {
    arithmetic_fault(SUB);
}
#[test]
fn faulted_inc_store_keeps_entry_flags() {
    arithmetic_fault(INC);
}
#[test]
fn faulted_dec_store_keeps_entry_flags() {
    arithmetic_fault(DEC);
}

#[test]
fn arithmetic_success_commits_result_flags_instead_of_always_restoring_entry_flags() {
    for case in [ADD, SUB, INC, DEC] {
        let mut emu = engine(case.bytes);
        page(&mut emu, DATA, Permission::READ | Permission::WRITE);
        seed(&mut emu, DATA, case.initial);
        emu.reg_write(Register::RDI, DATA);
        emu.reg_write(Register::RFLAGS, BASE_FLAGS | DF | case.entry_status);
        let mut faults = Faults::default();
        run(&mut emu, case.bytes, &mut faults).unwrap();
        assert!(faults.views.is_empty(), "{}", case.name);
        assert_eq!(word(&emu, DATA), case.result, "{}", case.name);
        assert_eq!(
            emu.reg_read(Register::RFLAGS) & STATE_FLAGS,
            DF | case.result_status,
            "{}",
            case.name
        );
    }
}

#[test]
fn repaired_arithmetic_store_exposes_entry_state_then_commits_result_flags() {
    for case in [ADD, SUB, INC, DEC] {
        let mut emu = engine(case.bytes);
        page(&mut emu, DATA, Permission::READ);
        seed(&mut emu, DATA, case.initial);
        let entry_flags = BASE_FLAGS | DF | case.entry_status;
        emu.reg_write(Register::RDI, DATA);
        emu.reg_write(Register::RSP, STACK + 0x100);
        emu.reg_write(Register::RFLAGS, entry_flags);
        let mut faults = Faults {
            repair: true,
            ..Faults::default()
        };
        run(&mut emu, case.bytes, &mut faults).unwrap();
        assert_eq!(
            faults.views,
            [(
                AccessKind::Write,
                DATA,
                8,
                entry_flags & STATE_FLAGS,
                STACK + 0x100
            )],
            "{}: repair hook must observe entry flags",
            case.name
        );
        assert_eq!(word(&emu, DATA), case.result, "{}", case.name);
        assert_eq!(
            emu.reg_read(Register::RFLAGS) & STATE_FLAGS,
            DF | case.result_status,
            "{}",
            case.name
        );
    }
}

fn push_engine(mapped: bool, writable: bool) -> Engine<OwnedMemory> {
    let mut emu = engine(&[0x50]); // PUSH RAX
    if mapped {
        page(
            &mut emu,
            STACK,
            if writable {
                Permission::READ | Permission::WRITE
            } else {
                Permission::READ
            },
        );
        seed(&mut emu, STACK, MARKER);
    }
    emu.reg_write(Register::RSP, STACK + 8);
    emu.reg_write(Register::RAX, VALUE);
    emu.reg_write(Register::RFLAGS, STACK_FLAGS);
    emu
}

#[test]
fn faulted_push_keeps_the_original_rsp_for_both_memory_fault_kinds() {
    for protected in [false, true] {
        let mut emu = push_engine(protected, false);
        let mut faults = Faults::default();
        write_fault(run(&mut emu, &[0x50], &mut faults), STACK, protected);
        assert_eq!(
            emu.reg_read(Register::RSP),
            STACK + 8,
            "protected={protected}: PUSH committed SP before its store"
        );
        assert_eq!(
            faults.views,
            [(
                AccessKind::Write,
                STACK,
                8,
                STACK_FLAGS & STATE_FLAGS,
                STACK + 8
            )]
        );
        assert_eq!(emu.reg_read(Register::RAX), VALUE);
        if protected {
            assert_eq!(word(&emu, STACK), MARKER);
        } else {
            assert!(!emu.memory.is_mapped(STACK));
        }
    }
}

#[test]
fn push_success_moves_rsp_and_writes_exactly_one_slot() {
    let mut emu = push_engine(true, true);
    let mut faults = Faults::default();
    run(&mut emu, &[0x50], &mut faults).unwrap();
    assert!(faults.views.is_empty());
    assert_eq!(emu.reg_read(Register::RSP), STACK);
    assert_eq!(word(&emu, STACK), VALUE);
    assert_eq!(
        emu.reg_read(Register::RFLAGS) & STATE_FLAGS,
        STACK_FLAGS & STATE_FLAGS
    );
}

#[test]
fn repaired_push_exposes_old_rsp_and_commits_one_decrement() {
    for protected in [false, true] {
        let mut emu = push_engine(protected, false);
        let mut faults = Faults {
            repair: true,
            ..Faults::default()
        };
        run(&mut emu, &[0x50], &mut faults).unwrap();
        assert_eq!(
            faults.views,
            [(
                AccessKind::Write,
                STACK,
                8,
                STACK_FLAGS & STATE_FLAGS,
                STACK + 8
            )]
        );
        assert_eq!(emu.reg_read(Register::RSP), STACK);
        assert_eq!(word(&emu, STACK), VALUE);
    }
}

fn pop_engine(mapped: bool, writable: bool) -> Engine<OwnedMemory> {
    let mut emu = engine(&[0x8f, 0x07]); // POP qword [RDI]
    page(&mut emu, STACK, Permission::READ | Permission::WRITE);
    seed(&mut emu, STACK + 0x100, VALUE);
    if mapped {
        page(
            &mut emu,
            DATA,
            if writable {
                Permission::READ | Permission::WRITE
            } else {
                Permission::READ
            },
        );
        seed(&mut emu, DATA, MARKER);
    }
    emu.reg_write(Register::RSP, STACK + 0x100);
    emu.reg_write(Register::RDI, DATA);
    emu.reg_write(Register::RFLAGS, STACK_FLAGS);
    emu
}

#[test]
fn faulted_pop_memory_keeps_original_rsp_for_both_memory_fault_kinds() {
    for protected in [false, true] {
        let mut emu = pop_engine(protected, false);
        let mut faults = Faults::default();
        write_fault(run(&mut emu, &[0x8f, 0x07], &mut faults), DATA, protected);
        assert_eq!(
            emu.reg_read(Register::RSP),
            STACK + 0x100,
            "protected={protected}: POP committed SP before its destination store"
        );
        assert_eq!(
            faults.views,
            [(
                AccessKind::Write,
                DATA,
                8,
                STACK_FLAGS & STATE_FLAGS,
                STACK + 0x100
            )]
        );
        assert_eq!(word(&emu, STACK + 0x100), VALUE);
        if protected {
            assert_eq!(word(&emu, DATA), MARKER);
        } else {
            assert!(!emu.memory.is_mapped(DATA));
        }
    }
}

#[test]
fn pop_memory_success_moves_rsp_and_copies_the_stack_value() {
    let mut emu = pop_engine(true, true);
    let mut faults = Faults::default();
    run(&mut emu, &[0x8f, 0x07], &mut faults).unwrap();
    assert!(faults.views.is_empty());
    assert_eq!(emu.reg_read(Register::RSP), STACK + 0x108);
    assert_eq!(word(&emu, DATA), VALUE);
    assert_eq!(word(&emu, STACK + 0x100), VALUE);
    assert_eq!(
        emu.reg_read(Register::RFLAGS) & STATE_FLAGS,
        STACK_FLAGS & STATE_FLAGS
    );
}

#[test]
fn repaired_pop_memory_exposes_old_rsp_then_commits_one_increment() {
    for protected in [false, true] {
        let mut emu = pop_engine(protected, false);
        let mut faults = Faults {
            repair: true,
            ..Faults::default()
        };
        run(&mut emu, &[0x8f, 0x07], &mut faults).unwrap();
        assert_eq!(
            faults.views,
            [(
                AccessKind::Write,
                DATA,
                8,
                STACK_FLAGS & STATE_FLAGS,
                STACK + 0x100
            )]
        );
        assert_eq!(emu.reg_read(Register::RSP), STACK + 0x108);
        assert_eq!(word(&emu, DATA), VALUE);
    }
}

#[test]
fn pop_rsp_relative_uses_post_increment_address_without_publishing_rsp_before_commit() {
    const BYTES: [u8; 4] = [0x8f, 0x44, 0x24, 0x08]; // POP qword [RSP+8]
    const SP: u64 = STACK + 0x100;
    const DEST: u64 = SP + 16; // increment RSP by 8, then add the displacement 8
    for (writable, repair) in [(false, false), (true, false), (false, true)] {
        let mut emu = engine(&BYTES);
        page(&mut emu, STACK, Permission::READ | Permission::WRITE);
        seed(&mut emu, SP, VALUE);
        seed(&mut emu, DEST, MARKER);
        if !writable {
            emu.memory.protect(STACK, PAGE, Permission::READ).unwrap();
        }
        emu.reg_write(Register::RSP, SP);
        emu.reg_write(Register::RFLAGS, STACK_FLAGS);
        let mut faults = Faults {
            repair,
            ..Faults::default()
        };
        let result = run(&mut emu, &BYTES, &mut faults);
        if writable || repair {
            result.unwrap();
            assert_eq!(emu.reg_read(Register::RSP), SP + 8);
            assert_eq!(word(&emu, DEST), VALUE);
        } else {
            write_fault(result, DEST, true);
            assert_eq!(emu.reg_read(Register::RSP), SP);
            assert_eq!(word(&emu, DEST), MARKER);
        }
        assert_eq!(word(&emu, SP), VALUE);
        if writable {
            assert!(faults.views.is_empty());
        } else {
            assert_eq!(
                faults.views,
                [(AccessKind::Write, DEST, 8, STACK_FLAGS & STATE_FLAGS, SP)]
            );
        }
    }
}
