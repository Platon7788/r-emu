//! Portable compatibility controls for POP's slot width, address width and commit order.
//! No native execution or production address/stack helper supplies an expectation.

use remu64::memory::MemoryTrait as _;
use remu64::{
    AccessKind, Engine, EngineMode, FaultOutcome, HookManager, OwnedMemory, Permission, Register,
};

const CODE: u64 = 0x1000;
const PAGE: usize = 0x1000;
const RW: Permission = Permission::READ.union(Permission::WRITE);

type MemoryView = (u64, usize, u64);
type FaultView = (AccessKind, u64, usize, u64);

#[derive(Default)]
struct ObservePop {
    repair: bool,
    reads: Vec<MemoryView>,
    writes: Vec<MemoryView>,
    faults: Vec<FaultView>,
}

impl HookManager<OwnedMemory> for ObservePop {
    fn on_mem_read(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<()> {
        self.reads
            .push((address, size, engine.reg_read(Register::RSP)));
        Ok(())
    }

    fn on_mem_write(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        self.writes
            .push((address, data.len(), engine.reg_read(Register::RSP)));
        Ok(())
    }

    fn on_prot_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.faults
            .push((kind, address, size, engine.reg_read(Register::RSP)));
        if self.repair {
            assert_eq!(kind, AccessKind::Write);
            engine.memory.protect(address & !0xfff, PAGE, RW)?;
            Ok(FaultOutcome::Handled)
        } else {
            Ok(FaultOutcome::Declined)
        }
    }
}

fn engine(mode: EngineMode, instruction: &[u8]) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, PAGE, Permission::ALL).unwrap();
    engine.memory.write(CODE, instruction).unwrap();
    engine
}

fn page(engine: &mut Engine<OwnedMemory>, address: u64) {
    engine.memory.map(address, PAGE, RW).unwrap();
}

fn run(engine: &mut Engine<OwnedMemory>, instruction: &[u8], hooks: &mut ObservePop) {
    engine
        .emu_start_with_hooks(CODE, CODE + instruction.len() as u64, 0, 1, hooks)
        .unwrap();
}

#[test]
fn pop_rsp_register_keeps_the_popped_value_not_the_increment() {
    const INSTRUCTION: &[u8] = &[0x5c]; // POP RSP in Mode64
    const OLD_RSP: u64 = 0x8080;
    const POPPED: u64 = 0x1122_3344_5566_7788;
    let mut engine = engine(EngineMode::Mode64, INSTRUCTION);
    page(&mut engine, 0x8000);
    engine.memory.write(OLD_RSP, &POPPED.to_le_bytes()).unwrap();
    engine.reg_write(Register::RSP, OLD_RSP);
    let mut hooks = ObservePop::default();

    run(&mut engine, INSTRUCTION, &mut hooks);

    assert_eq!(engine.reg_read(Register::RSP), POPPED);
    assert_eq!(engine.memory.read_u64(OLD_RSP).unwrap(), POPPED);
    assert_eq!(hooks.reads, [(OLD_RSP, 8, OLD_RSP)]);
    assert!(hooks.writes.is_empty());
    assert!(hooks.faults.is_empty());
}

#[test]
fn mode32_pop_esp_register_zero_extends_the_popped_dword() {
    const INSTRUCTION: &[u8] = &[0x5c]; // POP ESP in Mode32
    const STACK_SOURCE: u64 = 0x8080;
    const OLD_BACKING_RSP: u64 = 0xdead_beef_0000_8080;
    const POPPED: u32 = 0xf123_4567;
    let mut engine = engine(EngineMode::Mode32, INSTRUCTION);
    page(&mut engine, 0x8000);
    engine
        .memory
        .write(STACK_SOURCE, &POPPED.to_le_bytes())
        .unwrap();
    engine.reg_write(Register::RSP, OLD_BACKING_RSP);
    let mut hooks = ObservePop::default();

    run(&mut engine, INSTRUCTION, &mut hooks);

    assert_eq!(engine.reg_read(Register::RSP), 0x0000_0000_f123_4567);
    assert_eq!(engine.memory.read_u32(STACK_SOURCE).unwrap(), POPPED);
    assert_eq!(hooks.reads, [(STACK_SOURCE, 4, OLD_BACKING_RSP)]);
    assert!(hooks.writes.is_empty());
    assert!(hooks.faults.is_empty());
}

#[test]
fn mode32_pop_memory_uses_wrapped_post_esp_and_keeps_old_sp_visible_until_commit() {
    const INSTRUCTION: &[u8] = &[0x8f, 0x44, 0x24, 0x08]; // POP dword [ESP+8]
    const OLD_ESP: u64 = 0xffff_fffc;
    const DESTINATION: u64 = 8; // ESP increments by four to zero, then adds eight.
    const WRONG_PRE_INCREMENT_DESTINATION: u64 = 4;
    const POPPED: u32 = 0x1020_3040;
    const DECOY: u32 = 0xa7a7_b8b8;
    const MARKER: u32 = 0xc9c9_dada;

    for repair in [false, true] {
        let mut engine = engine(EngineMode::Mode32, INSTRUCTION);
        page(&mut engine, 0xffff_f000);
        page(&mut engine, 0);
        engine.memory.write(OLD_ESP, &POPPED.to_le_bytes()).unwrap();
        engine
            .memory
            .write(WRONG_PRE_INCREMENT_DESTINATION, &DECOY.to_le_bytes())
            .unwrap();
        engine
            .memory
            .write(DESTINATION, &MARKER.to_le_bytes())
            .unwrap();
        if repair {
            engine.memory.protect(0, PAGE, Permission::READ).unwrap();
        }
        engine.reg_write(Register::RSP, OLD_ESP);
        let mut hooks = ObservePop {
            repair,
            ..ObservePop::default()
        };

        run(&mut engine, INSTRUCTION, &mut hooks);

        assert_eq!(engine.reg_read(Register::RSP), 0);
        assert_eq!(engine.memory.read_u32(DESTINATION).unwrap(), POPPED);
        assert_eq!(
            engine
                .memory
                .read_u32(WRONG_PRE_INCREMENT_DESTINATION)
                .unwrap(),
            DECOY
        );
        assert_eq!(engine.memory.read_u32(OLD_ESP).unwrap(), POPPED);
        assert_eq!(hooks.reads, [(OLD_ESP, 4, OLD_ESP)]);
        assert_eq!(hooks.writes, [(DESTINATION, 4, OLD_ESP)]);
        if repair {
            assert_eq!(hooks.faults, [(AccessKind::Write, DESTINATION, 4, OLD_ESP)]);
        } else {
            assert!(hooks.faults.is_empty());
        }
    }
}

#[test]
fn mode64_addr32_pop_memory_truncates_post_esp_before_adding_gs_base() {
    const INSTRUCTION: &[u8] = &[0x65, 0x67, 0x8f, 0x44, 0x24, 0x08]; // POP qword GS:[ESP+8]
    const OLD_RSP: u64 = 0x0000_0001_ffff_fffc;
    const POST_RSP: u64 = 0x0000_0002_0000_0004;
    const GS_BASE: u64 = 0x0000_0004_0000_4000;
    const DESTINATION: u64 = GS_BASE + 12; // low post-ESP four plus displacement eight.
    const PRE_INCREMENT_DESTINATION: u64 = GS_BASE + 4;
    const LOW_DECOY: u64 = 12; // Omitting GS would incorrectly write here.
    const TRUNCATED_STACK_SOURCE: u64 = 0xffff_fffc;
    const POPPED: u64 = 0x1122_3344_5566_7788;
    const STACK_DECOY: u64 = 0x99aa_bbcc_ddee_ff00;
    const MARKER: u64 = 0xa7a7_b8b8_c9c9_dada;

    for repair in [false, true] {
        let mut engine = engine(EngineMode::Mode64, INSTRUCTION);
        // Both stack words straddle a page boundary. Only the full 64-bit
        // source contains POPPED; an incorrectly ESP-truncated read sees a decoy.
        for base in [
            0x0000_0001_ffff_f000,
            0x0000_0002_0000_0000,
            0xffff_f000,
            0x0000_0001_0000_0000,
            GS_BASE,
            0,
        ] {
            page(&mut engine, base);
        }
        engine.memory.write(OLD_RSP, &POPPED.to_le_bytes()).unwrap();
        engine
            .memory
            .write(TRUNCATED_STACK_SOURCE, &STACK_DECOY.to_le_bytes())
            .unwrap();
        for address in [DESTINATION, PRE_INCREMENT_DESTINATION, LOW_DECOY] {
            engine.memory.write(address, &MARKER.to_le_bytes()).unwrap();
        }
        if repair {
            engine
                .memory
                .protect(GS_BASE, PAGE, Permission::READ)
                .unwrap();
        }
        engine.set_gs_base(GS_BASE);
        engine.reg_write(Register::RSP, OLD_RSP);
        let mut hooks = ObservePop {
            repair,
            ..ObservePop::default()
        };

        run(&mut engine, INSTRUCTION, &mut hooks);

        assert_eq!(engine.reg_read(Register::RSP), POST_RSP);
        assert_eq!(engine.memory.read_u64(DESTINATION).unwrap(), POPPED);
        assert_eq!(
            engine.memory.read_u64(PRE_INCREMENT_DESTINATION).unwrap(),
            MARKER
        );
        assert_eq!(engine.memory.read_u64(LOW_DECOY).unwrap(), MARKER);
        assert_eq!(engine.memory.read_u64(OLD_RSP).unwrap(), POPPED);
        assert_eq!(
            engine.memory.read_u64(TRUNCATED_STACK_SOURCE).unwrap(),
            STACK_DECOY
        );
        assert_eq!(hooks.reads, [(OLD_RSP, 8, OLD_RSP)]);
        assert_eq!(hooks.writes, [(DESTINATION, 8, OLD_RSP)]);
        if repair {
            assert_eq!(hooks.faults, [(AccessKind::Write, DESTINATION, 8, OLD_RSP)]);
        } else {
            assert!(hooks.faults.is_empty());
        }
    }
}
