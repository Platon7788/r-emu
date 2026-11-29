//! Regression tests: REP string operations must use the counter and pointer
//! registers selected by the instruction's *address size*, not always the full
//! 64-bit RCX/RSI/RDI.
//!
//! Reference semantics (Intel SDM Vol. 2, "REP/REPE/REPNE"): the repeat count
//! is CX, ECX or RCX depending on the address-size attribute, and the string
//! pointers are SI/DI, ESI/EDI or RSI/RDI accordingly, wrapping within that
//! width.

use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, Flags, HookManager, OwnedMemory,
    Permission, Register, memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
const SRC: u64 = 0x7000;
const DST: u64 = 0x8000;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(SRC, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(DST, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

#[test]
fn rep_movsb_uses_ecx_not_rcx_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    // ECX = 4, with garbage above bit 31 that must be ignored entirely.
    engine.reg_write(Register::RCX, 0x0000_0001_0000_0004);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST);
    engine.memory.write(SRC, &[1, 2, 3, 4, 0xAA]).unwrap();

    engine
        .emu_start(CODE, 0, 0, 1)
        .expect("rep movsb must copy exactly ECX bytes");

    let mut buf = [0u8; 5];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf[..4], &[1, 2, 3, 4]);
    assert_eq!(buf[4], 0, "must not have copied a fifth byte");
    assert_eq!(engine.reg_read(Register::EDI), (DST + 4) as u32 as u64);
    assert_eq!(engine.reg_read(Register::ESI), (SRC + 4) as u32 as u64);
    assert_eq!(engine.reg_read(Register::ECX), 0);
}

#[test]
fn rep_movsb_uses_full_rcx_in_64bit_mode() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap();
    engine.reg_write(Register::RCX, 4);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST);
    engine.memory.write(SRC, &[1, 2, 3, 4]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 4];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf, &[1, 2, 3, 4]);
    assert_eq!(engine.reg_read(Register::RDI), DST + 4);
}

#[test]
fn rep_stosb_uses_ecx_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xAA]).unwrap(); // rep stosb
    engine.reg_write(Register::RCX, 0x0000_0002_0000_0003);
    engine.reg_write(Register::RAX, 0x5A);
    engine.reg_write(Register::RDI, DST);
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 4];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf, &[0x5A, 0x5A, 0x5A, 0x00]);
    assert_eq!(engine.reg_read(Register::ECX), 0);
}

#[test]
fn rep_movsd_advances_by_four_and_honours_ecx() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xA5]).unwrap(); // rep movsd
    engine.reg_write(Register::RCX, 0x0000_0009_0000_0002);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST);
    engine
        .memory
        .write(SRC, &[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0xFF])
        .unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 9];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf[..8], &[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44]);
    assert_eq!(buf[8], 0, "only two dwords should have been copied");
    assert_eq!(engine.reg_read(Register::EDI), (DST + 8) as u32 as u64);
}

#[test]
fn repne_scasb_uses_ecx_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF2, 0xAE]).unwrap(); // repne scasb
    engine.reg_write(Register::RCX, 0x0000_0007_0000_0010);
    engine.reg_write(Register::RAX, 0x00); // scan for NUL
    engine.reg_write(Register::RDI, DST);
    engine.memory.write(DST, b"abc\0").unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    // Stops just past the NUL at DST+3.
    assert_eq!(engine.reg_read(Register::EDI), (DST + 4) as u32 as u64);
    assert!(engine.flags_read().contains(Flags::ZF));
    assert_eq!(
        engine.reg_read(Register::ECX),
        0x10 - 4,
        "ECX must be decremented once per compared byte"
    );
}

#[test]
fn repe_cmpsb_uses_ecx_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xA6]).unwrap(); // repe cmpsb
    engine.reg_write(Register::RCX, 0x0000_0003_0000_0008);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST);
    engine.memory.write(SRC, b"abcXefgh").unwrap();
    engine.memory.write(DST, b"abcYefgh").unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    // Mismatch at index 3 stops the repeat after 4 comparisons.
    assert_eq!(engine.reg_read(Register::ECX), 8 - 4);
    assert!(!engine.flags_read().contains(Flags::ZF));
}

#[test]
fn rep_movsb_wraps_edi_within_32_bits() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(SRC, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0xFFFF_F000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    engine.reg_write(Register::RCX, 2);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, 0xFFFF_FFFF);
    engine.memory.write(SRC, &[0xAB, 0xCD]).unwrap();

    engine
        .emu_start(CODE, 0, 0, 1)
        .expect("EDI must wrap to 0 rather than stepping outside the 32-bit space");

    let mut last = [0u8; 1];
    engine.memory.read(0xFFFF_FFFF, &mut last).unwrap();
    assert_eq!(last[0], 0xAB);
    let mut first = [0u8; 1];
    engine.memory.read(0, &mut first).unwrap();
    assert_eq!(first[0], 0xCD, "second byte must land at address 0");
    assert_eq!(engine.reg_read(Register::EDI), 1);
}

#[test]
fn rep_with_zero_ecx_is_a_no_op_even_with_garbage_in_the_upper_half() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap();
    engine.reg_write(Register::RCX, 0x0000_0005_0000_0000); // ECX == 0
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST);
    engine.memory.write(SRC, &[0x99]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 1];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(buf[0], 0, "ECX == 0 must copy nothing");
    assert_eq!(engine.reg_read(Register::EDI), DST);
}

#[test]
fn std_makes_rep_movsb_walk_backwards_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xFD, 0xF3, 0xA4]).unwrap(); // std ; rep movsb
    engine.reg_write(Register::RCX, 0x0000_0004_0000_0003);
    engine.reg_write(Register::RSI, SRC + 2);
    engine.reg_write(Register::RDI, DST + 2);
    engine.memory.write(SRC, &[1, 2, 3]).unwrap();
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    let mut buf = [0u8; 3];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf, &[1, 2, 3]);
    assert_eq!(engine.reg_read(Register::EDI), (DST - 1) as u32 as u64);
}

#[test]
fn non_repeated_string_op_still_advances_once() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xA4]).unwrap(); // movsb, no prefix
    engine.reg_write(Register::RCX, 0xFFFF_FFFF); // must be ignored
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST);
    engine.memory.write(SRC, &[0x77, 0x88]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 2];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf, &[0x77, 0x00]);
    assert_eq!(engine.reg_read(Register::ECX), 0xFFFF_FFFF, "ECX untouched");
}

// ---------------------------------------------------------------------------
// The state a REP leaves when an iteration faults (wave 6 task H2-R)
//
// The authority for these is the host: `remu64/tests/differential/veh.rs`'s
// `rep_state_at_a_fault` runs the same shapes on silicon through a vectored
// exception handler and compares the `CONTEXT`. These are the hand-written
// half of that pair, and they exist for the reason the repository's
// conventions give: the oracle only runs on a Windows x86-64 host, and the
// rule it measured has to keep holding on every other one.
// ---------------------------------------------------------------------------

/// Nothing is mapped here, so the element that reaches it faults. Far from
/// `SRC` and `DST` so a pointer that arrived by accident is not mistaken for
/// one that arrived on purpose.
const GAP: u64 = 0x9000;

#[test]
fn a_rep_movsb_that_faults_leaves_the_count_and_the_pointers_on_the_element_that_faulted() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    // Four bytes short of the end of the destination page, with six to copy:
    // four land, the fifth walks off into nothing.
    engine.reg_write(Register::RCX, 6);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST + 0x1000 - 4);
    engine.memory.write(SRC, &[1, 2, 3, 4, 5, 6]).unwrap();

    let error = engine
        .emu_start(CODE, 0, 0, 1)
        .expect_err("the fifth byte has nowhere to go");
    assert!(
        matches!(error, EmulatorError::UnmappedMemory { address, .. } if address == DST + 0x1000),
        "the stop must name the first byte it could not write, got {error:?}"
    );

    assert_eq!(
        engine.reg_read(Register::RCX),
        2,
        "RCX is the iterations still to do, not the count it started with"
    );
    assert_eq!(
        engine.reg_read(Register::RDI),
        DST + 0x1000,
        "RDI names the element that faulted"
    );
    assert_eq!(
        engine.reg_read(Register::RSI),
        SRC + 4,
        "RSI has advanced by the four elements that were copied and no further"
    );
    assert_eq!(
        engine.reg_read(Register::RIP),
        CODE,
        "RIP stays on the instruction so that repairing the fault and re-running it finishes the copy"
    );

    let mut buf = [0u8; 4];
    engine.memory.read(DST + 0x1000 - 4, &mut buf).unwrap();
    assert_eq!(&buf, &[1, 2, 3, 4], "the four iterations that ran stand");
}

#[test]
fn a_backwards_rep_stosd_that_faults_leaves_the_same_state() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xFD, 0xF3, 0xAB]).unwrap(); // std ; rep stosd
    engine.reg_write(Register::RCX, 6);
    engine.reg_write(Register::RAX, 0x1122_3344);
    // Three dwords above the bottom of the page: three land, the fourth steps
    // below it.
    engine.reg_write(Register::RDI, SRC + 12);

    let error = engine
        .emu_start(CODE, 0, 0, 2)
        .expect_err("the fourth dword is below the mapped page");
    assert!(
        matches!(error, EmulatorError::UnmappedMemory { address, .. } if address == SRC - 4),
        "the stop must name the dword below the page, got {error:?}"
    );
    assert_eq!(engine.reg_read(Register::RCX), 2);
    assert_eq!(engine.reg_read(Register::RDI), SRC - 4);
    assert_eq!(
        engine.reg_read(Register::RIP),
        CODE + 1,
        "RIP is on the rep stosd, which is one byte past the std that set DF"
    );
}

#[test]
fn a_rep_lodsq_that_faults_keeps_the_accumulator_from_the_last_element_that_loaded() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF3, 0x48, 0xAD]).unwrap(); // rep lodsq
    engine.reg_write(Register::RCX, 4);
    engine.reg_write(Register::RSI, DST + 0x1000 - 16);
    engine
        .memory
        .write(DST + 0x1000 - 16, &0x1111_1111_1111_1111u64.to_le_bytes())
        .unwrap();
    engine
        .memory
        .write(DST + 0x1000 - 8, &0x2222_2222_2222_2222u64.to_le_bytes())
        .unwrap();

    engine
        .emu_start(CODE, 0, 0, 1)
        .expect_err("the third qword is past the end of the page");

    assert_eq!(engine.reg_read(Register::RCX), 2);
    assert_eq!(engine.reg_read(Register::RSI), DST + 0x1000);
    assert_eq!(
        engine.reg_read(Register::RAX),
        0x2222_2222_2222_2222,
        "the accumulator holds the last element that was actually loaded"
    );
    assert_eq!(engine.reg_read(Register::RIP), CODE);
}

#[test]
fn a_repne_scasb_that_faults_leaves_the_same_state_the_unconditional_forms_do() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF2, 0xAE]).unwrap(); // repne scasb
    engine.reg_write(Register::RCX, 6);
    // AL is a byte the buffer does not hold, so nothing stops the scan early.
    engine.reg_write(Register::RAX, 0xEE);
    engine.reg_write(Register::RDI, DST + 0x1000 - 4);
    engine
        .memory
        .write(DST + 0x1000 - 4, &[1, 2, 3, 4])
        .unwrap();

    engine
        .emu_start(CODE, 0, 0, 1)
        .expect_err("the fifth byte is past the end of the page");

    assert_eq!(
        engine.reg_read(Register::RCX),
        2,
        "the conditional forms already counted per iteration"
    );
    assert_eq!(engine.reg_read(Register::RDI), DST + 0x1000);
    assert_eq!(
        engine.reg_read(Register::RIP),
        CODE,
        "and they are restartable for the same reason"
    );
}

#[test]
fn a_rep_with_a_zero_count_does_not_fault_on_a_pointer_that_would() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    engine.reg_write(Register::RCX, 0);
    engine.reg_write(Register::RSI, GAP);
    engine.reg_write(Register::RDI, GAP);

    engine
        .emu_start(CODE, 0, 0, 1)
        .expect("a count of zero touches nothing, so there is nothing to fault on");

    assert_eq!(engine.reg_read(Register::RCX), 0);
    assert_eq!(engine.reg_read(Register::RSI), GAP, "RSI is untouched");
    assert_eq!(engine.reg_read(Register::RDI), GAP, "RDI is untouched");
    assert_eq!(
        engine.reg_read(Register::RIP),
        CODE + 2,
        "the instruction retired, it merely did nothing"
    );
}

/// What the memory hooks see from inside a REP: one call per element, and the
/// count register holding the iterations still to do at that element.
///
/// The answer to "do hooks fire per iteration?" is **yes** — `on_mem_read` and
/// `on_mem_write` are called from the engine's data path, which a REP walks
/// once per element. That is what makes the per-iteration count observable to
/// a consumer rather than only to a post-mortem, and it is the shape rdex's
/// fault repair needs: a hook that maps the page a `rep movsb` just ran into
/// can read RCX to know how much is left.
#[derive(Default)]
struct CountWatcher {
    at_read: Vec<u64>,
    at_write: Vec<u64>,
}

impl HookManager<OwnedMemory> for CountWatcher {
    fn on_mem_read(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        self.at_read.push(engine.reg_read(Register::RCX));
        Ok(())
    }

    fn on_mem_write(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        _address: u64,
        _data: &[u8],
    ) -> remu64::Result<()> {
        self.at_write.push(engine.reg_read(Register::RCX));
        Ok(())
    }
}

#[test]
fn the_memory_hooks_fire_once_per_iteration_and_see_the_count_come_down() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    engine.reg_write(Register::RCX, 4);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST);
    engine.memory.write(SRC, &[9, 8, 7, 6]).unwrap();

    let mut hooks = CountWatcher::default();
    engine
        .emu_start_with_hooks(CODE, CODE + 2, 0, 1, &mut hooks)
        .unwrap();

    assert_eq!(
        hooks.at_read,
        vec![4, 3, 2, 1],
        "one read hook per element, each seeing the iterations still to do -- including its own"
    );
    assert_eq!(
        hooks.at_write,
        vec![4, 3, 2, 1],
        "and one write hook per element"
    );
    assert_eq!(engine.reg_read(Register::RCX), 0);
}

/// Every access a REP makes, as the hooks see it — including the access that
/// faults.
///
/// This is the pin the controller asked for after the state-of-the-art search:
/// Bochs reaches its `FastRepMOVSB` speed partly by **silencing the
/// per-access instrumentation callback** while a repeat speed-up is running,
/// and remu64 refuses that trade. A hook is how rdex maps a page under a
/// faulting guest, so a REP that skipped the callbacks would be a REP whose
/// faults cannot be repaired. Nothing in the H2-R change touches this path —
/// `string_element` calls the same `read_memory_sized`/`write_memory_sized`
/// per element that the twelve per-width handlers did — and this test is what
/// says so out loud rather than by reading the diff.
#[derive(Default)]
struct AccessLog {
    reads: Vec<(u64, u64)>,
    writes: Vec<(u64, u64)>,
    faults: Vec<(AccessKind, u64, u64)>,
    /// Map the faulting page and let the access retry, instead of declining.
    repair: bool,
}

impl HookManager<OwnedMemory> for AccessLog {
    fn on_mem_read(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        self.reads.push((address, engine.reg_read(Register::RCX)));
        Ok(())
    }

    fn on_mem_write(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        _data: &[u8],
    ) -> remu64::Result<()> {
        self.writes.push((address, engine.reg_read(Register::RCX)));
        Ok(())
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.faults
            .push((kind, address, engine.reg_read(Register::RCX)));
        if self.repair {
            engine
                .memory
                .map(address, 0x1000, Permission::READ | Permission::WRITE)
                .unwrap();
            Ok(FaultOutcome::Handled)
        } else {
            Ok(FaultOutcome::Declined)
        }
    }
}

#[test]
fn the_memory_hooks_fire_for_every_access_of_a_rep_including_the_one_that_faults() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    engine.reg_write(Register::RCX, 6);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST + 0x1000 - 4);
    engine.memory.write(SRC, &[1, 2, 3, 4, 5, 6]).unwrap();

    let mut hooks = AccessLog::default();
    engine
        .emu_start_with_hooks(CODE, CODE + 2, 0, 1, &mut hooks)
        .expect_err("the fifth byte has nowhere to go");

    // The addresses, which are the half that must be identical to the
    // behaviour before H2-R: five reads, because the fifth element's load
    // succeeds before its store faults, and five write *attempts*, because
    // `on_mem_write` fires before the store is tried.
    assert_eq!(
        hooks.reads.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
        vec![SRC, SRC + 1, SRC + 2, SRC + 3, SRC + 4],
        "one read hook per element, up to and including the element that faulted"
    );
    assert_eq!(
        hooks.writes.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
        vec![
            DST + 0x1000 - 4,
            DST + 0x1000 - 3,
            DST + 0x1000 - 2,
            DST + 0x1000 - 1,
            DST + 0x1000
        ],
        "one write hook per element, the last one for the store that then faulted"
    );
    assert_eq!(
        hooks.faults,
        vec![(AccessKind::Write, DST + 0x1000, 2)],
        "the fault hook fires once, naming the byte and finding the count already at the iterations still to do"
    );
    // And the count the hooks saw coming down, which is the H2-R half.
    assert_eq!(
        hooks.reads.iter().map(|(_, rcx)| *rcx).collect::<Vec<_>>(),
        vec![6, 5, 4, 3, 2]
    );
}

#[test]
fn a_fault_hook_that_maps_the_page_lets_the_rep_finish_from_where_it_stopped() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    engine.reg_write(Register::RCX, 6);
    engine.reg_write(Register::RSI, SRC);
    engine.reg_write(Register::RDI, DST + 0x1000 - 4);
    engine.memory.write(SRC, &[1, 2, 3, 4, 5, 6]).unwrap();

    let mut hooks = AccessLog {
        repair: true,
        ..AccessLog::default()
    };
    engine
        .emu_start_with_hooks(CODE, CODE + 2, 0, 1, &mut hooks)
        .expect("the hook mapped the page the copy ran into");

    assert_eq!(hooks.faults.len(), 1, "one fault, repaired once");
    // What the hooks saw across the repair, which is the half the assertions
    // below cannot see (review finding F8): a retried access must not re-fire
    // the callbacks for the elements that already landed, and must not skip
    // the one it repaired.
    assert_eq!(
        hooks.reads.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
        vec![SRC, SRC + 1, SRC + 2, SRC + 3, SRC + 4, SRC + 5],
        "one read hook per element, none repeated by the retry"
    );
    assert_eq!(
        hooks.writes.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
        vec![
            DST + 0x1000 - 4,
            DST + 0x1000 - 3,
            DST + 0x1000 - 2,
            DST + 0x1000 - 1,
            DST + 0x1000,
            DST + 0x1000 + 1
        ],
        "one write hook per element -- the repaired element is offered once, not twice"
    );
    assert_eq!(
        hooks.reads.iter().map(|(_, rcx)| *rcx).collect::<Vec<_>>(),
        vec![6, 5, 4, 3, 2, 1],
        "and the count came down once per element across the repair"
    );
    let mut tail = [0u8; 4];
    engine.memory.read(DST + 0x1000 - 4, &mut tail).unwrap();
    assert_eq!(&tail, &[1, 2, 3, 4]);
    let mut spilled = [0u8; 2];
    engine.memory.read(DST + 0x1000, &mut spilled).unwrap();
    assert_eq!(
        &spilled,
        &[5, 6],
        "the two elements after the fault landed in the page the hook mapped"
    );
    assert_eq!(engine.reg_read(Register::RCX), 0, "the REP ran to the end");
    assert_eq!(engine.reg_read(Register::RSI), SRC + 6);
    assert_eq!(engine.reg_read(Register::RDI), DST + 0x1000 + 2);
    assert_eq!(
        engine.reg_read(Register::RIP),
        CODE + 2,
        "an instruction that finished leaves RIP past itself"
    );
}

// ---------------------------------------------------------------------------
// Fix round 1: the two divergences the 112-row matrix could not express, and
// the address size the host oracle cannot reach at all.
// ---------------------------------------------------------------------------

/// A store split by the boundary commits **neither** half.
///
/// The matrix's original geometry put the faulting element wholly inside the
/// guard page, so this shape — half the element in memory the store may touch,
/// half not — was never asked. The host answers it: `rep movsw`/`rep stosw`
/// with an element straddling a `PAGE_NOACCESS` boundary leaves the bytes
/// below that boundary exactly as they were. The engine's side of that is
/// `MemoryTrait::write`, which now checks the whole extent before committing
/// any of it; this is the REP-level pin, and `mem_fault_test.rs` has the
/// plain-`mov` one.
#[test]
fn a_rep_stosw_whose_element_straddles_the_boundary_leaves_the_low_half_alone() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0x66, 0xF3, 0xAB]).unwrap(); // rep stosw
    engine.reg_write(Register::RCX, 6);
    engine.reg_write(Register::RAX, 0xBEEF);
    // One byte below the end of the page: the first word lands, the second is
    // split by the boundary.
    engine.reg_write(Register::RDI, DST + 0x1000 - 3);
    engine.memory.write(DST + 0x1000 - 3, &[0xEC; 3]).unwrap();

    let error = engine
        .emu_start(CODE, 0, 0, 1)
        .expect_err("the second word has nowhere to finish");
    assert!(
        matches!(error, EmulatorError::UnmappedMemory { address, size, .. }
            if address == DST + 0x1000 && size == 1),
        "the stop names the byte past the boundary and how much of the element was left, got {error:?}"
    );

    let mut got = [0u8; 3];
    engine.memory.read(DST + 0x1000 - 3, &mut got).unwrap();
    assert_eq!(
        got,
        [0xEF, 0xBE, 0xEC],
        "the first word landed; the split one commits neither of its bytes"
    );
    assert_eq!(engine.reg_read(Register::RCX), 5, "one element completed");
    assert_eq!(engine.reg_read(Register::RDI), DST + 0x1000 - 1);
    assert_eq!(engine.reg_read(Register::RIP), CODE);
}

/// A faulting `REPE SCAS` leaves the flags the instruction **started** with,
/// not the last completed comparison's.
///
/// The SDM promises that an interrupted REP is restartable through (E)CX,
/// (E)SI and (E)DI and says nothing about the status flags — which is
/// consistent, because a restart re-does every remaining comparison and needs
/// no flag to resume. This host answers what the manual leaves open, measured
/// through the differential fault net: the context carries the entry flags
/// while RCX in the same context proves the earlier iterations completed. The
/// engine follows the host.
#[test]
fn a_faulting_repe_scasb_leaves_the_flags_it_started_with() {
    let mut engine = engine(EngineMode::Mode64);
    // stc ; repe scasb — CF is the entry flag that must survive, and no
    // comparison this instruction makes would set it.
    engine.memory.write(CODE, &[0xF9, 0xF3, 0xAE]).unwrap();
    engine.reg_write(Register::RCX, 6);
    engine.reg_write(Register::RAX, 0x5A);
    engine.reg_write(Register::RDI, DST + 0x1000 - 4);
    engine.memory.write(DST + 0x1000 - 4, &[0x5A; 4]).unwrap();

    engine
        .emu_start(CODE, 0, 0, 2)
        .expect_err("the fifth byte is past the end of the page");

    let flags = engine.flags_read();
    assert!(
        flags.contains(Flags::CF),
        "the CF the STC set is the entry state this REP must be restartable from, got {flags:?}"
    );
    assert!(
        !flags.contains(Flags::ZF),
        "the four equal comparisons that completed set ZF, and the fault must not leave it set: the host leaves the entry flags, got {flags:?}"
    );
    assert_eq!(engine.reg_read(Register::RCX), 2, "four iterations did run");
    assert_eq!(engine.reg_read(Register::RDI), DST + 0x1000);
    assert_eq!(engine.reg_read(Register::RIP), CODE + 1);
}

/// A 16-bit address size, which no host oracle in this repository can
/// arbitrate — and which nothing pinned until now.
///
/// `0x67` in 32-bit mode selects CX/SI/DI (SDM Vol. 2, "REP/REPE/REPNE": the
/// count is CX, ECX or RCX according to the address-size attribute, and the
/// pointers follow it). The effective address is then the 16-bit offset
/// zero-extended, so the buffer would have to live below 64 K — an address
/// range Windows does not hand out, which is why `differential/veh.rs`'s
/// matrix stops at address size 32 and says so. **This test is engine-only**:
/// the SDM is its authority, not silicon.
///
/// What it pins is the width-2 branch of `string_write_sized`: CX comes down
/// and SI/DI advance *within their low 16 bits*, with the 48 bits above them
/// preserved rather than zeroed — the opposite of what the width-4 branch
/// does, and the one merge width no REP fault case had reached.
#[test]
fn a_faulting_rep_movsb_at_16_bit_address_size_keeps_the_halves_above_cx_si_di() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x2000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    // Nothing at 0x3000.
    engine.memory.write(CODE, &[0x67, 0xF3, 0xA4]).unwrap(); // addr16 rep movsb

    engine.reg_write(Register::RCX, 0xAAAA_BBBB_CCCC_0006);
    engine.reg_write(Register::RSI, 0x1111_2222_3333_2000);
    engine.reg_write(Register::RDI, 0x4444_5555_6666_2FFC);
    engine.memory.write(0x2000, &[1, 2, 3, 4, 5, 6]).unwrap();

    let error = engine
        .emu_start(CODE, 0, 0, 1)
        .expect_err("the fifth byte is past the end of the mapped page");
    assert!(
        matches!(error, EmulatorError::UnmappedMemory { address, .. } if address == 0x3000),
        "the stop names the byte past the page, got {error:?}"
    );

    assert_eq!(
        engine.reg_read(Register::RCX),
        0xAAAA_BBBB_CCCC_0002,
        "CX holds the iterations still to do and the 48 bits above it are untouched"
    );
    assert_eq!(
        engine.reg_read(Register::RSI),
        0x1111_2222_3333_2004,
        "SI advanced by the four elements that copied, inside its own width"
    );
    assert_eq!(
        engine.reg_read(Register::RDI),
        0x4444_5555_6666_3000,
        "DI names the element that faulted, inside its own width"
    );
    assert_eq!(engine.reg_read(Register::RIP), CODE);

    let mut got = [0u8; 4];
    engine.memory.read(0x2FFC, &mut got).unwrap();
    assert_eq!(&got, &[1, 2, 3, 4], "the four iterations that ran stand");
}

/// The same claim at the moment the previous test cannot reach: a `REP` at
/// 16-bit address size that faults on its **first** element, or that has no
/// element to run at all.
///
/// At address size 32 the hardware has already written the count and (for
/// `MOVS`/`STOS`) the pointers back before the first access, zero-extending
/// them — re-review finding I-1, measured against the host in
/// `tests/differential/veh.rs`. At 16-bit address size the same write-back is
/// **invisible**, because a 16-bit write preserves the 48 bits above it: the
/// value written is the value that was there. That is not a coincidence to
/// leave unstated, it is the reason `string_rep_entry_writeback` can skip
/// every width but four without changing an answer, and the width no host in
/// this repository can arbitrate — Windows hands out no address below 64 K
/// and there is no Mode16 excursion, so the SDM's "a 16-bit operation leaves
/// the upper bits alone" is the authority here, as it is for the test above.
#[test]
fn a_first_iteration_fault_at_16_bit_address_size_changes_no_register_at_all() {
    for (count, what) in [
        (
            0xAAAA_BBBB_CCCC_0006u64,
            "a count of six, faulting on element one",
        ),
        (
            0xAAAA_BBBB_CCCC_0000u64,
            "a count of zero, running no element",
        ),
    ] {
        let mut engine = Engine::new(EngineMode::Mode32);
        engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        engine
            .memory
            .map(0x2000, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        // Nothing at 0x3000.
        engine.memory.write(CODE, &[0x67, 0xF3, 0xA4]).unwrap(); // addr16 rep movsb

        let si = 0x1111_2222_3333_2000u64;
        // DI is aimed straight at the unmapped page, so the very first store
        // faults; with a count of zero it is never read at all.
        let di = 0x4444_5555_6666_3000u64;
        engine.reg_write(Register::RCX, count);
        engine.reg_write(Register::RSI, si);
        engine.reg_write(Register::RDI, di);

        let ran = engine.emu_start(CODE, 0, 0, 1);
        if count & 0xFFFF == 0 {
            ran.unwrap_or_else(|e| panic!("{what}: a zero count must not fault: {e}"));
        } else {
            let error = ran.expect_err("the first store is past the end of the mapped page");
            assert!(
                matches!(error, EmulatorError::UnmappedMemory { address, .. } if address == 0x3000),
                "{what}: the stop names the byte the first element wanted, got {error:?}"
            );
        }

        assert_eq!(
            engine.reg_read(Register::RCX),
            count,
            "{what}: no iteration completed, and a 16-bit write-back of CX over CX leaves the 48 bits above it exactly as they were"
        );
        assert_eq!(
            engine.reg_read(Register::RSI),
            si,
            "{what}: SI likewise, halves included"
        );
        assert_eq!(engine.reg_read(Register::RDI), di, "{what}: and DI");
    }
}

/// A selected replay policy belongs to the engine, not to the build host.
/// A refusal before the first byte and one after a committed byte have
/// different restart states. Resuming must consume only the remaining bytes.
#[test]
fn deferred_rep_addr32_writeback_tracks_actual_progress() {
    use remu64::RepEntryWriteback::{AfterFirstElement, Eager};
    let h = 0xdead_beef_0000_0000;
    for first in [true, false] {
        let e = engine(EngineMode::Mode64);
        assert_eq!(e.rep_entry_writeback(), Eager);
        let mut e = e.with_rep_entry_writeback(AfterFirstElement);
        assert_eq!(e.rep_entry_writeback(), AfterFirstElement);
        e.memory.write(CODE, &[0x67, 0xf3, 0xa4]).unwrap();
        e.memory.write(SRC, &[0x41, 0x42]).unwrap();
        let edge = DST + 4096;
        let start = if first { edge } else { edge - 1 };
        e.reg_write(Register::RSI, h | SRC);
        e.reg_write(Register::RDI, h | start);
        e.reg_write(Register::RCX, h | 2);
        let err = e.emu_start(CODE, CODE + 3, 0, 1).unwrap_err();
        assert!(matches!(err, EmulatorError::UnmappedMemory { address, .. } if address == edge));
        assert_eq!(e.reg_read(Register::RIP), CODE);
        assert_eq!(e.reg_read(Register::RCX), if first { h | 2 } else { 1 });
        assert_eq!(
            e.reg_read(Register::RSI),
            if first { h | SRC } else { SRC + 1 }
        );
        assert_eq!(
            e.reg_read(Register::RDI),
            if first { h | edge } else { edge }
        );
        if !first {
            assert_eq!(e.memory.read_u8(start).unwrap(), 0x41);
            e.memory.write(start, &[0xc3]).unwrap(); // mark the committed byte
        }
        e.memory
            .map(edge, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
        e.emu_start(e.reg_read(Register::RIP), CODE + 3, 0, 1)
            .unwrap();
        assert_eq!(e.reg_read(Register::RCX), 0);
        assert_eq!(e.reg_read(Register::RSI), SRC + 2);
        assert_eq!(e.reg_read(Register::RDI), start + 2);
        assert_eq!(
            e.memory.read_u8(start).unwrap(),
            if first { 0x41 } else { 0xc3 }
        );
        assert_eq!(e.memory.read_u8(start + 1).unwrap(), 0x42);
    }
}

#[test]
fn deferred_rep_entry_only_changes_long_mode_addr32() {
    use remu64::RepEntryWriteback::{AfterFirstElement, Eager};
    let h = 0xdead_beef_0000_0000;
    for policy in [AfterFirstElement, Eager] {
        for mode in [EngineMode::Mode32, EngineMode::Mode64] {
            for (opcode, prefix) in [
                (0xa4, 0xf3),
                (0xaa, 0xf3),
                (0xac, 0xf3),
                (0xa6, 0xf2),
                (0xae, 0xf3),
            ] {
                let mut e = engine(mode).with_rep_entry_writeback(policy);
                let bytes: &[u8] = if mode == EngineMode::Mode64 {
                    &[0x67, prefix, opcode]
                } else {
                    &[prefix, opcode]
                };
                e.memory.write(CODE, bytes).unwrap();
                e.reg_write(Register::RCX, h);
                e.reg_write(Register::RSI, h | SRC);
                e.reg_write(Register::RDI, h | DST);
                e.emu_start(CODE, CODE + bytes.len() as u64, 0, 1).unwrap();
                let defer = mode == EngineMode::Mode64 && policy == AfterFirstElement;
                assert_eq!(e.reg_read(Register::RCX), if defer { h } else { 0 });
                assert_eq!(
                    e.reg_read(Register::RSI),
                    if !defer && opcode == 0xa4 {
                        SRC
                    } else {
                        h | SRC
                    }
                );
                assert_eq!(
                    e.reg_read(Register::RDI),
                    if !defer && matches!(opcode, 0xa4 | 0xaa) {
                        DST
                    } else {
                        h | DST
                    }
                );
            }
        }
    }
}

#[test]
fn cloned_cow_engine_keeps_rep_policy_independently() {
    use remu64::{
        CowMemory,
        RepEntryWriteback::{AfterFirstElement, Eager},
    };
    let base = std::sync::Arc::new(OwnedMemory::<4096>::new());
    let source = Engine::new_memory(EngineMode::Mode64, CowMemory::new(base))
        .with_rep_entry_writeback(AfterFirstElement);
    let branch = source.clone();
    assert_eq!(branch.rep_entry_writeback(), AfterFirstElement);
    let branch = branch.with_rep_entry_writeback(Eager);
    assert_eq!(branch.rep_entry_writeback(), Eager);
    assert_eq!(source.rep_entry_writeback(), AfterFirstElement);
}
