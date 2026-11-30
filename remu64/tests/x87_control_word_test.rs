//! Guest control-word loads are hardware operations; the raw CPU-context
//! interface is a lossless interchange format and is deliberately separate.
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};

const PC: u64 = 0x1000;
const DATA: u64 = 0x6000;
fn engine(mode: EngineMode) -> Engine<OwnedMemory> {
    let mut e: Engine<OwnedMemory> = Engine::new(mode);
    e.memory.map(PC, 0x1000, Permission::ALL).unwrap();
    e.memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    e.reg_write(Register::RSI, DATA);
    e
}
#[test]
fn guest_loads_canonicalize_but_cpu_context_round_trips_raw_bits() {
    // FLDCW, 28/14-byte FLDENV, 108/94-byte FRSTOR, FXRSTOR and XRSTOR.
    let pairs: &[(&str, &[u8], &[u8])] = &[
        ("fldcw", &[], &[0xd9, 0x2e]),
        ("fldenv28", &[0xd9, 0x36], &[0xd9, 0x26]),
        ("fldenv14", &[0x66, 0xd9, 0x36], &[0x66, 0xd9, 0x26]),
        ("frstor108", &[0xdd, 0x36], &[0xdd, 0x26]),
        ("frstor94", &[0x66, 0xdd, 0x36], &[0x66, 0xdd, 0x26]),
        ("fxrstor", &[0x0f, 0xae, 0x06], &[0x0f, 0xae, 0x0e]),
        ("xrstor", &[0x0f, 0xae, 0x26], &[0x0f, 0xae, 0x2e]),
    ];
    let mut failures = Vec::new();
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut paths = pairs.to_vec();
        if mode == EngineMode::Mode64 {
            paths.extend([
                (
                    "fxrstor64",
                    &[0x48, 0x0f, 0xae, 0x06][..],
                    &[0x48, 0x0f, 0xae, 0x0e][..],
                ),
                (
                    "xrstor64",
                    &[0x48, 0x0f, 0xae, 0x26][..],
                    &[0x48, 0x0f, 0xae, 0x2e][..],
                ),
            ]);
        }
        for (name, save, load) in paths {
            let mut e = engine(mode);
            e.reg_write(Register::RAX, 1);
            e.reg_write(Register::RDX, 0);
            let mut setup = vec![0xdb, 0xe3, 0xd9, 0xe8]; // FNINIT; FLD1: non-init x87 component
            setup.extend(save);
            e.memory.write(PC, &setup).unwrap();
            e.emu_start(PC, PC + setup.len() as u64, 0, 0).unwrap();
            let entry = PC + 64;
            let mut code = load.to_vec();
            code.extend([0xd9, 0xbe, 0x00, 0x03, 0, 0]); // FNSTCW [RSI + 0x300]
            e.memory.write(entry, &code).unwrap();
            let mut wrong = 0;
            for raw in 0..=u16::MAX {
                e.memory.write(DATA, &raw.to_le_bytes()).unwrap();
                e.emu_start(entry, entry + code.len() as u64, 0, 0).unwrap();
                let mut out = [0; 2];
                e.memory.read(DATA + 0x300, &mut out).unwrap();
                let want = (raw & 0x1f3f) | 0x0040;
                if u16::from_le_bytes(out) != want || e.cpu.fpu.control_word != want {
                    wrong += 1;
                }
            }
            if wrong != 0 {
                failures.push((mode, name, wrong));
            }
        }
        let mut e = engine(mode);
        for raw in [0x0000u16, 0x80, 0x137f, 0xe080, 0xffff] {
            e.cpu.fpu.control_word = raw;
            let saved = e.context_save();
            e.cpu.fpu.control_word = 0x37f;
            e.context_restore(&saved);
            assert_eq!(
                e.cpu.fpu.control_word, raw,
                "raw context was silently rewritten"
            );
        }
    }
    assert!(failures.is_empty(), "guest CW mismatches: {failures:?}");
}

#[test]
fn restored_summary_tracks_unmasked_flags_and_fnstenv_saves_before_masking() {
    // All values are finite architectural state images; no waiting operation
    // follows the point at which the CPU may have a pending exception.
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for (setup, load, off, separate_cw) in [
            (
                &[0xd9, 0x36][..],
                &[0xd9, 0x26, 0xd9, 0xae, 0x80, 3, 0, 0][..],
                4,
                true,
            ),
            (&[0xd9, 0x36], &[0xd9, 0x26], 4, false),
            (&[0x66, 0xd9, 0x36], &[0x66, 0xd9, 0x26], 2, false),
            (&[0xdd, 0x36], &[0xdd, 0x26], 4, false),
            (&[0x66, 0xdd, 0x36], &[0x66, 0xdd, 0x26], 2, false),
            (&[0x0f, 0xae, 0x06], &[0x0f, 0xae, 0x0e], 2, false),
            (&[0x0f, 0xae, 0x26], &[0x0f, 0xae, 0x2e], 2, false),
        ] {
            let mut e = engine(mode);
            e.reg_write(Register::RAX, 1);
            let mut code = vec![0xdb, 0xe3, 0xd9, 0xe8]; // FNINIT; FLD1
            code.extend(setup);
            e.memory.write(PC, &code).unwrap();
            e.emu_start(PC, PC + code.len() as u64, 0, 0).unwrap();
            let at = PC + 64;
            let mut code = vec![0xdb, 0xe3]; // independent row, including live pending state
            code.extend(load);
            // FNSTSW AX; FNSTENV [ESI+0x300]; FNSTSW [ESI+0x340]
            code.extend([
                0xdf, 0xe0, 0xd9, 0xb6, 0, 3, 0, 0, 0xdd, 0xbe, 0x40, 3, 0, 0,
            ]);
            e.memory.write(at, &code).unwrap();
            for mask in 0..64u16 {
                for flags in 0..64u16 {
                    for extra in 0..8u16 {
                        let raw = 0xffc0 | mask;
                        let sw = 0x7d00
                            | flags
                            | ((extra & 1) << 6)
                            | ((extra & 2) << 6)
                            | ((extra & 4) << 13);
                        e.memory
                            .write(
                                DATA,
                                &(if separate_cw { 0x037f } else { raw }).to_le_bytes(),
                            )
                            .unwrap();
                        e.memory.write(DATA + off, &sw.to_le_bytes()).unwrap();
                        if separate_cw {
                            e.memory.write(DATA + 0x380, &raw.to_le_bytes()).unwrap();
                        }
                        e.reg_write(Register::RAX, 1);
                        e.emu_start(at, at + code.len() as u64, 0, 0).unwrap();
                        let get = |addr| {
                            let mut v = [0; 2];
                            e.memory.read(addr, &mut v).unwrap();
                            u16::from_le_bytes(v)
                        };
                        let clear = sw & !0x8080;
                        let before = clear | if flags & !mask != 0 { 0x8080 } else { 0 };
                        assert_eq!(
                            [
                                get(DATA + 0x300),
                                e.reg_read(Register::RAX) as u16,
                                get(DATA + 0x304),
                                get(DATA + 0x340),
                                e.cpu.fpu.control_word
                            ],
                            [0x1f40 | mask, before, before, clear, 0x1f7f],
                            "{mode:?} load={load:x?} mask={mask:x} sw={sw:x}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn pending_invalid_stops_waiting_x87_but_permits_inspection_and_reset() {
    // Match the native PE32 SEH witness. Seed via a real FLDENV, not by
    // directly setting derived status bits on the public CPU object.
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for masked in [false, true] {
            for (name, op, waits) in [
                ("fwait", &[0x9b][..], true),
                ("fld1", &[0xd9, 0xe8], true),
                ("fldcw", &[0xd9, 0x2e], true),
                ("fnstcw", &[0xd9, 0x3e], false),
                ("fnstenv", &[0xd9, 0x36], false),
                ("fninit", &[0xdb, 0xe3], false),
                ("fnclex", &[0xdb, 0xe2], false),
                ("fnop", &[0xd9, 0xd0], true),
                ("fldenv", &[0xd9, 0x26], true),
                ("fnstsw", &[0xdd, 0x3e], false),
                ("fstpnce", &[0xd9, 0xd8], true),
                ("ffreep", &[0xdf, 0xc0], true),
                ("fneni", &[0xdb, 0xe0], false),
                ("fndisi", &[0xdb, 0xe1], false),
                ("fnsetpm", &[0xdb, 0xe4], false),
                ("frstor", &[0xdd, 0x26], true),
                ("fnsave", &[0xdd, 0x36], false),
                ("fstcw", &[0x9b, 0xd9, 0x3e], true),
            ] {
                let mut e = engine(mode);
                let mut image = [0u8; 108];
                let cw: u16 = if masked { 0x37f } else { 0x37e };
                image[..2].copy_from_slice(&cw.to_le_bytes());
                image[4] = 1;
                image[8..10].copy_from_slice(&0xfffcu16.to_le_bytes());
                image[12..16].copy_from_slice(&0x76543210u32.to_le_bytes());
                e.memory.write(DATA, &image).unwrap();
                e.memory.write(PC, &[0xd9, 0x26]).unwrap();
                e.emu_start(PC, PC + 2, 0, 0).unwrap();
                let at = PC + 64;
                e.memory.write(at, op).unwrap();
                let result = e.emu_start(at, at + op.len() as u64, 0, 0);
                if waits && !masked {
                    assert!(
                        matches!(result,Err(remu64::EmulatorError::FaultsInUserMode(ref why)) if why.contains("#MF")),
                        "{mode:?} {name}: {result:?}"
                    );
                    assert_eq!(e.reg_read(Register::RIP), at);
                    assert_eq!(e.cpu.fpu.last_instruction_pointer, 0x76543210);
                    assert_eq!(e.cpu.fpu.control_word, cw);
                    assert_eq!(e.cpu.fpu.status_word, 0x8081);
                    assert_eq!(e.cpu.fpu.top, 0);
                    let mut after = [0; 108];
                    e.memory.read(DATA, &mut after).unwrap();
                    assert_eq!(after, image);
                    // Clear the pending exception without waiting; retry the same instruction.
                    e.memory.write(PC + 8, &[0xdb, 0xe2]).unwrap();
                    e.emu_start(PC + 8, PC + 10, 0, 0).unwrap();
                    e.emu_start(at, at + op.len() as u64, 0, 0).unwrap();
                } else {
                    result.unwrap();
                }
            }
        }
    }
}
