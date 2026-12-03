//! Public Mode32 ARPL memory semantics against the fixed native PE32 capture.
use remu64::memory::MemoryTrait as _;
use remu64::{AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};
const PC: u64 = 0x1000;
const DATA: u64 = 0x6000;
const RW: Permission = Permission::READ.union(Permission::WRITE);
const MASK: u64 = 0x8d5;

#[test]
fn conditional_word_store_matches_win32_access_and_flags() {
    let capture = include_str!("fixtures/arpl32/native.txt");
    let mut rows = capture.lines();
    let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    engine
        .memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.map(DATA, 8192, RW).unwrap();
    let mut errors = [0usize; 4];
    let mut first = None;
    for prefix in 0..2 {
        let bytes: &[u8] = if prefix == 0 {
            &[0x63, 2]
        } else {
            &[0x66, 0x63, 2]
        };
        engine.memory.write_code(PC, bytes).unwrap();
        for (k, offset) in [64u64, 4094, 4095, 4096].into_iter().enumerate() {
            for page in 0..2 {
                for (perm, prot) in [RW, Permission::READ, Permission::NONE]
                    .into_iter()
                    .enumerate()
                {
                    for dst in 0..4 {
                        for src in 0..4 {
                            for seed in 0..2 {
                                let line = rows.next().unwrap();
                                let f: Vec<_> = line.split_ascii_whitespace().collect();
                                assert_eq!(f.len(), 13);
                                assert_eq!(
                                    f[..7]
                                        .iter()
                                        .map(|s| s.parse::<usize>().unwrap())
                                        .collect::<Vec<_>>(),
                                    [prefix, k, page, perm, dst, src, seed]
                                );
                                let hex = |i: usize| u64::from_str_radix(f[i], 16).unwrap();
                                let fault = hex(7) != 0;
                                let addr = DATA + offset;
                                let pg = DATA + (page * 4096) as u64;
                                let dest = 0x5a5a_c000 | dst as u32;
                                let source = 0xabab_fff0 | src as u64;
                                engine.memory.write(addr, &dest.to_le_bytes()).unwrap();
                                engine.memory.protect(pg, 4096, prot).unwrap();
                                engine.reg_write(Register::EDX, addr);
                                engine.reg_write(Register::EAX, source);
                                engine.reg_write(Register::RFLAGS, 0x202 | hex(10));
                                let res = engine.emu_start(PC, PC + bytes.len() as u64, 0, 1);
                                let outcome = match &res {
                                    Ok(()) => !fault,
                                    Err(EmulatorError::PermissionDenied {
                                        address,
                                        size,
                                        kind,
                                    }) => {
                                        fault
                                            && *address == DATA + f[9].parse::<u64>().unwrap()
                                            && *size as u64 == addr + 2 - *address
                                            && *kind
                                                == if f[8] == "1" {
                                                    AccessKind::Write
                                                } else {
                                                    AccessKind::Read
                                                }
                                    }
                                    Err(_) => false,
                                };
                                let flags = engine.reg_read(Register::RFLAGS) & MASK;
                                let ip = engine.reg_read(Register::RIP);
                                engine.memory.protect(pg, 4096, RW).unwrap();
                                let value = engine.memory.read_u32(addr).unwrap();
                                let wrong = [
                                    !outcome,
                                    flags != hex(11),
                                    u64::from(value) != hex(12),
                                    // A refused access leaves RIP on the instruction.
                                    ip != if fault { PC } else { PC + bytes.len() as u64 },
                                ];
                                for (counter, bit) in errors.iter_mut().zip(wrong) {
                                    *counter += usize::from(bit);
                                }
                                if wrong.contains(&true) {
                                    first.get_or_insert_with(||format!("{line}: {res:?}, flags={flags:x}, value={value:x}, ip={ip:x}"));
                                }
                                assert_eq!(engine.reg_read(Register::EAX), source);
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(rows.next().is_none());
    assert_eq!(errors, [0; 4], "access/flags/bytes/IP: {first:?}");
}

// The protection callback can repair one page and let the instruction finish,
// decline, or stop. None may observe ZF from an uncommitted selector.
#[test]
fn callbacks_see_entry_flags_before_the_conditional_word_store() {
    use remu64::{FaultOutcome, HookManager};
    struct Observer {
        action: FaultOutcome,
        views: Vec<(u64, u64, usize)>,
    }
    impl HookManager<OwnedMemory> for Observer {
        fn on_mem_write(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            addr: u64,
            data: &[u8],
        ) -> remu64::Result<()> {
            self.views
                .push((e.reg_read(Register::RFLAGS) & MASK, addr, data.len()));
            Ok(())
        }
        fn on_prot_fault(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            kind: AccessKind,
            addr: u64,
            n: usize,
        ) -> remu64::Result<FaultOutcome> {
            assert_eq!(kind, AccessKind::Write);
            self.views
                .push((e.reg_read(Register::RFLAGS) & MASK, addr, n));
            if self.action == FaultOutcome::Handled {
                e.memory.protect(DATA + 4096, 4096, RW)?;
                e.reg_write(Register::RFLAGS, e.reg_read(Register::RFLAGS) | 1);
            }
            Ok(self.action)
        }
    }
    for action in [
        FaultOutcome::Handled,
        FaultOutcome::Declined,
        FaultOutcome::Stop,
    ] {
        let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
        e.memory
            .map(PC, 4096, Permission::READ | Permission::EXEC)
            .unwrap();
        e.memory.write_code(PC, &[0x63, 0x02]).unwrap();
        e.memory.map(DATA, 8192, RW).unwrap();
        let addr = DATA + 4095;
        e.memory.write(addr, &[0x20, 0xc0]).unwrap();
        e.memory
            .protect(DATA + 4096, 4096, Permission::READ)
            .unwrap();
        e.reg_write(Register::EDX, addr);
        e.reg_write(Register::EAX, 3);
        e.reg_write(Register::RFLAGS, 0x202);
        let mut hooks = Observer {
            action,
            views: vec![],
        };
        let result = e.emu_start_with_hooks(PC, PC + 2, 0, 1, &mut hooks);
        assert_eq!(hooks.views, [(0, addr, 2), (0, addr + 1, 1)]);
        assert_eq!(result.is_err(), action == FaultOutcome::Declined);
        let repaired = action == FaultOutcome::Handled;
        assert_eq!(
            e.memory.read_u16(addr).unwrap(),
            if repaired { 0xc023 } else { 0xc020 }
        );
        assert_eq!(
            e.reg_read(Register::RFLAGS) & MASK,
            if repaired { 0x41 } else { 0 }
        );
        // Declined or stopped, RIP is on the instruction, so resuming there
        // after the repair runs the store.
        let ip = e.reg_read(Register::RIP);
        assert_eq!(ip, if repaired { PC + 2 } else { PC });
        if !repaired {
            e.memory.protect(DATA + 4096, 4096, RW).unwrap();
            e.emu_start(ip, PC + 2, 0, 1).unwrap();
            assert_eq!(e.memory.read_u16(addr).unwrap(), 0xc023);
            assert_eq!(e.reg_read(Register::RFLAGS) & MASK, 0x40);
        }
    }
}
