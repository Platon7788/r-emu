//! FBSTP on private numeric inputs, including deferred #I/#P. The reference
//! file is from native PE32, not emitted by the emulator or the Rust test.
use remu64::memory::MemoryTrait;
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, F80, FaultOutcome, HookManager, OwnedMemory,
    Permission, Register,
};
const PC: u64 = 0x1000;
const DATA: u64 = 0x6000;
fn engine(mode: EngineMode) -> Engine<OwnedMemory> {
    let mut e: Engine<OwnedMemory> = Engine::new(mode);
    e.memory.map(PC, 4096, Permission::ALL).unwrap();
    e.memory
        .map(DATA, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    e.memory.write(PC, &[0xdf, 0x36, 0x9b]).unwrap(); // FBSTP [ESI]; FWAIT
    e.reg_write(Register::RSI, DATA);
    e
}
#[test]
fn packed_stores_match_native_data_flags_tags_and_wait() {
    let rows = include_str!("fixtures/x87_bcd32/amd-pe32.txt");
    let mut failed = Vec::new();
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e = engine(mode);
        let mut wrong = [0; 3];
        let mut first = [None; 3];
        let mut counts = [0; 3];
        for (i, line) in rows.lines().enumerate() {
            let v: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(v.len(), 9);
            let (rc, profile, index) = (i / 144, (i / 36) % 4, i % 36);
            assert_eq!(
                [0, 1, 2].map(|n: usize| v[n].parse::<usize>().unwrap()),
                [rc, profile, index]
            );
            let h = |n: usize| u16::from_str_radix(v[n], 16).unwrap();
            let val = F80 {
                significand: u64::from_str_radix(v[3], 16).unwrap(),
                sign_exponent: h(4),
            };
            let f = &mut e.cpu.fpu;
            *f = Default::default();
            f.push(val);
            if index == 35 {
                f.tag_word |= 3 << 14;
            }
            f.control_word = (0x037f | ((rc as u16) << 10))
                & match profile {
                    1 => !1,
                    2 => !0x20,
                    _ => 0xffff,
                };
            f.status_word = h(5) & !0x3800;
            e.memory.write(DATA, &[0xa5; 10]).unwrap();
            e.reg_write(Register::RFLAGS, 0xad7);
            let result = e.emu_start(PC, PC + 2, 0, 1);
            let mut out = [0; 10];
            e.memory.read(DATA, &mut out).unwrap();
            let expected: [u8; 10] =
                std::array::from_fn(|j| u8::from_str_radix(&v[8][2 * j..2 * j + 2], 16).unwrap());
            let pending = h(6) & 0x80 != 0;
            let bucket = if !pending {
                0
            } else if h(6) & 1 != 0 {
                1
            } else {
                2
            };
            let f = &e.cpu.fpu;
            let sw = f.status_word_with_top();
            let tags = f.tag_word;
            // Do not constrain C0/C2/C3: they are undefined after FBSTP.
            let ok = result.is_ok()
                && ((sw ^ h(6)) & 0xbaff) == 0
                && tags == h(7)
                && out == expected
                && e.reg_read(Register::RFLAGS) == 0xad7
                && (bucket != 1 || f.read_st(0).to_bytes() == val.to_bytes());
            let wait = e.emu_start(PC + 2, PC + 3, 0, 1);
            let wait_ok = if pending {
                matches!(wait,Err(EmulatorError::FaultsInUserMode(ref why)) if why.contains("#MF"))
                    && e.reg_read(Register::RIP) == PC + 2
            } else {
                wait.is_ok()
            };
            counts[bucket] += 1;
            if !ok || !wait_ok {
                wrong[bucket] += 1;
                first[bucket].get_or_insert(i);
            }
        }
        assert_eq!(counts, [456, 48, 72]);
        if wrong != [0; 3] {
            failed.push((mode, wrong, first));
        }
    }
    assert!(
        failed.is_empty(),
        "BCD divergences [completed, invalid pending, precision pending]: {failed:?}"
    );
}

#[derive(Default)]
struct Repair {
    allow: bool,
    map: bool,
    writes: usize,
    faults: Vec<(AccessKind, u64, usize)>,
}
impl HookManager<OwnedMemory> for Repair {
    fn on_mem_write(
        &mut self,
        _: &mut Engine<OwnedMemory>,
        _: u64,
        _: &[u8],
    ) -> remu64::Result<()> {
        self.writes += 1;
        Ok(())
    }
    fn on_prot_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        k: AccessKind,
        a: u64,
        n: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.faults.push((k, a, n));
        assert!(!self.map);
        if self.allow {
            e.memory
                .protect(a, 4096, Permission::READ | Permission::WRITE)?;
            Ok(FaultOutcome::Handled)
        } else {
            Ok(FaultOutcome::Declined)
        }
    }
    fn on_mem_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        k: AccessKind,
        a: u64,
        n: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.faults.push((k, a, n));
        assert!(self.map);
        if self.allow {
            e.memory
                .map(a, 4096, Permission::READ | Permission::WRITE)?;
            Ok(FaultOutcome::Handled)
        } else {
            Ok(FaultOutcome::Declined)
        }
    }
}
#[test]
fn unmasked_invalid_checks_destination_without_publishing_a_write() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for (opcode, width) in [
            ([0xdf, 0x36], 10),
            ([0xdf, 0x16], 2),
            ([0xdb, 0x16], 4),
            ([0xdf, 0x1e], 2),
            ([0xdb, 0x1e], 4),
            ([0xdf, 0x3e], 8),
            ([0xdf, 0x0e], 2),
            ([0xdb, 0x0e], 4),
            ([0xdd, 0x0e], 8),
        ] {
            for gap in [false, true] {
                let mut e = engine(mode);
                let second = DATA + 4096;
                let dest = second - 1;
                e.memory.write(PC, &opcode).unwrap();
                e.memory.write(dest, &[0xa5; 1]).unwrap();
                if !gap {
                    e.memory.map(second, 4096, Permission::ALL).unwrap();
                    e.memory.write(second, &[0xa5; 9]).unwrap();
                    e.memory.protect(second, 4096, Permission::READ).unwrap();
                }
                e.reg_write(Register::RSI, dest);
                e.cpu.fpu.push(F80::from_f64(1.0e25));
                e.cpu.fpu.control_word &= !1;
                let before = (e.cpu.fpu.status_word_with_top(), e.cpu.fpu.tag_word);
                let mut hooks = Repair {
                    map: gap,
                    ..Default::default()
                };
                let result = e.emu_start_with_hooks(PC, PC + 2, 0, 1, &mut hooks);
                if gap {
                    assert!(
                        matches!(result,Err(EmulatorError::UnmappedMemory{address,size,kind:AccessKind::Write}) if address==second && size==width-1)
                    );
                } else {
                    assert!(
                        matches!(result,Err(EmulatorError::PermissionDenied{address,size,kind:AccessKind::Write}) if address==second && size==width-1)
                    );
                }
                assert_eq!(
                    (e.cpu.fpu.status_word_with_top(), e.cpu.fpu.tag_word),
                    before
                );
                hooks.allow = true;
                e.emu_start_with_hooks(PC, PC + 2, 0, 1, &mut hooks)
                    .unwrap();
                assert_eq!(hooks.faults, [(AccessKind::Write, second, width - 1); 2]);
                assert_eq!(
                    hooks.writes, 0,
                    "no byte store is issued by an invalid unmasked conversion"
                );
                assert_eq!(e.cpu.fpu.status_word_with_top(), before.0 | 0x8081);
                assert_eq!(e.cpu.fpu.tag_word, before.1);
                let mut got = [0; 10];
                e.memory.read(dest, &mut got).unwrap();
                assert_eq!(&got[..1], &[0xa5; 1]);
                assert_eq!(&got[1..], &[if gap { 0 } else { 0xa5 }; 9]);
            }
        }
    }
}

#[test]
fn suppressed_store_needs_writable_mapping_but_no_host_quota_or_read_permission() {
    use remu64::{BudgetResource, CowMemory};
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for readable_base in [false, true] {
            for opcode in [[0xdf, 0x36], [0xdf, 0x3e], [0xdd, 0x0e]] {
                let mut base = OwnedMemory::<4096>::new();
                base.map(PC, 4096, Permission::ALL).unwrap();
                base.write(PC, &[opcode[0], opcode[1], 0xdb, 0xe2]).unwrap();
                base.map(
                    DATA,
                    4096,
                    if readable_base {
                        Permission::READ | Permission::WRITE
                    } else {
                        Permission::WRITE
                    },
                )
                .unwrap();
                let mut e = Engine::new_memory(mode, CowMemory::new(base));
                e.set_host_byte_limit(Some(0)).unwrap();
                e.reg_write(Register::RSI, DATA);
                e.cpu.fpu.push(F80::INFINITY);
                e.cpu.fpu.control_word &= !1;
                e.emu_start(PC, PC + 2, 0, 1).unwrap();
                assert_eq!(e.cpu.fpu.status_word_with_top(), 0xb881);
                assert_eq!(e.memory.host_byte_usage(), Some(0));
                assert_eq!(e.memory.overlay_regions().count(), 0);
                e.emu_start(PC + 2, PC + 4, 0, 1).unwrap(); // FNCLEX, then mask #I
                e.cpu.fpu.control_word |= 1;
                let r = e.emu_start(PC, PC + 2, 0, 1);
                assert!(matches!(
                    r,
                    Err(EmulatorError::BudgetExhausted {
                        resource: BudgetResource::HostMemory,
                        ..
                    })
                ));
                assert_eq!(e.reg_read(Register::RIP), PC);
                assert_eq!(e.cpu.fpu.top, 7);
                assert_eq!(e.memory.host_byte_usage(), Some(0));
                e.set_host_byte_limit(Some(4096)).unwrap();
                let retry = e.emu_start(PC, PC + 2, 0, 1);
                if readable_base {
                    retry.unwrap();
                    assert_eq!(e.cpu.fpu.top, 0);
                    assert_eq!(e.memory.host_byte_usage(), Some(4096));
                } else {
                    // A real write must materialize the base page. Copying its
                    // unreadable bytes is disallowed by materialize_run; a suppressed
                    // write, tested above on the *same* mapping, needs no such copy.
                    assert!(matches!(
                        retry,
                        Err(EmulatorError::PermissionDenied {
                            address: DATA,
                            kind: AccessKind::Write,
                            ..
                        })
                    ));
                    assert_eq!(e.cpu.fpu.top, 7);
                    assert_eq!(e.memory.host_byte_usage(), Some(0));
                }
            }
        }
    }
}
