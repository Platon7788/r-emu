//! MOVBE operates only on the selected integer width. All addresses here are
//! deliberately unaligned ordinary buffers, with a witness byte on either side.
use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

fn transfer(mode: EngineMode, n: usize, store: bool, alias: bool) {
    const IP: u64 = 0x1000;
    const ADDR: u64 = 0x2031;
    let mut cpu = Engine::new(mode);
    cpu.memory.map(IP, 0x2000, Permission::ALL).unwrap();
    let mut code = Vec::new();
    let mode16 = mode == EngineMode::Mode16;
    if (mode16 && n == 4) || (!mode16 && n == 2) {
        code.push(0x66);
    } else if n == 8 {
        code.push(0x48);
    }
    // [BX] has r/m=7 in a 16-bit address; [EBX]/[RBX] both have r/m=3.
    code.extend([
        0x0f,
        0x38,
        if store { 0xf1 } else { 0xf0 },
        (if alias { 3 << 3 } else { 0 }) | if mode16 { 7 } else { 3 },
    ]);
    cpu.memory.write_code(IP, &code).unwrap();
    let mut want = [0xd1, 0x81, 0x72, 0x63, 0x54, 0x45, 0x36, 0x27, 0x18, 0xb2];
    cpu.memory.write(ADDR - 1, &want).unwrap();
    let seed = if mode == EngineMode::Mode64 {
        0x1122_3344_5566_7788
    } else {
        0x5566_7788
    };
    cpu.reg_write(Register::RAX, seed);
    cpu.reg_write(Register::RBX, ADDR);
    let reg = if alias { Register::RBX } else { Register::RAX };
    let mut expected = cpu.reg_read(reg);
    if store {
        want[1..=n].copy_from_slice(&expected.to_be_bytes()[8 - n..]);
    } else {
        let loaded = want[1..=n]
            .iter()
            .fold(0u64, |acc, b| acc << 8 | u64::from(*b));
        expected = if n == 2 {
            expected & !0xffff | loaded
        } else {
            loaded
        };
    }

    let flags = Flags::CF | Flags::DF | Flags::OF;
    cpu.cpu.rflags = flags;
    let end = IP + code.len() as u64;
    cpu.emu_start(IP, end, 0, 1).unwrap();
    let mut seen = [0; 10];
    cpu.memory.read(ADDR - 1, &mut seen).unwrap();
    let case = (mode, n, store, alias);
    assert_eq!(seen, want, "memory {case:?}");
    assert_eq!(cpu.reg_read(reg), expected, "operand register {case:?}");
    if alias {
        assert_eq!(cpu.reg_read(Register::RAX), seed, "other register {case:?}");
    } else {
        assert_eq!(cpu.reg_read(Register::RBX), ADDR, "base register {case:?}");
    }
    assert_eq!(cpu.reg_read(Register::RIP), end, "next IP {case:?}");
    assert_eq!(cpu.cpu.rflags.bits(), flags.bits(), "flags {case:?}");
}

#[test]
fn big_endian_loads_and_stores_include_the_base_register_as_operand() {
    for mode in [EngineMode::Mode16, EngineMode::Mode32, EngineMode::Mode64] {
        for n in [2, 4, 8] {
            if n == 8 && mode != EngineMode::Mode64 {
                continue;
            }
            for store in [false, true] {
                for alias in [false, true] {
                    transfer(mode, n, store, alias);
                }
            }
        }
    }
}

/// Model a caller repairing only the page named by the error. A failed
/// transfer must not retire, change the destination, or commit a store prefix.
#[test]
fn split_movbe_faults_and_resumes_at_the_original_instruction() {
    let mut cases = 0;
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for width in [2usize, 4, 8] {
            if width == 8 && mode != EngineMode::Mode64 {
                continue;
            }
            for left in 1..width {
                for store in [false, true] {
                    for protected in [false, true] {
                        split_transfer(mode, width, left, store, protected);
                        cases += 1;
                    }
                }
            }
        }
    }
    assert_eq!(cases, 60);
}

fn split_transfer(mode: EngineMode, width: usize, left: usize, store: bool, protected: bool) {
    use remu64::{AccessKind, EmulatorError, HookAction, HookManager, OwnedMemory, RunStop};

    #[derive(Default)]
    struct Attempt(Vec<u64>);
    impl HookManager<OwnedMemory> for Attempt {
        fn on_code(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            ip: u64,
            _: usize,
        ) -> remu64::Result<HookAction> {
            self.0.push(ip);
            Ok(HookAction::Continue)
        }
    }
    const IP: u64 = 0x1000;
    const BOUNDARY: u64 = 0x4000;
    const SEED: u64 = 0xfedc_ba98_7654_3210;
    const RW: Permission = Permission::READ.union(Permission::WRITE);
    let label = (mode, width, left, store, protected);
    let mut e = Engine::new(mode);
    // LEA increments EDX without touching flags. Replaying from the
    // block start would execute it twice, an observable client error.
    let mut code = vec![0x8d, 0x52, 1];
    let movbe_ip = IP + code.len() as u64;
    match width {
        2 => code.push(0x66),
        8 => code.push(0x48),
        _ => {}
    }
    code.extend([0x0f, 0x38, if store { 0xf1 } else { 0xf0 }, 3]);
    let end = IP + code.len() as u64;
    let addr = BOUNDARY - left as u64;
    let right = width - left;
    let mut want = [0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf1, 0x12, 0x23, 0x34];
    let before = want;
    e.memory
        .map(IP, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory.write_code(IP, &code).unwrap();
    e.memory.map(BOUNDARY - 4096, 4096, RW).unwrap();
    e.memory.write(addr - 1, &before[..left + 1]).unwrap();
    if protected {
        e.memory.map(BOUNDARY, 4096, RW).unwrap();
        e.memory
            .write(BOUNDARY, &before[left + 1..width + 2])
            .unwrap();
        let denied = if store {
            Permission::READ
        } else {
            Permission::EXEC
        };
        e.memory.protect(BOUNDARY, 4096, denied).unwrap();
    }
    let seed = if mode == EngineMode::Mode64 {
        SEED
    } else {
        SEED & 0xffff_ffff
    };
    e.reg_write(Register::RAX, seed);
    e.reg_write(Register::RBX, addr);
    e.cpu.rflags = Flags::CF | Flags::DF | Flags::OF;
    let flags = e.flags_read().bits();
    e.reg_write(Register::RDX, 0x10);
    let mut trace = Attempt::default();
    let err = e
        .emu_start_with_reason(IP, end, 0, 2, &mut trace)
        .unwrap_err();
    let (fault, size, kind) = match err {
        EmulatorError::PermissionDenied {
            address,
            size,
            kind,
        } if protected => (address, size, kind),
        EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        } if !protected => (address, size, kind),
        other => panic!("{label:?}: {other:?}"),
    };
    assert_eq!((fault, size), (BOUNDARY, right), "{label:?}");
    assert_eq!(
        kind,
        if store {
            AccessKind::Write
        } else {
            AccessKind::Read
        }
    );
    assert_eq!(trace.0, [IP, movbe_ip], "{label:?}: faulting instruction");
    // On scalar data faults the raw RIP can already be at 'end'.
    // Restart from the decoded instruction, not the block or data address.
    let restart = *trace.0.last().unwrap();
    assert_eq!(e.reg_read(Register::RDX), 0x11, "{label:?}");
    assert_eq!(e.reg_read(Register::RAX), seed, "{label:?}");
    assert_eq!(e.reg_read(Register::RBX), addr, "{label:?}");
    assert_eq!(e.flags_read().bits(), flags, "{label:?}");
    if protected {
        e.memory.protect(fault, 4096, RW).unwrap();
    } else {
        e.memory.map(fault, 4096, RW).unwrap();
        e.memory.write(fault, &before[left + 1..width + 2]).unwrap();
    }
    let mut seen = [0; 10];
    e.memory.read(addr - 1, &mut seen[..width + 2]).unwrap();
    assert_eq!(
        &seen[..width + 2],
        &before[..width + 2],
        "{label:?}: failed transfer changed memory"
    );
    assert_eq!(
        e.emu_start_with_reason(restart, end, 0, 1, &mut trace)
            .unwrap(),
        RunStop::Until
    );
    assert_eq!(trace.0, [IP, movbe_ip, movbe_ip], "{label:?}");
    assert_eq!(
        e.reg_read(Register::RDX),
        0x11,
        "{label:?}: duplicate prefix"
    );
    let expected = if store {
        want[1..=width].copy_from_slice(&seed.to_be_bytes()[8 - width..]);
        seed
    } else {
        let loaded = before[1..=width]
            .iter()
            .fold(0u64, |v, &b| (v << 8) | u64::from(b));
        if width == 2 {
            (seed & !0xffff) | loaded
        } else {
            loaded
        }
    };
    e.memory.read(addr - 1, &mut seen[..width + 2]).unwrap();
    assert_eq!(&seen[..width + 2], &want[..width + 2], "{label:?}");
    assert_eq!(e.reg_read(Register::RAX), expected, "{label:?}");
    assert_eq!(e.reg_read(Register::RBX), addr, "{label:?}");
    assert_eq!(e.flags_read().bits(), flags, "{label:?}");
    assert_eq!(e.reg_read(Register::RIP), end, "{label:?}");
}

/// A separate hardware witness for MOVBE on Windows. The OS starts a normal
/// i686 process; only the four literal instructions below run on the host.
/// The CPU, the byte model, and Remu64 all see the same operand bytes.
/// Run `cargo test --target i686-pc-windows-msvc -p remu64 --test movbe_test`
/// with `REMU64_REQUIRE_MOVBE=1` to refuse an unsupported CPU. This does not
/// exercise the mixed-mode differential harness or stand in for its verdict.
#[cfg(all(windows, target_arch = "x86"))]
#[test]
fn win32_movbe_matches_silicon_and_byte_model() {
    if !std::arch::is_x86_feature_detected!("movbe") {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_MOVBE").as_deref(),
            Ok("1"),
            "this run requires hardware MOVBE"
        );
        eprintln!("native MOVBE unavailable; no hardware result");
        return;
    }

    const FLAGS: u32 = 0x8d5; // CF, PF, AF, ZF, SF, OF: defined by CMP
    const IP: u64 = 0x1000;
    const DATA: u64 = IP + 4096;
    let mut e = Engine::new(EngineMode::Mode32);
    e.memory
        .map(IP, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(DATA, 4096, Permission::READ | Permission::WRITE)
        .unwrap();

    // All native memory operands point into a live local array. We take
    // snapshots of the actual arithmetic flags, not just a promise that
    // the compiler's inline assembler believes they're preserved.
    let mut flags_set = 0;
    let mut flags_clear = 0;
    let mut checked = 0;
    for (form, opcode) in [
        &[0x66, 0x0f, 0x38, 0xf0, 0x02][..],
        &[0x66, 0x0f, 0x38, 0xf1, 0x02],
        &[0x0f, 0x38, 0xf0, 0x02],
        &[0x0f, 0x38, 0xf1, 0x02],
    ]
    .into_iter()
    .enumerate()
    {
        let width = if form < 2 { 2 } else { 4 };
        let store = form % 2 == 1;
        e.memory.write_code(IP, opcode).unwrap();
        let mut rng = 0x6d2b_79f5u32;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            rng
        };
        for draw in 0..256 {
            let reg = match draw {
                0 => 0,
                1 => u32::MAX,
                2 => 0x8000_0000,
                _ => next(),
            };
            let cmp = if draw % 4 == 0 { reg } else { next() };
            let mut bytes = [0u8; 24];
            for chunk in bytes.as_chunks_mut::<4>().0 {
                chunk.copy_from_slice(&next().to_le_bytes());
            }
            let off = 1 + draw % 8;
            let mut expected = bytes;
            let want_reg = if store {
                expected[off..off + width].copy_from_slice(&reg.to_be_bytes()[4 - width..]);
                reg
            } else {
                let mut a = reg.to_be_bytes();
                a[4 - width..].copy_from_slice(&bytes[off..off + width]);
                u32::from_be_bytes(a)
            };
            e.memory.write(DATA, &bytes).unwrap();
            let ptr = bytes[off..].as_mut_ptr();
            let mut native = reg;
            let (before, after): (u32, u32);
            macro_rules! observe {
                ($op:literal) => {{
                    // SAFETY: CPUID checked above; EDX names four in-bounds
                    // bytes. Push/pop pairs are balanced. Flags and memory are
                    // NOT declared preserved, and no pointer escapes this asm.
                    unsafe {
                        std::arch::asm!(
                            "cmp ecx, eax", "pushfd", "pop {before:e}",
                            $op, "pushfd", "pop {after:e}",
                            in("edx") ptr, in("ecx") cmp, inout("eax") native,
                            before = out(reg) before, after = lateout(reg) after,
                        );
                    }
                }};
            }
            match form {
                0 => observe!("movbe ax, word ptr [edx]"),
                1 => observe!("movbe word ptr [edx], ax"),
                2 => observe!("movbe eax, dword ptr [edx]"),
                _ => observe!("movbe dword ptr [edx], eax"),
            }
            assert_eq!(
                (native, bytes),
                (want_reg, expected),
                "native form={form} draw={draw}"
            );
            assert_eq!(
                (before ^ after) & FLAGS,
                0,
                "native flags form={form} draw={draw}"
            );
            flags_set |= before & FLAGS;
            flags_clear |= !before & FLAGS;
            e.reg_write(Register::EAX, reg.into());
            e.reg_write(Register::EDX, DATA + off as u64);
            e.reg_write(Register::RFLAGS, u64::from((before & FLAGS) | 2));
            let end = IP + opcode.len() as u64;
            e.emu_start(IP, end, 0, 1).unwrap();
            let mut actual = [0; 24];
            e.memory.read(DATA, &mut actual).unwrap();
            assert_eq!(
                (e.reg_read(Register::EAX), actual),
                (u64::from(native), bytes),
                "guest form={form} draw={draw}"
            );
            assert_eq!(e.reg_read(Register::EDX), DATA + off as u64);
            assert_eq!(e.reg_read(Register::RIP), end);
            assert_eq!(e.reg_read(Register::RFLAGS) as u32 & FLAGS, after & FLAGS);
            checked += 1;
        }
    }
    assert_eq!((flags_set, flags_clear, checked), (FLAGS, FLAGS, 1024));
}
