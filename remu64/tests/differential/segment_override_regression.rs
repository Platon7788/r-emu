//! Place beside `main.rs` in the differential target and add
//! `mod segment_override_regression;`. Never modify the host's FS or GS.

#[cfg(not(target_env = "msvc"))]
use super::mode32::host_supports_mode32;
#[cfg(not(target_env = "msvc"))]
use super::oracle::Mode32Oracle;
use super::oracle::{NativeOracle, STACK_HI, STACK_LO};
use super::state::{
    DF, RAX_INDEX, RCX_INDEX, RDI_INDEX, RFLAGS_BASE, RSI_INDEX, RSP_INDEX, STATE_FLAGS, X86State,
};
use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};

const CODE: u64 = 0x1_0000;
const PAGE: usize = 0x1000;
const GS: u8 = 0x65;
const FS: u8 = 0x64;
const SELF_OFFSET: u64 = 0x30;
const FAKE_GS: u64 = 0x1_0000_0000;
const FAKE_FS: u64 = 0x40_0000;
const DIRTY: u64 = 0xCAFE_BABE_0000_0000;
const RDX_INDEX: usize = 2;

fn native_gs_self() -> u64 {
    let result: u64;
    // SAFETY: on Windows x64 GS:[0x30] is the current thread's mapped
    // NT_TIB.Self. This is a read, not a change to host segment state.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x30]", out(reg) result,
            options(nostack, readonly, preserves_flags)
        );
    }
    assert_ne!(result, 0, "the Windows TEB self pointer is required");
    result
}

fn subject(segment: u8, addr32: bool, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![segment];
    if addr32 {
        bytes.push(0x67);
    }
    bytes.extend_from_slice(body);
    bytes
}

fn engine(mode: EngineMode, bytes: &[u8]) -> Engine<OwnedMemory> {
    let mut engine: Engine<OwnedMemory> = Engine::new(mode);
    engine.memory.map(CODE, PAGE, Permission::ALL).unwrap();
    engine.memory.write(CODE, bytes).unwrap();
    engine
}

fn map_page(engine: &mut Engine<OwnedMemory>, base: u64) {
    engine.memory.map(base, PAGE, Permission::ALL).unwrap();
}

fn native_model(bytes: &[u8], self_bytes: &[u8; 8]) -> Engine<OwnedMemory> {
    let mut engine = engine(EngineMode::Mode64, bytes);
    for base in [0, FAKE_GS] {
        map_page(&mut engine, base);
    }
    engine.set_gs_base(FAKE_GS);
    let decoy = self_bytes.map(|byte| !byte);
    engine.memory.write(SELF_OFFSET, &decoy).unwrap();
    engine
        .memory
        .write(FAKE_GS + SELF_OFFSET, self_bytes)
        .unwrap();
    engine
}

#[test]
fn lea_is_an_offset_but_mov_uses_gs_in_both_long_mode_address_sizes() {
    let teb = native_gs_self();
    let mut oracle = NativeOracle::new();
    let stack = vec![0; STACK_HI - STACK_LO];
    for addr32 in [false, true] {
        // LEA RAX,[RSI+8] then MOV RDX,[RSI+8], with identical prefixes.
        // The MOV control goes red if the fix drops GS from all operands.
        let mut bytes = subject(GS, addr32, &[0x48, 0x8d, 0x46, 8]);
        bytes.extend(subject(GS, addr32, &[0x48, 0x8b, 0x56, 8]));
        oracle.compile(&bytes, false).unwrap();
        let mut input = X86State::zeroed();
        input.gpr[RSP_INDEX] = oracle.stack_pointer();
        input.gpr[RSI_INDEX] = (SELF_OFFSET - 8) | if addr32 { DIRTY } else { 0 };
        let (host, _) = oracle.run(&input, &stack);
        assert!(
            oracle.last_fault().is_none(),
            "host addr32={addr32}: {:?}",
            oracle.last_fault()
        );
        assert_eq!(host.gpr[RAX_INDEX], SELF_OFFSET);
        assert_eq!(host.gpr[RDX_INDEX], teb);

        let mut emu = native_model(&bytes, &teb.to_le_bytes());
        emu.reg_write(Register::RSI, input.gpr[RSI_INDEX]);
        emu.emu_start(CODE, CODE + bytes.len() as u64, 0, 2)
            .unwrap();
        assert_eq!(
            emu.reg_read(Register::RDX),
            host.gpr[RDX_INDEX],
            "MOV addr32={addr32}"
        );
        assert_eq!(
            emu.reg_read(Register::RAX),
            host.gpr[RAX_INDEX],
            "LEA addr32={addr32}"
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum StringOp {
    Movs,
    Lods,
    Cmps,
}

fn compare_gs_string(op: StringOp) {
    const IN_STACK: usize = 0x100;
    let self_bytes = native_gs_self().to_le_bytes();
    let mut oracle = NativeOracle::new();
    for addr32 in [false, true] {
        for backward in [false, true] {
            let case = format!("{op:?}, addr32={addr32}, backward={backward}");
            let body: &[u8] = match op {
                StringOp::Movs => &[0xf3, 0xa4], // REP MOVSB
                StringOp::Lods => &[0xac],       // LODSB
                StringOp::Cmps => &[0xf3, 0xa6], // REPE CMPSB
            };
            let bytes = subject(GS, addr32, body);
            oracle.compile(&bytes, false).unwrap();
            let mut stack = vec![0x5a; STACK_HI - STACK_LO];
            if matches!(op, StringOp::Cmps) {
                // The native source matches the first comparison in either
                // direction, then differs; the unbased decoy differs at once.
                stack[IN_STACK..IN_STACK + 3].copy_from_slice(&self_bytes[..3]);
                stack[IN_STACK + 1] ^= 0xff;
            }
            let dirty = if addr32 { DIRTY } else { 0 };
            let start = if backward { 2 } else { 0 };
            let data = oracle.data_base();
            let stack_at = data + STACK_LO as u64;
            let mut input = X86State::zeroed();
            input.gpr[RAX_INDEX] = 0x1122_3344_5566_7788;
            input.gpr[RSP_INDEX] = oracle.stack_pointer();
            input.gpr[RSI_INDEX] = (SELF_OFFSET + start) | dirty;
            input.gpr[RDI_INDEX] = (stack_at + IN_STACK as u64 + start) | dirty;
            input.gpr[RCX_INDEX] = 3 | dirty;
            input.rflags = RFLAGS_BASE | if backward { DF } else { 0 };
            let (host, host_stack) = oracle.run(&input, &stack);
            assert!(
                oracle.last_fault().is_none(),
                "{case}: {:?}",
                oracle.last_fault()
            );
            match op {
                StringOp::Movs => assert_eq!(&host_stack[IN_STACK..IN_STACK + 3], &self_bytes[..3]),
                StringOp::Lods => assert_eq!(host.gpr[RAX_INDEX] as u8, self_bytes[start as usize]),
                StringOp::Cmps => assert_eq!(host.gpr[RCX_INDEX], 1, "two comparisons must run"),
            }

            let mut emu = native_model(&bytes, &self_bytes);
            map_page(&mut emu, data);
            emu.memory.write(stack_at, &stack).unwrap();
            let compared = [
                (Register::RAX, RAX_INDEX),
                (Register::RSI, RSI_INDEX),
                (Register::RDI, RDI_INDEX),
                (Register::RCX, RCX_INDEX),
            ];
            for (reg, idx) in compared {
                emu.reg_write(reg, input.gpr[idx]);
            }
            emu.reg_write(Register::RFLAGS, input.rflags);
            emu.emu_start(CODE, CODE + bytes.len() as u64, 0, 1)
                .unwrap();
            for (reg, idx) in compared {
                assert_eq!(emu.reg_read(reg), host.gpr[idx], "{case}: {reg:?}");
            }
            assert_eq!(
                emu.flags_read().bits() & STATE_FLAGS,
                host.rflags & STATE_FLAGS,
                "{case}"
            );
            let mut dest = [0; 3];
            emu.memory
                .read(stack_at + IN_STACK as u64, &mut dest)
                .unwrap();
            assert_eq!(&dest, &host_stack[IN_STACK..IN_STACK + 3], "{case}");
        }
    }
}

#[test]
fn movs_applies_gs_only_to_the_source() {
    compare_gs_string(StringOp::Movs);
}

#[test]
fn lods_applies_gs_to_the_source() {
    compare_gs_string(StringOp::Lods);
}

#[test]
fn cmps_applies_gs_only_to_the_source() {
    compare_gs_string(StringOp::Cmps);
}

#[test]
fn mode32_lea_ignores_fs_with_both_address_sizes() {
    #[cfg(target_env = "msvc")]
    let mut fixed = crate::veh::FixedWorker::scalar32();
    #[cfg(not(target_env = "msvc"))]
    let (mut oracle, stack) = {
        if !host_supports_mode32() {
            return;
        }
        (Mode32Oracle::new(), vec![0; STACK_HI - STACK_LO])
    };
    const ESI: u64 = 0x1234_fffc;
    for addr16 in [false, true] {
        // r/m=6 means ESI at address size 32; r/m=4 means SI at 16.
        let modrm = if addr16 { 0x44 } else { 0x46 };
        let bytes = subject(FS, addr16, &[0x8d, modrm, 8]);
        #[cfg(target_env = "msvc")]
        let result = {
            let (fault, value) = fixed.scalar(&bytes, [0, 0, ESI, 0], RFLAGS_BASE);
            assert!(fault.is_none());
            value
        };
        #[cfg(not(target_env = "msvc"))]
        let result = {
            oracle.compile(&bytes).unwrap();
            let mut input = X86State::zeroed();
            input.gpr[RSP_INDEX] = oracle.stack_pointer();
            input.gpr[RSI_INDEX] = ESI;
            let (host, _) = oracle.run(&input, &stack);
            assert!(
                oracle.last_fault().is_none(),
                "addr16={addr16}: {:?}",
                oracle.last_fault()
            );
            host.gpr[RAX_INDEX]
        };
        assert_eq!(result, if addr16 { 4 } else { 0x1235_0004 });
        let mut emu = engine(EngineMode::Mode32, &bytes);
        emu.set_fs_base(FAKE_FS);
        emu.reg_write(Register::RSI, ESI);
        emu.emu_start(CODE, CODE + bytes.len() as u64, 0, 1)
            .unwrap();
        assert_eq!(emu.reg_read(Register::RAX), result, "addr16={addr16}");
    }
    #[cfg(target_env = "msvc")]
    {
        fixed.finish(2);
        eprintln!("PE32 FsLea: 2 original effective addresses compared");
    }
}

#[test]
fn mode32_fs_source_wraps_si_without_wrapping_the_segment_base() {
    // This is a synthetic Mode32 structure, not host FS in a far excursion.
    let bytes = subject(FS, true, &[0xf3, 0xa4]);
    let mut emu = engine(EngineMode::Mode32, &bytes);
    emu.set_fs_base(FAKE_FS);
    for base in [0, 0xf000, FAKE_FS, FAKE_FS + 0xf000] {
        map_page(&mut emu, base);
    }
    emu.memory.write(0xffff, &[0x11]).unwrap();
    emu.memory.write(0, &[0x22]).unwrap();
    emu.memory.write(FAKE_FS + 0xffff, &[0xa1]).unwrap();
    emu.memory.write(FAKE_FS, &[0xb2]).unwrap();
    emu.reg_write(Register::RSI, 0x1234_ffff);
    emu.reg_write(Register::RDI, 0x5678_0800);
    emu.reg_write(Register::RCX, 0x9abc_0002);
    emu.emu_start(CODE, CODE + bytes.len() as u64, 0, 1)
        .unwrap();
    assert_eq!(emu.reg_read(Register::RSI), 0x1234_0001);
    assert_eq!(emu.reg_read(Register::RDI), 0x5678_0802);
    assert_eq!(emu.reg_read(Register::RCX), 0x9abc_0000);
    let mut dest = [0; 2];
    emu.memory.read(0x800, &mut dest).unwrap();
    assert_eq!(dest, [0xa1, 0xb2]);
}
