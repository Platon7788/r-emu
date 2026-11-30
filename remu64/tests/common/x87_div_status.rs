//! The masked x87 divide-by-zero flag, read by the instruction after the divide.
//! A returned infinity is insufficient: infinity / zero does not set ZE, while
//! finite nonzero / zero does. Check the memory source before it is widened.
use super::{CODE, DATA};
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _};

#[repr(C, align(16))]
struct Frame {
    saved: [u8; 512],
    st: u64,
    mem: u64,
    result: u64,
    status: u16,
}
const _: () = {
    assert!(std::mem::offset_of!(Frame, st) == 512);
    assert!(std::mem::offset_of!(Frame, mem) == 520);
    assert!(std::mem::offset_of!(Frame, result) == 528);
    assert!(std::mem::offset_of!(Frame, status) == 536);
};

// The only input to native execution is data. The compiler assembles exactly
// eight static operations, all with exceptions masked. Restore the caller's
// complete legacy FP/SIMD state before the asm block returns.
fn silicon(op: u8, reverse: bool, st: u64, mem: u64) -> (u64, u16) {
    let mut f = Frame {
        saved: [0; 512],
        st,
        mem,
        result: 0,
        status: 0,
    };
    #[cfg(target_arch = "x86_64")]
    macro_rules! save {
        () => {
            "fxsave64 [{p}]"
        };
    }
    #[cfg(target_arch = "x86")]
    macro_rules! save {
        () => {
            "fxsave [{p}]"
        };
    }
    #[cfg(target_arch = "x86_64")]
    macro_rules! restore {
        () => {
            "fxrstor64 [{p}]"
        };
    }
    #[cfg(target_arch = "x86")]
    macro_rules! restore {
        () => {
            "fxrstor [{p}]"
        };
    }
    macro_rules! observe {($subject:literal) => {{
        // SAFETY: aligned, initialized save area and fixed in-bounds offsets;
        // no callbacks or unwinding while the private FPU environment is live.
        unsafe { core::arch::asm!(save!(), "fninit", "fld qword ptr [{p}+512]", "fnclex",
            $subject,"fnstsw word ptr [{p}+536]", "fstp qword ptr [{p}+528]",restore!(),
            p=in(reg) &mut f, options(nostack,preserves_flags)); }
    }}}
    match (op, reverse) {
        (0xd8, false) => observe!("fdiv dword ptr [{p}+520]"),
        (0xd8, true) => observe!("fdivr dword ptr [{p}+520]"),
        (0xdc, false) => observe!("fdiv qword ptr [{p}+520]"),
        (0xdc, true) => observe!("fdivr qword ptr [{p}+520]"),
        (0xde, false) => observe!("fidiv word ptr [{p}+520]"),
        (0xde, true) => observe!("fidivr word ptr [{p}+520]"),
        (0xda, false) => observe!("fidiv dword ptr [{p}+520]"),
        (0xda, true) => observe!("fidivr dword ptr [{p}+520]"),
        _ => unreachable!(),
    }
    (f.result, f.status & 7) // IE, DE and ZE only. PE/OE/UE are not claimed.
}

#[test]
fn masked_division_matches_hardware_result_and_sticky_flags() {
    use std::collections::BTreeSet;
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    e.memory.map(CODE, 4096, Permission::ALL).unwrap();
    e.memory
        .map(DATA, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut mismatches = 0;
    let mut first = None;
    let mut rows = 0;
    let mut reached = BTreeSet::new();
    let inputs = [
        0,
        1u64 << 63,
        1f64.to_bits(),
        (-2.0f64).to_bits(),
        f64::INFINITY.to_bits(),
        f64::NAN.to_bits(),
        1u64,
    ];
    for op in [0xd8, 0xdc, 0xde, 0xda] {
        let mem: &[u64] = match op {
            0xd8 => &[
                0,
                0x8000_0000,
                0x3f80_0000,
                0xbf80_0000,
                0x7f80_0000,
                0x7fc0_1234,
                1,
            ],
            0xdc => &[
                0,
                1 << 63,
                1f64.to_bits(),
                (-1.0f64).to_bits(),
                f64::INFINITY.to_bits(),
                0x7ff8_0000_0000_1234,
                1,
            ],
            _ => &[0, 1, u64::MAX],
        };
        for rev in [false, true] {
            let mut code = vec![
                0xdb,
                0xe3,
                0xdd,
                0x00,
                0xdb,
                0xe2,
                op,
                if rev { 0x39 } else { 0x31 },
                0xdf,
                0xe0,
                0xdd,
                0x1a,
            ];
            // FNOP must preserve ZE through another instruction; FNCLEX must clear it.
            code.extend([0xd9, 0xd0, 0xdf, 0xe0, 0xdb, 0xe2, 0xdf, 0xe0]);
            e.memory.write_code(CODE, &code).unwrap();
            for &a in &inputs {
                for &b in mem {
                    // Keep zero on either side and test ordinary/subnormal divisors of +1.
                    let zero_mem = match op {
                        0xd8 => (b as u32) << 1 == 0,
                        0xdc => b << 1 == 0,
                        _ => b == 0,
                    };
                    if a & !(1 << 63) != 0 && !zero_mem && a != 1f64.to_bits() {
                        continue;
                    }
                    let native = silicon(op, rev, a, b);
                    reached.insert((op, rev, native.1 & 4 != 0));
                    e.memory.write(DATA, &a.to_le_bytes()).unwrap();
                    e.memory.write(DATA + 8, &b.to_le_bytes()).unwrap();
                    for (reg, addr) in [
                        (Register::EAX, DATA),
                        (Register::ECX, DATA + 8),
                        (Register::EDX, DATA + 16),
                    ] {
                        e.reg_write(reg, addr);
                    }
                    e.emu_start(CODE, CODE + 12, 0, 6).unwrap();
                    let mut raw = [0; 8];
                    e.memory.read(DATA + 16, &mut raw).unwrap();
                    let guest = (
                        u64::from_le_bytes(raw),
                        e.reg_read(Register::EAX) as u16 & 7,
                    );
                    if native != guest {
                        mismatches += 1;
                        first.get_or_insert((op, rev, a, b, native, guest));
                    }
                    e.emu_start(CODE + 12, CODE + 16, 0, 2).unwrap();
                    assert_eq!(
                        e.reg_read(Register::EAX) & 4,
                        u64::from(guest.1 & 4),
                        "ZE did not stick"
                    );
                    e.emu_start(CODE + 16, CODE + 20, 0, 2).unwrap();
                    assert_eq!(e.reg_read(Register::EAX) & 7, 0, "FNCLEX did not clear");
                    rows += 1;
                }
            }
        }
    }
    assert_eq!(
        reached.len(),
        16,
        "check set and clear for each direction and source"
    );
    assert_eq!(
        mismatches, 0,
        "{mismatches}/{rows} wrong hardware comparisons; first (opcode, reverse, ST0, memory, native, guest)={first:x?}"
    );
    eprintln!("x87 memory divide: {rows} hardware comparisons, 8 forms");
}
