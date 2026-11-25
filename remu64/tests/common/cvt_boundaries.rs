use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _};

const IP: u64 = 0x1000;
const MASKED: u32 = 0x1f80;
const IE: u32 = 1;
const PE: u32 = 1 << 5;

fn engine(wide: bool, truncate: bool) -> (Engine<OwnedMemory>, u64) {
    let mut e = Engine::new(EngineMode::Mode64);
    let op = if truncate { 0x2c } else { 0x2d };
    let long = [0xf2, 0x48, 0x0f, op, 0xc1];
    let short = [0xf2, 0x0f, op, 0xc1];
    let code: &[u8] = if wide { &long } else { &short };
    e.memory
        .map(IP, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory.write_code(IP, code).unwrap();
    (e, IP + code.len() as u64)
}

fn convert(e: &mut Engine<OwnedMemory>, end: u64, bits: u64, csr: u32) -> (u64, u32) {
    let src = u128::from(bits) | (0xcafe_babe_u128 << 96);
    e.cpu.mxcsr = csr;
    e.reg_write(Register::RAX, u64::MAX);
    e.xmm_write(Register::XMM1, src);
    e.emu_start(IP, end, 0, 1).unwrap();
    assert_eq!(e.reg_read(Register::RIP), end);
    assert_eq!(e.xmm_read(Register::XMM1), src);
    (e.reg_read(Register::RAX), e.cpu.mxcsr)
}

#[test]
fn exact_minimum_and_indefinite_share_bits_but_not_status() {
    let (mut e, end) = engine(false, false);
    let csr = MASKED | 4; // prior ZE must survive every case
    for (value, raised) in [
        (-2147483648.0_f64, 0),
        (-2147483648.5, PE), // tie to the even minimum, still representable
        ((-2147483648.5_f64).next_down(), IE),
        (2147483647.5, IE),
        (2147483648.0, IE),
    ] {
        assert_eq!(
            convert(&mut e, end, value.to_bits(), csr),
            (0x8000_0000, csr | raised)
        );
    }
}

#[cfg(target_arch = "x86_64")]
fn native(bits: u64, csr: u32, wide: bool, truncate: bool) -> (u64, u32) {
    let mut saved = 0u32;
    let mut after = 0u32;
    let result: u64;
    macro_rules! measure {
        ($op:literal) => {{
            // SAFETY: SSE2 is baseline on x86-64. All exceptions are masked;
            // operands point to live storage and MXCSR is restored in-block.
            unsafe { core::arch::asm!(
                "stmxcsr [{saved}]", "ldmxcsr [{input}]", "movq xmm1,{bits}",
                $op, "stmxcsr [{after}]", "ldmxcsr [{saved}]",
                saved=in(reg) &mut saved, input=in(reg) &csr, after=in(reg) &mut after,
                bits=in(reg) bits, out("xmm1") _, out("rax") result, options(nostack)
            ) }
        }};
    }
    match (wide, truncate) {
        (false, false) => measure!("cvtsd2si eax,xmm1"),
        (true, false) => measure!("cvtsd2si rax,xmm1"),
        (false, true) => measure!("cvttsd2si eax,xmm1"),
        (true, true) => measure!("cvttsd2si rax,xmm1"),
    }
    (result, after)
}

#[cfg(target_arch = "x86_64")]
#[test]
fn scalar_integer_boundaries_match_hardware_result_and_mxcsr() {
    let max_tie = 2147483647.5_f64;
    let min_tie = -2147483648.5_f64;
    let upper = 9223372036854775808.0_f64;
    let inputs = [
        max_tie.next_down(),
        max_tie,
        max_tie.next_up(),
        min_tie.next_down(),
        min_tie,
        min_tie.next_up(),
        upper.next_down(),
        upper,
        upper.next_up(),
        (-upper).next_down(),
        -upper,
        (-upper).next_up(),
        f64::from_bits(1),
        f64::from_bits((1u64 << 63) | 1),
        -0.0,
        f64::INFINITY,
        f64::from_bits(0x7ff0_0000_0000_0001),
    ];
    for wide in [false, true] {
        for truncate in [false, true] {
            let (mut e, end) = engine(wide, truncate);
            for rc in 0..4 {
                for sticky in [0, IE, PE] {
                    for value in inputs {
                        let csr = MASKED | (rc << 13) | sticky;
                        let bits = value.to_bits();
                        assert_eq!(
                            convert(&mut e, end, bits, csr),
                            native(bits, csr, wide, truncate),
                            "bits={bits:016x} csr={csr:04x} wide={wide} truncate={truncate}"
                        );
                    }
                }
            }
        }
    }
}
