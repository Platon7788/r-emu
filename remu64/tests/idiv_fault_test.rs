//! IDIV divide-error boundaries, with an unsigned-magnitude arithmetic witness.
use remu64::{
    EmulatorError, Engine, EngineMode, Flags, Permission, Register,
    memory::{MemoryTrait as _, OwnedMemory},
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x2000;
const POISON: u64 = 0xA5B6_C7D8_E9FA_1234;
const GPRS: [Register; 8] = [
    Register::RAX,
    Register::RDX,
    Register::RCX,
    Register::RBX,
    Register::RSI,
    Register::RDI,
    Register::RSP,
    Register::RBP,
];

fn forms() -> impl Iterator<Item = (EngineMode, u32)> {
    [
        (EngineMode::Mode32, 8),
        (EngineMode::Mode32, 16),
        (EngineMode::Mode32, 32),
        (EngineMode::Mode64, 8),
        (EngineMode::Mode64, 16),
        (EngineMode::Mode64, 32),
        (EngineMode::Mode64, 64),
    ]
    .into_iter()
}

/// Avoid signed division entirely: compare the unsigned quotient magnitude to
/// the destination bound before applying a sign. Even i128::MIN / -1 is defined.
fn witness(dividend: i128, divisor: i128, bits: u32) -> Option<(i128, i128)> {
    if divisor == 0 {
        return None;
    }
    let magnitude = dividend.unsigned_abs() / divisor.unsigned_abs();
    let negative = (dividend < 0) != (divisor < 0);
    let bound = (1u128 << (bits - 1)) - u128::from(!negative);
    if magnitude > bound {
        return None;
    }
    let quotient = if negative {
        -(magnitude as i128)
    } else {
        magnitude as i128
    };
    let remainder = (dividend.unsigned_abs() % divisor.unsigned_abs()) as i128;
    Some((quotient, if dividend < 0 { -remainder } else { remainder }))
}

fn fixture(
    mode: EngineMode,
    bits: u32,
    dividend: i128,
    divisor: i128,
    memory: bool,
) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x2000, Permission::ALL).unwrap();
    engine.memory.write(CODE, &vec![0xA5; 0x2000]).unwrap();
    let mut code = Vec::new();
    if bits == 16 {
        code.push(0x66);
    }
    if bits == 64 {
        code.push(0x48);
    }
    code.extend([
        if bits == 8 { 0xF6 } else { 0xF7 },
        if memory { 0x3B } else { 0xF9 },
    ]);
    engine.memory.write(CODE, &code).unwrap();
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let raw = dividend as u128;
    let (rax, rdx) = if bits == 8 {
        ((POISON & !0xFFFF) | (raw as u64 & 0xFFFF), POISON)
    } else {
        (
            (POISON & !mask) | (raw as u64 & mask),
            (POISON & !mask) | ((raw >> bits) as u64 & mask),
        )
    };
    for reg in GPRS {
        engine.reg_write(reg, POISON);
    }
    engine.reg_write(Register::RAX, rax);
    engine.reg_write(Register::RDX, rdx);
    engine.reg_write(Register::RCX, (POISON & !mask) | (divisor as u64 & mask));
    engine.reg_write(Register::RBX, DATA);
    engine.reg_write(
        Register::RFLAGS,
        (Flags::RESERVED1
            | Flags::CF
            | Flags::PF
            | Flags::AF
            | Flags::ZF
            | Flags::SF
            | Flags::IF
            | Flags::OF)
            .bits(),
    );
    if memory {
        engine
            .memory
            .write(DATA, &divisor.to_le_bytes()[..(bits / 8) as usize])
            .unwrap();
    }
    engine
}

fn check(mode: EngineMode, bits: u32, dividend: i128, divisor: i128, memory: bool) {
    let context =
        format!("{mode:?} IDIV{bits} dividend={dividend} divisor={divisor} memory={memory}");
    let mut engine = fixture(mode, bits, dividend, divisor, memory);
    let registers = GPRS.map(|reg| engine.reg_read(reg));
    let flags = engine.reg_read(Register::RFLAGS);
    let mut bytes = vec![0; 0x2000];
    engine.memory.read(CODE, &mut bytes).unwrap();
    // No RET, host exception handler or catch_unwind can hide an engine panic.
    let result = engine.emu_start(CODE, 0, 0, 1);
    match witness(dividend, divisor, bits) {
        None => {
            assert!(
                matches!(result, Err(EmulatorError::DivisionByZero)),
                "{context}: {result:?}"
            );
            assert_eq!(
                GPRS.map(|reg| engine.reg_read(reg)),
                registers,
                "fault GPRs: {context}"
            );
            assert_eq!(
                engine.reg_read(Register::RFLAGS),
                flags,
                "fault flags: {context}"
            );
        }
        Some((quotient, remainder)) => {
            result.unwrap_or_else(|error| panic!("{context}: {error:?}"));
            let (qreg, rreg) = match bits {
                8 => (Register::AL, Register::AH),
                16 => (Register::AX, Register::DX),
                32 => (Register::EAX, Register::EDX),
                64 => (Register::RAX, Register::RDX),
                _ => unreachable!(),
            };
            let mask = if bits == 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            assert_eq!(
                engine.reg_read(qreg),
                quotient as u64 & mask,
                "quotient: {context}"
            );
            assert_eq!(
                engine.reg_read(rreg),
                remainder as u64 & mask,
                "remainder: {context}"
            );
            let q = quotient as u64 & mask;
            let r = remainder as u64 & mask;
            let expected = match bits {
                8 => [(registers[0] & !0xFFFF) | q | (r << 8), registers[1]],
                16 => [(registers[0] & !mask) | q, (registers[1] & !mask) | r],
                32 | 64 => [q, r],
                _ => unreachable!(),
            };
            assert_eq!(
                [
                    engine.reg_read(Register::RAX),
                    engine.reg_read(Register::RDX)
                ],
                expected,
                "destination upper bits: {context}"
            );
            for (reg, old) in GPRS.into_iter().zip(registers).skip(2) {
                assert_eq!(engine.reg_read(reg), old, "unrelated {reg:?}: {context}");
            }
        }
    }
    let mut after = vec![0; 0x2000];
    engine.memory.read(CODE, &mut after).unwrap();
    assert_eq!(after, bytes, "memory: {context}");
}

#[test]
fn idiv_paired_minimum_by_minus_one_returns_de_without_mutating_data() {
    for (mode, bits) in forms() {
        let paired_minimum = if bits == 64 {
            i128::MIN
        } else {
            -(1i128 << (2 * bits - 1))
        };
        assert!(witness(paired_minimum, -1, bits).is_none());
        for memory in [false, true] {
            check(mode, bits, paired_minimum, -1, memory);
        }
    }
}

#[test]
fn idiv_zero_and_both_quotient_overflow_directions_preserve_data() {
    for (mode, bits) in forms() {
        let minimum = -(1i128 << (bits - 1));
        let maximum = (1i128 << (bits - 1)) - 1;
        for (dividend, divisor) in [(7, 0), (minimum, -1), (maximum + 1, 1), (minimum - 1, 1)] {
            assert!(witness(dividend, divisor, bits).is_none());
            for memory in [false, true] {
                check(mode, bits, dividend, divisor, memory);
            }
        }
    }
}

#[test]
fn idiv_valid_destination_boundaries_and_signed_remainders_match_witness() {
    for (mode, bits) in forms() {
        let minimum = -(1i128 << (bits - 1));
        let maximum = (1i128 << (bits - 1)) - 1;
        for (dividend, divisor) in [
            (minimum, 1),
            (maximum, 1),
            (maximum, -1),
            (0, -1),
            (-7, 3),
            (7, -3),
            (-7, -3),
            (20, 3),
        ] {
            assert!(witness(dividend, divisor, bits).is_some());
            for memory in [false, true] {
                check(mode, bits, dividend, divisor, memory);
            }
        }
    }
}
