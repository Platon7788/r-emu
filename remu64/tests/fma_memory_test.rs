//! Public engine regression for the 32-byte memory source of packed VFMADD.
//! Each lane uses exactly representable integers, so the reference needs no
//! host FMA, MXCSR assumptions, or floating-point tolerance.
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const IP: u64 = 0x1000;
const DATA: u64 = 0x3000;

fn bytes(lanes: [i32; 8], double: bool) -> [u8; 32] {
    let mut result = [0; 32];
    if double {
        for (slot, lane) in result.as_chunks_mut::<8>().0.iter_mut().zip(lanes) {
            slot.copy_from_slice(&f64::from(lane).to_le_bytes());
        }
    } else {
        for (slot, lane) in result.as_chunks_mut::<4>().0.iter_mut().zip(lanes) {
            slot.copy_from_slice(&(lane as f32).to_le_bytes());
        }
    }
    result
}

fn halves(bytes: [u8; 32]) -> [u128; 2] {
    [
        u128::from_le_bytes(bytes[..16].try_into().unwrap()),
        u128::from_le_bytes(bytes[16..].try_into().unwrap()),
    ]
}

fn run(order: u16, double: bool, high_delta: i32) -> [u128; 2] {
    let dst = [2, -3, 5, -7, 11, -13, 17, -19];
    let src = [23, 29, -31, 37, 41, -43, 47, 53];
    let mut mem = [59, -61, 67, 71, -73, 79, 83, -89];
    let half = if double { 2 } else { 4 };
    for lane in &mut mem[half..2 * half] {
        *lane += high_delta;
    }

    let expected = std::array::from_fn(|i| match order {
        132 => dst[i] * mem[i] + src[i],
        213 => src[i] * dst[i] + mem[i],
        231 => src[i] * mem[i] + dst[i],
        _ => unreachable!(),
    });
    // vfmadd{132,213,231}{ps,pd} ymm0, ymm1, ymmword ptr [rax].
    let opcode = match order {
        132 => 0x98,
        213 => 0xa8,
        231 => 0xb8,
        _ => unreachable!(),
    };
    let code = [0xc4, 0xe2, if double { 0xf5 } else { 0x75 }, opcode, 0];
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(IP, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    engine
        .memory
        .map(DATA, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write_code(IP, &code).unwrap();

    // Deliberately unaligned, wholly inside one mapped page. Check both the
    // operand and the sentinels, not just the destination register.
    let mut slab = [0x5a; 64];
    slab[3..35].copy_from_slice(&bytes(mem, double));
    engine.memory.write(DATA, &slab).unwrap();
    engine.reg_write(Register::RAX, DATA + 3);
    engine.ymm_write(Register::YMM0, halves(bytes(dst, double)));
    engine.ymm_write(Register::YMM1, halves(bytes(src, double)));
    let end = IP + code.len() as u64;
    engine.emu_start(IP, end, 0, 1).unwrap();

    let result = engine.ymm_read(Register::YMM0);
    assert_eq!(
        result,
        halves(bytes(expected, double)),
        "order={order}, double={double}, delta={high_delta}"
    );
    assert_eq!(engine.reg_read(Register::RIP), end);
    assert_eq!(engine.reg_read(Register::RAX), DATA + 3);
    assert_eq!(engine.ymm_read(Register::YMM1), halves(bytes(src, double)));
    let mut after = [0; 64];
    engine.memory.read(DATA, &mut after).unwrap();
    assert_eq!(after, slab);
    result
}

#[test]
fn m256_changes_only_the_lanes_it_supplies() {
    for double in [false, true] {
        for order in [132, 213, 231] {
            let original = run(order, double, 0);
            let changed = run(order, double, 7);
            assert_eq!(original[0], changed[0]);
            assert_ne!(original[1], changed[1]);
        }
    }
}
