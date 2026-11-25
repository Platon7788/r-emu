use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const IP: u64 = 0x1000;
const Y: [Register; 3] = [Register::YMM0, Register::YMM1, Register::YMM2];
#[derive(Clone, Copy, Debug)]
enum Form {
    Sse,
    Vex128,
    Vex256,
}

#[derive(Clone, Copy, Debug)]
enum Shift {
    Left,
    Right,
    Arithmetic,
}
use Shift::{Arithmetic, Left, Right};

fn reference(value: u128, width: u32, count: u64, op: Shift) -> u128 {
    let mask = (1u128 << width) - 1;
    (0..128 / width).fold(0, |sum, i| {
        let lane = (value >> (i * width)) & mask;
        let shifted = match op {
            Arithmetic => {
                let n = count.min(u64::from(width - 1));
                match width {
                    16 => u128::from(((lane as i16) >> n) as u16),
                    32 => u128::from(((lane as i32) >> n) as u32),
                    _ => unreachable!(),
                }
            }
            _ if count >= u64::from(width) => 0,
            Left => (lane << count) & mask,
            Right => lane >> count,
        };
        sum | (shifted << (i * width))
    })
}

// Register-only encodings. Immediate forms encode the destination in VEX.vvvv;
// register-count forms use it for the data source.
fn instruction(form: Form, width: u32, op: Shift, regs: [u8; 3], imm: Option<u8>) -> Vec<u8> {
    let [dst, src, count] = regs;
    let size = match width {
        16 => 0,
        32 => 1,
        64 => 2,
        _ => unreachable!(),
    };
    let mut code = match form {
        Form::Sse => vec![0x66, 0x0f],
        _ => {
            let v = if imm.is_some() { dst } else { src };
            vec![
                0xc5,
                0x81 | ((!v & 15) << 3) | if matches!(form, Form::Vex256) { 4 } else { 0 },
            ]
        }
    };
    if let Some(n) = imm {
        code.extend([
            0x71 + size,
            0xc0 | (match op {
                Left => 6,
                Right => 2,
                Arithmetic => 4,
            }) << 3
                | src,
            n,
        ]);
    } else {
        code.extend([
            (match op {
                Left => 0xf1,
                Right => 0xd1,
                Arithmetic => 0xe1,
            }) + size,
            0xc0 | (dst << 3) | count,
        ]);
    }
    code
}

fn check(
    form: Form,
    width: u32,
    op: Shift,
    regs: [u8; 3],
    immediate: bool,
    counts: &[u64],
) -> usize {
    let mut code = Vec::new();
    let mut sites = Vec::new();
    for &count in counts {
        let bytes = instruction(
            form,
            width,
            op,
            regs,
            immediate.then(|| u8::try_from(count).unwrap()),
        );
        let start = IP + code.len() as u64;
        code.extend_from_slice(&bytes);
        sites.push((start, IP + code.len() as u64, count));
    }
    assert!(code.len() <= 4096);
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory
        .map(IP, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory.write_code(IP, &code).unwrap();
    let [dst, src, ctr] = regs.map(usize::from);
    let mut n = 0;
    for (start, end, count) in sites {
        for x in [
            u128::MAX,
            0x8001_7ffe_c003_4001_ffff_0000_aaaa_5555,
            0x1234_abcd_ed01_0507_80fe_3609_a67b_0291,
        ] {
            let mut before = [[0x315, 0xdead_beef], [0x1234, 0xabc], [0x89, 0xDEF0]];
            before[src] = [x, x.rotate_left(19) ^ 0x8123_0000_ffff_79ad];
            if !immediate {
                before[ctr][0] =
                    (before[ctr][0] & (!u128::from(u64::MAX))) | u128::from(count) | (1u128 << 127);
            }
            for (reg, value) in Y.into_iter().zip(before) {
                e.ymm_write(reg, value);
            }
            e.cpu.rflags = Flags::from_bits_retain(0xad7);
            e.cpu.mxcsr = 0x5f84;
            let mut expected = before;
            expected[dst] = [
                reference(before[src][0], width, count, op),
                match form {
                    Form::Sse => before[dst][1],
                    Form::Vex128 => 0,
                    Form::Vex256 => reference(before[src][1], width, count, op),
                },
            ];
            e.emu_start(start, end, 0, 1).unwrap();
            assert_eq!(
                Y.map(|reg| e.ymm_read(reg)),
                expected,
                "{form:?} {width} op={op:?} regs={regs:?} count={count:#x}"
            );
            assert_eq!(
                (e.cpu.rip, e.cpu.rflags.bits(), e.cpu.mxcsr),
                (end, 0xad7, 0x5f84)
            );
            n += 1;
        }
    }
    n
}

fn immediates(widths: &[u32], ops: &[Shift]) -> usize {
    let counts: Vec<u64> = (0..=255).collect();
    let mut n = 0;
    for &width in widths {
        for &op in ops {
            n += check(Form::Sse, width, op, [0, 0, 1], true, &counts);
            for form in [Form::Vex128, Form::Vex256] {
                for src in [0, 2] {
                    n += check(form, width, op, [0, src, 1], true, &counts);
                }
            }
        }
    }
    n
}
fn registers(widths: &[u32], ops: &[Shift]) -> usize {
    let mut n = 0;
    for &width in widths {
        let mut counts: Vec<u64> = (0..=u64::from(width) + 1).collect();
        counts.extend([255, 256, 1 << 32, (1 << 32) + 1, 1 << 63, u64::MAX]);
        for &op in ops {
            for ctr in [0, 1] {
                n += check(Form::Sse, width, op, [0, 0, ctr], false, &counts);
            }
            for form in [Form::Vex128, Form::Vex256] {
                for regs in [[0, 2, 1], [2, 2, 1], [1, 2, 1], [0, 1, 1], [1, 1, 1]] {
                    n += check(form, width, op, regs, false, &counts);
                }
            }
        }
    }
    n
}

#[test]
fn packed_logical_shift_immediates_preserve_the_right_upper_half() {
    assert_eq!(immediates(&[16, 32, 64], &[Right, Left]), 23040);
}
#[test]
fn packed_logical_register_counts_and_aliases_match_an_independent_lane_model() {
    assert_eq!(registers(&[16, 32, 64], &[Right, Left]), 9792);
}
#[test]
fn packed_arithmetic_shift_immediates_fill_from_each_elements_own_sign() {
    assert_eq!(immediates(&[16, 32], &[Arithmetic]), 7680);
}
#[test]
fn packed_arithmetic_shift_register_count_saturates_even_when_aliased() {
    assert_eq!(registers(&[16, 32], &[Arithmetic]), 2304);
}
