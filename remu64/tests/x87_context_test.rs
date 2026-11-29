//! Offline downstream contract for CPU-only checkpoints. The caller supplies
//! code and memory independently; restoring registers must not copy guest RAM.
use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, Register, RunStop, hooks::NoHooks,
    memory::MemoryTrait as _,
};

const PC: u64 = 0x1000;
const ARG: u64 = 0x3feb; // ARG+16 = 0x3ffb: five bytes on each RW page.
const ONE: u128 = 0x3fff_8000_0000_0000_0000;
const SIGN: u128 = 1 << 79;
const LEN: usize = 80;
const CODE: &[u8] = &[
    0xdb, 0x2f, // fld tbyte ptr [rdi] (EDI or RDI per guest mode)
    0xd9, 0xfb, // fsincos; checkpoint with two live x87 registers
    0xdb, 0x7f, 16, // fstp tbyte ptr [rdi+16] (cos)
    0xdb, 0x7f, 32, // fstp tbyte ptr [rdi+32] (sin)
    0xdb, 0x2f, 0xd9, 0xf2, // fld [rdi]; fptan
    0xdb, 0x7f, 48, 0xdb, 0x7f, 64, // store 1, then tan
];

struct Vector {
    x: u128,
    // Positive results, in RC order nearest, down, up. In each row: sin, cos, tan.
    rounded: [[u128; 3]; 3],
}

// Expected encodings were obtained by bounding the alternating Taylor sums
// with exact rational endpoints, dividing the intervals for tan, then rounding
// both endpoints. No host transcendental functions are used by this test.
const VECTORS: [Vector; 3] = [
    Vector {
        x: 0x3fdf_8000_0000_0000_0001,
        rounded: [
            [
                0x3fdf_8000_0000_0000_0001,
                0x3ffe_ffff_ffff_ffff_ffff,
                0x3fdf_8000_0000_0000_0001,
            ],
            [
                0x3fdf_8000_0000_0000_0000,
                0x3ffe_ffff_ffff_ffff_ffff,
                0x3fdf_8000_0000_0000_0001,
            ],
            [
                0x3fdf_8000_0000_0000_0001,
                0x3fff_8000_0000_0000_0000,
                0x3fdf_8000_0000_0000_0002,
            ],
        ],
    },
    Vector {
        x: 0x3ffe_ffff_ffff_ffff_ffff,
        rounded: [
            [
                0x3ffe_d76a_a478_4867_7020,
                0x3ffe_8a51_407d_a834_5c93,
                0x3fff_c759_22e5_f71d_2dc4,
            ],
            [
                0x3ffe_d76a_a478_4867_7020,
                0x3ffe_8a51_407d_a834_5c92,
                0x3fff_c759_22e5_f71d_2dc3,
            ],
            [
                0x3ffe_d76a_a478_4867_7021,
                0x3ffe_8a51_407d_a834_5c93,
                0x3fff_c759_22e5_f71d_2dc4,
            ],
        ],
    },
    Vector {
        x: 0x3fff_8000_0000_0000_0000,
        rounded: [
            [
                0x3ffe_d76a_a478_4867_7021,
                0x3ffe_8a51_407d_a834_5c92,
                0x3fff_c759_22e5_f71d_2dc5,
            ],
            [
                0x3ffe_d76a_a478_4867_7020,
                0x3ffe_8a51_407d_a834_5c91,
                0x3fff_c759_22e5_f71d_2dc5,
            ],
            [
                0x3ffe_d76a_a478_4867_7021,
                0x3ffe_8a51_407d_a834_5c92,
                0x3fff_c759_22e5_f71d_2dc6,
            ],
        ],
    },
];

fn bytes(v: u128) -> [u8; 10] {
    v.to_le_bytes()[..10].try_into().unwrap()
}

fn memory_bytes(e: &Engine<OwnedMemory>) -> [u8; LEN] {
    let mut b = [0; LEN];
    e.memory.read(ARG, &mut b).unwrap();
    b
}

fn fixture(mode: EngineMode, x: u128, fill: u8) -> Engine<OwnedMemory> {
    let mut e = Engine::<OwnedMemory>::new(mode);
    e.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    for page in [0x3000, 0x4000] {
        e.memory
            .map(page, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
    }
    e.memory.write_code(PC, CODE).unwrap();
    e.memory.write(ARG, &[fill; LEN]).unwrap();
    e.memory.write(ARG, &bytes(x)).unwrap();
    e.reg_write(Register::RDI, ARG);
    e
}

fn segment(e: &mut Engine<OwnedMemory>, start: u64, end: u64, budget: usize) {
    assert_eq!(
        e.emu_start_with_reason(start, end, 0, budget, &mut NoHooks)
            .unwrap(),
        RunStop::Until
    );
    assert_eq!(e.cpu.rip, end);
}

#[test]
fn binary80_context_survives_resume_and_cross_page_stores() {
    for v in VECTORS {
        for neg in [false, true] {
            let sign = if neg { SIGN } else { 0 };
            let x = v.x | sign;
            for rc in 0..4u16 {
                // For odd functions round-down(-x) = -round-up(x).
                let mag = match (rc, neg) {
                    (0, _) => 0,
                    (1, true) | (2, false) => 2,
                    _ => 1,
                };
                let cos_mode = [0, 1, 2, 1][usize::from(rc)];
                let sin = v.rounded[mag][0] | sign;
                let cos = v.rounded[cos_mode][1];
                let tan = v.rounded[mag][2] | sign;
                let cw = 0x037f | (rc << 10);
                for mode in [EngineMode::Mode32, EngineMode::Mode64] {
                    let mut direct = fixture(mode, x, 0xa5);
                    let mut resumed = fixture(mode, x, 0x5a);
                    direct.cpu.fpu.control_word = cw;
                    resumed.cpu.fpu.control_word = 0x007f;
                    resumed.reg_write(Register::RDI, 0);
                    segment(&mut direct, PC, PC + 4, 2);
                    let saved = direct.context_save();
                    assert_eq!(saved.fpu.top, 6);
                    assert_eq!(saved.fpu.read_st(0).to_bytes(), bytes(cos));
                    assert_eq!(saved.fpu.read_st(1).to_bytes(), bytes(sin));
                    let prior = memory_bytes(&resumed);
                    resumed.context_restore(&saved);
                    assert_eq!(
                        memory_bytes(&resumed),
                        prior,
                        "a CPU context is not a memory snapshot"
                    );
                    assert_eq!(resumed.cpu.rip, PC + 4);
                    assert_eq!(resumed.reg_read(Register::RDI), ARG);
                    assert_eq!(
                        resumed.cpu.fpu.tag_word, saved.fpu.tag_word,
                        "live stack tags"
                    );
                    assert_eq!(
                        resumed.cpu.fpu.control_word, cw,
                        "restored rounding control"
                    );
                    for (e, fill) in [(&mut direct, 0xa5), (&mut resumed, 0x5a)] {
                        let ip = e.cpu.rip;
                        segment(e, ip, PC + CODE.len() as u64, 6);
                        assert_eq!(e.cpu.fpu.top, 0);
                        assert_eq!(e.cpu.fpu.tag_word, 0xffff, "all physical registers empty");
                        assert_eq!(e.cpu.fpu.status_word & 0x0400, 0);
                        assert_eq!(e.cpu.fpu.control_word, cw);
                        let mut expected = [fill; LEN];
                        for (offset, value) in [(0, x), (16, cos), (32, sin), (48, ONE), (64, tan)]
                        {
                            expected[offset..offset + 10].copy_from_slice(&bytes(value));
                        }
                        assert_eq!(memory_bytes(e), expected, "m80 stores and untouched gaps");
                    }
                    assert_eq!(direct.cpu.fpu.status_word, resumed.cpu.fpu.status_word);
                }
            }
        }
    }
}
