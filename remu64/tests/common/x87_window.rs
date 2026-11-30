//! Full drawn guest context versus a fixed PE32 x87 reference. Only the
//! reference's data addressing is relocated: the guest uses the original
//! ESP-relative instruction sequence, the reference its own private window.
//! This is additional evidence, not an exemption from the mixed-mode test.

use super::{FORMS, Form};
use crate::draw_config::{env_num, seed_for};
use crate::draw_state::{GPR_REGS, LaneKind, RFLAGS_BASE, Rng, STATE_FLAGS, XMM_REGS, gen_state};
use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _};

#[path = "x87_window_native.rs"]
mod native;

const CODE: u64 = 0x1_0000;
const PAGE: usize = 4096;
const LO: usize = 0x400;
const SP: usize = 0xc00;
const LEN: usize = PAGE - LO;
const A: usize = 0x100;
const B: usize = 0x120;
const RESULT: usize = 0x140;
const CW: usize = 0x170;
const MASK: u32 = (STATE_FLAGS | RFLAGS_BASE) as u32;
const SEED: u64 = 0x5eed_0000_c0ff_ee01;
const FNV: u64 = 0xcbf2_9ce4_8422_2325;

struct WindowInput {
    gpr: [u32; 8],
    xmm: [u128; 8],
    flags: u32,
    mxcsr: u32,
    window: [u8; LEN],
}

struct Observation {
    before: [u32; 8],
    after: [u32; 8],
    xmm_before: [u128; 8],
    xmm: [u128; 8],
    flags_before: u32,
    flags: u32,
    mxcsr_before: u32,
    mxcsr: u32,
    window: [u8; LEN],
}

fn drop_top(form: Form) -> bool {
    // DC forms target ST(1), then drop stale ST(0) to bring the
    // result to the top. DE forms already popped as part of the subject.
    form.bytes[0] == 0xdc
}

fn fixture(form: Form) -> Vec<u8> {
    let disp = |i: usize| (LO + i) as i32 - SP as i32;
    let mut a = CodeAssembler::new(32).unwrap();
    a.mov(word_ptr(esp + disp(CW)), 0x027fi32).unwrap();
    a.fldcw(word_ptr(esp + disp(CW))).unwrap();
    a.fld(qword_ptr(esp + disp(B))).unwrap();
    a.fld(qword_ptr(esp + disp(A))).unwrap();
    a.db(&form.bytes).unwrap();
    if drop_top(form) {
        a.fstp(st0).unwrap();
    }
    a.fstp(qword_ptr(esp + disp(RESULT))).unwrap();
    a.assemble(0).unwrap()
}

fn draw(rng: &mut Rng) -> WindowInput {
    // Actual ESP is observed, never supplied to native code. gen_state pins
    // its SP argument after drawing; its value consumes no random data.
    let s = gen_state(rng, 0, 64, LaneKind::Float, false);
    let mut window = [0; LEN];
    for chunk in window.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    window[A..A + 16].copy_from_slice(&s.xmm[0].to_le_bytes());
    window[B..B + 16].copy_from_slice(&s.xmm[1].to_le_bytes());
    WindowInput {
        gpr: std::array::from_fn(|i| s.gpr[i] as u32),
        xmm: std::array::from_fn(|i| s.xmm[i]),
        flags: s.rflags as u32,
        mxcsr: s.mxcsr,
        window,
    }
}

fn feed(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash = (*hash ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
    }
}

fn feed_input(hash: &mut u64, input: &WindowInput) {
    for x in input.gpr {
        feed(hash, &x.to_le_bytes());
    }
    for x in input.xmm {
        feed(hash, &x.to_le_bytes());
    }
    feed(hash, &input.flags.to_le_bytes());
    feed(hash, &input.mxcsr.to_le_bytes());
    feed(hash, &input.window);
}

fn compare(input: &WindowInput, hw: &Observation, bytes: &[u8], label: &str) {
    let mut gpr = input.gpr;
    gpr[4] = hw.before[4];
    assert_eq!(hw.before, gpr, "{label}: native entry GPR");
    assert_eq!(hw.xmm_before, input.xmm, "{label}: native entry XMM");
    assert_eq!(
        hw.flags_before & MASK,
        input.flags & MASK,
        "{label}: native entry flags"
    );
    assert_eq!(hw.mxcsr_before, input.mxcsr, "{label}: native entry MXCSR");
    assert_eq!(hw.after, hw.before, "{label}: x87 changed a native GPR");
    assert_eq!(hw.xmm, hw.xmm_before, "{label}: x87 changed a native XMM");
    assert_eq!(
        hw.flags & MASK,
        hw.flags_before & MASK,
        "{label}: x87 changed native flags"
    );
    assert_eq!(
        hw.mxcsr, hw.mxcsr_before,
        "{label}: x87 changed native MXCSR"
    );

    let data = u64::from(gpr[4])
        .checked_sub(SP as u64)
        .expect("native ESP has room below it");
    let window = data + LO as u64;
    let page = PAGE as u64;
    let map_start = data & !(page - 1);
    let map_end = (data + page).next_multiple_of(page);
    assert!(
        map_start >= CODE + page && map_end <= 1u64 << 32,
        "{label}: native stack overlaps guest code or wraps"
    );
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    e.memory
        .map(CODE, PAGE, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(
            map_start,
            (map_end - map_start) as usize,
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
    e.memory.write_code(CODE, bytes).unwrap();
    e.memory.write(window, &input.window).unwrap();
    for ((reg, xreg), (&g, &x)) in GPR_REGS
        .iter()
        .zip(&XMM_REGS)
        .zip(gpr.iter().zip(&input.xmm))
    {
        e.reg_write(*reg, u64::from(g));
        e.xmm_write(*xreg, x);
    }
    e.reg_write(Register::RFLAGS, u64::from(input.flags));
    e.cpu.mxcsr = input.mxcsr;
    let end = CODE + bytes.len() as u64;
    e.emu_start(CODE, end, 0, 16)
        .unwrap_or_else(|err| panic!("{label}: {err}"));
    assert_eq!(
        e.reg_read(Register::RIP),
        end,
        "{label}: guest did not retire the whole sequence"
    );
    for (i, (reg, xreg)) in GPR_REGS.iter().zip(&XMM_REGS).enumerate() {
        if i < 8 {
            assert_eq!(
                e.reg_read(*reg),
                u64::from(hw.after[i]),
                "{label}: guest {reg:?}"
            );
            assert_eq!(e.xmm_read(*xreg), hw.xmm[i], "{label}: guest {xreg:?}");
        } else {
            // Architecturally absent, so compare against the zeroed guest
            // input, not a made-up hardware reading.
            assert_eq!(e.reg_read(*reg), 0, "{label}: absent guest {reg:?}");
            assert_eq!(e.xmm_read(*xreg), 0, "{label}: absent guest {xreg:?}");
        }
    }
    assert_eq!(
        e.flags_read().bits() & u64::from(MASK),
        u64::from(hw.flags & MASK),
        "{label}: guest flags"
    );
    assert_eq!(e.cpu.mxcsr, hw.mxcsr, "{label}: guest MXCSR");
    assert_eq!(
        &hw.window[CW..CW + 2],
        &0x027fu16.to_le_bytes(),
        "{label}: CW slot"
    );
    if let Some(i) = (0..LEN).find(|&i| {
        !(CW..CW + 2).contains(&i)
            && !(RESULT..RESULT + 8).contains(&i)
            && hw.window[i] != input.window[i]
    }) {
        panic!("{label}: native wrote outside its two destinations at window+{i:#x}");
    }
    let mut all = vec![0; (map_end - map_start) as usize];
    e.memory.read(map_start, &mut all).unwrap();
    let off = (window - map_start) as usize;
    if let Some(i) = all[off..off + LEN]
        .iter()
        .zip(&hw.window)
        .position(|(a, b)| a != b)
    {
        panic!(
            "{label}: window+{i:#x} guest={:#04x} hardware={:#04x}",
            all[off + i],
            hw.window[i]
        );
    }
    assert!(
        all[..off].iter().chain(&all[off + LEN..]).all(|x| *x == 0),
        "{label}: guest wrote outside measured window"
    );
}

#[test]
fn win32_register_arithmetic_compares_original_window_and_context() {
    let seed = env_num("REMU64_DIFF_SEED", SEED);
    let draws = usize::try_from(env_num("REMU64_DIFF_ITERS", 320)).unwrap();
    assert_ne!(draws, 0);
    let (mut states, mut operands, mut encodings, mut rows) = (FNV, FNV, FNV, 0usize);
    for &form in FORMS {
        let bytes = fixture(form);
        feed(&mut encodings, &(bytes.len() as u64).to_le_bytes());
        feed(&mut encodings, &bytes);
        let mut rng = Rng::new(seed_for(seed, form.name));
        for i in 0..draws {
            let input = draw(&mut rng);
            feed_input(&mut states, &input);
            feed(&mut operands, &input.window[A..A + 8]);
            feed(&mut operands, &input.window[B..B + 8]);
            let hw = native::observe(form.bytes, drop_top(form), &input);
            compare(
                &input,
                &hw,
                &bytes,
                &format!("{} draw={i} seed={seed:#x}", form.name),
            );
            rows += 1;
        }
    }
    assert_eq!(FORMS.len(), 19);
    assert_eq!(rows, draws.checked_mul(19).unwrap());
    assert_eq!(encodings, 0x62cd_dd12_43f9_d7fc, "original fixtures");
    if seed == SEED && draws == 320 {
        assert_eq!(states, 0x86e7_e416_e98f_0cde, "original input states");
        assert_eq!(operands, 0x28b2_5695_d38a_6263, "original operand stream");
    }
    println!(
        "Win32 x87 context: {rows} rows; seed={seed:#x} draws={draws} state-fnv={states:016x} operand-fnv={operands:016x} fixture-fnv={encodings:016x}"
    );
}
