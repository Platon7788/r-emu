//! Every x87 encoding on the host CPU and in the engine, from the same state.
//!
//! `FRSTOR` loads the state under test and `FNSAVE` reads it back. Neither
//! waits, so an unmasked exception is seen as status and never delivered.
//!
//! `REMU64_X87_DRAWS` (default 20,000, which the rarest differences found so far needed) states are drawn per encoding.
#![cfg(all(windows, target_arch = "x86_64"))]

use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, OpKind};
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, F80, OwnedMemory, Permission, Register};
use std::collections::BTreeMap;

const PC: u64 = 0x1000;
const DATA: u64 = 0x6000;

const ARITHMETIC_FLAGS: u64 = 0x8d5;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[(self.next() % from.len() as u64) as usize]
    }
}

/// `(sign and exponent, significand)`: every class, and the edges of the
/// narrower formats.
const VALUES: &[(u16, u64)] = &[
    (0x0000, 0),
    (0x8000, 0),
    (0x3fff, 1 << 63),
    (0xbfff, 1 << 63),
    (0x4000, 0xc000_0000_0000_0000),
    (0x3ffe, 0xaaaa_aaaa_aaaa_aaab),
    (0xbffd, 0xcccc_cccc_cccc_cccd),
    (0x4000, 0xc90f_daa2_2168_c235),
    (0x3fff, 0xffff_ffff_ffff_ffff),
    (0x403e, 1 << 63),
    (0x403d, 0xffff_ffff_ffff_ffff),
    (0xc01d, 0xffff_ffff_0000_0000),
    (0x43fe, 0xffff_ffff_ffff_f800),
    (0x407f, 1 << 63),
    (0x3c01, 1 << 63),
    (0x3bcd, 0x8000_0000_0000_0001),
    (0x3f80, 0xffff_ff00_0000_0001),
    (0x7ffe, 0xffff_ffff_ffff_ffff),
    (0xfffe, 0xc000_0000_0000_0000),
    (0x0001, 1 << 63),
    (0x8001, 0x8000_0000_0000_0001),
    (0x0000, 1),
    (0x8000, 0x7fff_ffff_ffff_ffff),
    (0x0000, 1 << 63),
    (0x7fff, 1 << 63),
    (0xffff, 1 << 63),
    (0x7fff, 0xc000_0000_0000_0001),
    (0xffff, 0xc000_0000_0000_0000),
    (0x7fff, 0x8000_0000_0000_0001),
    (0xffff, 0xa000_0000_0000_0000),
    (0x4001, 0x4000_0000_0000_0000),
    (0x7fff, 0),
];

/// Memory operands: the classes of both narrower formats, and integers.
const OPERANDS: &[u64] = &[
    0,
    1,
    0x3f80_0000,
    0x7f80_0000,
    0x7f80_0001,
    0xffc0_0000,
    0x8000_0000,
    0x0040_0000,
    0x3ff0_0000_0000_0000,
    0xbff8_0000_0000_0000,
    0x7ff0_0000_0000_0000,
    0x7ff0_0000_0000_0001,
    0xfff8_0000_0000_0000,
    0x000f_ffff_ffff_ffff,
    0x7fef_ffff_ffff_ffff,
    0x3fd5_5555_3eaa_aaab,
    0x8000_0000_0000_0000,
    0x1234_5678_9012_3456,
];

#[derive(Clone, Debug)]
struct State {
    control: u16,
    status: u16,
    /// Physical order, one bit per register: set is empty.
    empty: u8,
    /// `ST(0)` first.
    regs: [F80; 8],
    memory: [u8; 16],
    flags: u64,
}

impl State {
    fn draw(rng: &mut Rng) -> State {
        // The infinity bit and the reserved bits stay as FNINIT leaves them.
        let mut control = 0x037f;
        match rng.next() % 4 {
            0 => {}
            1 => control &= !(1 << (rng.next() % 6)),
            2 => control &= !0x3f,
            _ => control &= !(rng.next() as u16 & 0x3f),
        }
        control = control & !0xc00 | (rng.next() as u16 & 0xc00);
        if rng.next().is_multiple_of(3) {
            control = control & !0x300 | rng.pick(&[0x000, 0x200]);
        }
        // Sticky flags only where masked: nothing is pending at the start.
        let status = rng.next() as u16 & (0x7f00 | (control & 0x3f));
        let empty = match rng.next() % 4 {
            0 => 0,
            1 => 0xff,
            2 => rng.next() as u8,
            _ => rng.next() as u8 & rng.next() as u8,
        };
        let mut memory = [0u8; 16];
        let (sign_exponent, significand) = rng.pick(VALUES);
        if rng.next().is_multiple_of(2) {
            memory[..8].copy_from_slice(&rng.pick(OPERANDS).to_le_bytes());
        } else {
            memory[..8].copy_from_slice(&significand.to_le_bytes());
            memory[8..10].copy_from_slice(&sign_exponent.to_le_bytes());
        }
        State {
            control,
            status,
            empty,
            regs: std::array::from_fn(|_| {
                let (sign_exponent, significand) = rng.pick(VALUES);
                F80 {
                    significand,
                    sign_exponent,
                }
            }),
            memory,
            flags: 0x202 | rng.next() & ARITHMETIC_FLAGS,
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
struct Outcome {
    control: u16,
    status: u16,
    tags: u16,
    regs: [[u8; 10]; 8],
    memory: [u8; 16],
    flags: u64,
}

unsafe extern "system" {
    fn VirtualAlloc(at: *mut u8, size: usize, kind: u32, protect: u32) -> *mut u8;
}

struct Host {
    page: *mut u8,
}

impl Host {
    fn new() -> Host {
        // SAFETY: a fresh page of this process, readable, writable, executable.
        let page = unsafe { VirtualAlloc(std::ptr::null_mut(), 0x1000, 0x3000, 0x40) };
        assert!(!page.is_null(), "VirtualAlloc");
        Host { page }
    }

    /// `insn` names its memory operand as `[rcx]`.
    fn load(&self, insn: &[u8]) {
        let mut code = vec![
            0x48, 0x83, 0xec, 0x08, // sub rsp, 8
            0xd9, 0x3c, 0x24, // fnstcw [rsp]
            0xdd, 0x21, // frstor [rcx]
            0x4c, 0x89, 0xc1, // mov rcx, r8
            0x41, 0x51, 0x9d, // push r9; popfq
        ];
        code.extend_from_slice(insn);
        code.extend_from_slice(&[
            0x9c, 0x58, // pushfq; pop rax
            0xdd, 0x32, // fnsave [rdx]
            0xd9, 0x2c, 0x24, // fldcw [rsp]
            0x48, 0x83, 0xc4, 0x08, 0xc3, // add rsp, 8; ret
        ]);
        // SAFETY: the code is far shorter than the page this value owns.
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), self.page, code.len()) };
    }

    fn run(&self, state: &State) -> Outcome {
        let mut image = [0u8; 108];
        let tags = (0..8).fold(0u16, |t, i| {
            t | if state.empty >> i & 1 != 0 {
                3 << (2 * i)
            } else {
                0
            }
        });
        image[0..2].copy_from_slice(&state.control.to_le_bytes());
        image[4..6].copy_from_slice(&state.status.to_le_bytes());
        image[8..10].copy_from_slice(&tags.to_le_bytes());
        for (i, reg) in state.regs.iter().enumerate() {
            image[28 + 10 * i..38 + 10 * i].copy_from_slice(&reg.to_bytes());
        }
        let mut memory = state.memory;
        let mut out = [0u8; 108];
        // SAFETY: `load` wrote a function of this signature. It touches the
        // three buffers and restores the stack and the control word.
        let flags = unsafe {
            let stub: extern "system" fn(*const u8, *mut u8, *mut u8, u64) -> u64 =
                std::mem::transmute(self.page);
            stub(
                image.as_ptr(),
                out.as_mut_ptr(),
                memory.as_mut_ptr(),
                state.flags,
            )
        };
        let word = |at: usize| u16::from_le_bytes([out[at], out[at + 1]]);
        Outcome {
            control: word(0),
            status: word(4),
            tags: word(8),
            regs: std::array::from_fn(|i| out[28 + 10 * i..38 + 10 * i].try_into().unwrap()),
            memory,
            flags: flags & ARITHMETIC_FLAGS,
        }
    }
}

fn emulate(engine: &mut Engine<OwnedMemory>, len: u64, state: &State) -> Result<Outcome, String> {
    let fpu = &mut engine.cpu.fpu;
    *fpu = Default::default();
    fpu.top = (state.status >> 11 & 7) as u8;
    for i in 0..8 {
        fpu.write_st(i, state.regs[i as usize]);
    }
    for i in 0..8 {
        if state.empty >> i & 1 != 0 {
            fpu.tag_word |= 3 << (2 * i);
        }
    }
    fpu.control_word = state.control;
    fpu.status_word = state.status & !0x3800;
    engine.memory.write(DATA, &state.memory).unwrap();
    engine.reg_write(Register::RCX, DATA);
    engine.reg_write(Register::RFLAGS, state.flags);
    engine
        .emu_start(PC, PC + len, 0, 1)
        .map_err(|e| e.to_string())?;
    let mut memory = [0; 16];
    engine.memory.read(DATA, &mut memory).unwrap();
    let fpu = &engine.cpu.fpu;
    Ok(Outcome {
        control: fpu.control_word,
        status: fpu.status_word_with_top(),
        tags: fpu.tag_word,
        regs: std::array::from_fn(|i| fpu.read_st(i as u8).to_bytes()),
        memory,
        flags: engine.reg_read(Register::RFLAGS) & ARITHMETIC_FLAGS,
    })
}

/// Every x87 code with its encodings, less the ones that load or store the
/// environment: those are `differential/x87.rs`'s.
fn encodings() -> BTreeMap<String, Vec<Vec<u8>>> {
    let mut found: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for opcode in 0xd8..=0xdfu8 {
        for modrm in (0..8u8).map(|r| r << 3 | 1).chain(0xc0..=0xff) {
            let bytes = vec![opcode, modrm];
            let inst = Decoder::with_ip(64, &bytes, PC, DecoderOptions::NONE).decode();
            let skip = inst.code() == Code::INVALID
                || inst.op0_kind() == OpKind::Memory
                    && matches!((opcode, modrm >> 3), (0xd9, 4 | 6) | (0xdd, 4 | 6));
            if !skip {
                found
                    .entry(format!("{:?}", inst.code()))
                    .or_default()
                    .push(bytes);
            }
        }
    }
    found
}

const C0: u16 = 1 << 8;
const C1: u16 = 1 << 9;
const C2: u16 = 1 << 10;
const C3: u16 = 1 << 14;

/// How far apart two register images are, in units in the last place.
fn ulps(a: [u8; 10], b: [u8; 10]) -> u128 {
    let order = |bytes: [u8; 10]| {
        let value = F80::from_bytes(bytes);
        let magnitude =
            i128::from(value.biased_exponent()) << 63 | i128::from(value.significand & !(1 << 63));
        if value.is_sign_negative() {
            -magnitude
        } else {
            magnitude
        }
    };
    order(a).abs_diff(order(b))
}

/// What the SDM defines of an outcome: the rest is taken from `got`.
/// `None` when the whole result is undefined for these operands.
fn defined(mnemonic: Mnemonic, state: &State, got: &Outcome, host: &Outcome) -> Option<Outcome> {
    use Mnemonic::*;
    let mut want = host.clone();
    let top = state.status >> 11 & 7;
    let finite = |i: u16| {
        let value = state.regs[usize::from(i)];
        state.empty >> ((top + i) & 7) & 1 == 0 && value.is_finite() && !value.is_unsupported()
    };
    let (st0, st1) = (state.regs[0], state.regs[1]);
    let mut undefined = match mnemonic {
        Fcom | Fcomp | Fcompp | Fucom | Fucomp | Fucompp | Ficom | Ficomp | Ftst | Fxam | Fcomi
        | Fcomip | Fucomi | Fucomip | Fnclex | Fninit | Fnstsw => 0,
        Ffree | Ffreep | Fldcw | Fnstcw | Fnop => C0 | C1 | C2 | C3,
        // The quotient bits belong to a remainder that was computed.
        Fprem | Fprem1 if finite(0) && finite(1) && !st1.is_zero() && state.control & 2 != 0 => 0,
        Fsin | Fcos | Fsincos | Fptan => C0 | C3,
        _ => C0 | C2 | C3,
    };
    let unmasked = host.status & !state.control & 0x3f;
    match mnemonic {
        // An AMD host reports an unordered comparison even when its exception
        // is unmasked; the SDM says the flags are set only when it is masked.
        Fcom | Fcomp | Fcompp | Fucom | Fucomp | Fucompp | Ficom | Ficomp | Ftst
            if unmasked != 0 =>
        {
            want.status = want.status & !(C0 | C2 | C3) | state.status & (C0 | C2 | C3);
        }
        Fcomi | Fcomip | Fucomi | Fucomip if unmasked != 0 => {
            want.flags = state.flags & ARITHMETIC_FLAGS;
        }
        // Undocumented, and an AMD host checks no tag for it.
        Fstpnce if state.empty >> top & 1 != 0 => return None,
        _ => {}
    }
    let approximate = matches!(
        mnemonic,
        Fsin | Fcos | Fsincos | Fptan | Fpatan | F2xm1 | Fyl2x | Fyl2xp1
    );
    if approximate {
        let x = st0.to_f64();
        let outside = match mnemonic {
            F2xm1 => x.abs() > 1.0,
            Fyl2xp1 => !(-0.2928..=0.4142).contains(&x),
            _ => false,
        };
        if outside && finite(0) {
            return None;
        }
        for (want, got) in want.regs.iter_mut().zip(got.regs) {
            if ulps(*want, got) <= 1 {
                *want = got;
            }
        }
    }
    if approximate {
        undefined |= C1;
        // The host calls these exact results inexact, and then a tiny one
        // underflows.
        let exact = match mnemonic {
            F2xm1 => st0.abs() == F80::ONE,
            Fyl2x => {
                st0.to_bytes()[..8]
                    .iter()
                    .map(|b| b.count_ones())
                    .sum::<u32>()
                    == 1
            }
            _ => false,
        };
        if exact {
            want.status = want.status & !0x30 | got.status & 0x30;
            if want.status & !state.control & 0x3f == 0 {
                want.status &= !0x8080;
            }
        }
    }
    want.status = want.status & !undefined | got.status & undefined;
    Some(want)
}

#[test]
fn every_x87_encoding_leaves_the_state_the_host_leaves() {
    let draws: usize = std::env::var("REMU64_X87_DRAWS")
        .ok()
        .map_or(20_000, |v| v.parse().expect("REMU64_X87_DRAWS"));
    let host = Host::new();
    let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
    engine.memory.map(PC, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut wrong: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut runs = 0usize;
    let mut skipped: BTreeMap<Mnemonic, usize> = BTreeMap::new();
    // Compared states that raised IE, DE, ZE, OE, UE, PE and SF, masked and not.
    let mut raised_by = [[0usize; 2]; 7];
    for (code, forms) in encodings() {
        // A row's states depend on its name alone.
        let mut rng = Rng(code.bytes().fold(0x5eed_0087, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        }));
        for n in 0..draws {
            let insn = &forms[n % forms.len()];
            host.load(insn);
            engine.memory.write(PC, insn).unwrap();
            let state = State::draw(&mut rng);
            let expected = host.run(&state);
            assert_eq!(expected, host.run(&state), "{code}: {state:x?}");
            let mnemonic = Decoder::with_ip(64, insn, PC, DecoderOptions::NONE)
                .decode()
                .mnemonic();
            runs += 1;
            let (field, detail) = match emulate(&mut engine, insn.len() as u64, &state) {
                Err(error) => (format!("refused {error}"), String::new()),
                Ok(got) => {
                    let Some(expected) = defined(mnemonic, &state, &got, &expected) else {
                        *skipped.entry(mnemonic).or_default() += 1;
                        continue;
                    };
                    let new = expected.status & !state.status;
                    for (bit, count) in raised_by.iter_mut().enumerate() {
                        let flag = if bit == 6 { 1 } else { 1 << bit };
                        count[usize::from(state.control & flag == 0)] +=
                            usize::from(new >> bit & 1);
                    }
                    if got == expected {
                        continue;
                    }
                    let mut fields = String::new();
                    if got.control != expected.control {
                        fields += " cw";
                    }
                    let status = got.status ^ expected.status;
                    if status != 0 {
                        fields += &format!(" sw:{status:04x}");
                    }
                    for (name, differs) in [
                        ("tags", got.tags != expected.tags),
                        ("regs", got.regs != expected.regs),
                        ("mem", got.memory != expected.memory),
                        ("flags", got.flags != expected.flags),
                    ] {
                        if differs {
                            fields += &format!(" {name}");
                        }
                    }
                    (fields, format!("got {got:x?}\n   host {expected:x?}"))
                }
            };
            // The exceptions the instruction raises by itself, and whether
            // one of them is unmasked.
            let clean = State {
                status: state.status & !0x7f,
                ..state.clone()
            };
            let raised = host.run(&clean).status & 0x7f;
            let kind = if raised & !state.control & 0x3f != 0 {
                "unmasked"
            } else {
                "masked"
            };
            let field = format!(" {kind} {raised:02x}{field}");
            let entry = wrong
                .entry(format!("{code}{field}"))
                .or_insert_with(|| (0, format!("{insn:02x?} {state:x?}\n   {detail}")));
            entry.0 += 1;
        }
    }
    let total: usize = wrong.values().map(|(n, _)| n).sum();
    for (what, (count, first)) in &wrong {
        println!("{count:5} {what}");
        if std::env::var_os("REMU64_X87_VERBOSE").is_some() {
            println!("   {first}");
        }
    }
    println!(
        "not compared: {skipped:?}
raised and compared: {raised_by:?}"
    );
    assert!(
        raised_by.iter().flatten().all(|&n| n > draws / 100),
        "an exception was hardly drawn: {raised_by:?}"
    );
    assert_eq!(total, 0, "{total} of {runs} runs differ from the host");
}
