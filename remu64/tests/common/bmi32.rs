//! Independent Win32 reference for the 13 fixed register BMI instructions.
//! Each CPU instruction is compiled into this test, not read from guest memory.
//! The data generator and the full-size scratch draw come from the differential
//! schedule. Only the unused stack *address* is relocated. The reference measures
//! arithmetic destinations, flags, all eight XMMs and MXCSR; other guest fields are checked
//! against their input, not presented as native snapshots.
use super::engine;
#[path = "draw_config.rs"]
mod draw_config;
use draw_config::{env_num, seed_for};
use iced_x86::code_asm::*;
use remu64::{EngineMode, Register, memory::MemoryTrait as _};

#[allow(dead_code)]
#[path = "../differential/state.rs"]
mod state;
use state::{ARITH_FLAGS, DEFAULT_LANES, DF, GPR_REGS, LaneKind, Rng, XMM_REGS, gen_state};

const CODE: u64 = 0x1000;
const PAGE: u64 = 0x7000;
const SP: u64 = PAGE + 0xc00;
const SCRATCH: usize = 0xc00;
const DEFAULT_SEED: u64 = 0x5EED_0000_C0FF_EE01;
const DRAWS: usize = 320;
const RESULT_FLAGS: u64 = 0x8c1;
const BEXTR_FLAGS: u64 = 0x841;
const ALL: u64 = ARITH_FLAGS;
type Encode = fn(&mut CodeAssembler) -> Result<(), IcedError>;
struct Form {
    name: &'static str,
    flags: u64,
    encode: Encode,
    op: Op,
}

// Fixed-size private frame: assembly offsets are derived from this type.
// Unlike the arithmetic inputs, none of these addresses come from the guest.
#[repr(C)]
#[derive(Default)]
struct VectorFrame {
    input: [u128; 8],
    before: [u128; 8],
    after: [u128; 8],
    requested: u32,
    caller: u32,
    pre_mxcsr: u32,
    post_mxcsr: u32,
}
// EAX/ECX carry two inputs; EDX is MULX's implicit multiplicand.
// Only the arithmetic flags and DF are inputs. Restore host flags inside the
// same assembly block (no Rust or memory-string operation sees guest DF).
// Never install guest addresses, ESP, or privileged flag bits.
// EDI starts as a bounded flag word; restore the actual host flags afterwards.
macro_rules! fixed {
    ($op:literal) => {
        |mut a, mut c, d, seed, frame| {
            let mut f = 0x202 | (seed & (ARITH_FLAGS | DF) as u32);
            // SAFETY: the test checked BMI1/2; each literal is nonfaulting
            // register arithmetic. Stack traffic is balanced within this block.
            unsafe {
                core::arch::asm!(
                    "stmxcsr [{p}+{caller}]", "ldmxcsr [{p}+{req}]",
                    "movdqu xmm0, [{p}+{input}+0]", "movdqu xmm1, [{p}+{input}+16]",
                    "movdqu xmm2, [{p}+{input}+32]", "movdqu xmm3, [{p}+{input}+48]",
                    "movdqu xmm4, [{p}+{input}+64]", "movdqu xmm5, [{p}+{input}+80]",
                    "movdqu xmm6, [{p}+{input}+96]", "movdqu xmm7, [{p}+{input}+112]",
                    "movdqu [{p}+{before}+0], xmm0", "movdqu [{p}+{before}+16], xmm1",
                    "movdqu [{p}+{before}+32], xmm2", "movdqu [{p}+{before}+48], xmm3",
                    "movdqu [{p}+{before}+64], xmm4", "movdqu [{p}+{before}+80], xmm5",
                    "movdqu [{p}+{before}+96], xmm6", "movdqu [{p}+{before}+112], xmm7",
                    "stmxcsr [{p}+{pre}]", "pushfd", "push edi", "popfd", $op,
                    "pushfd", "pop edi", "popfd", "stmxcsr [{p}+{post}]",
                    "movdqu [{p}+{after}+0], xmm0", "movdqu [{p}+{after}+16], xmm1",
                    "movdqu [{p}+{after}+32], xmm2", "movdqu [{p}+{after}+48], xmm3",
                    "movdqu [{p}+{after}+64], xmm4", "movdqu [{p}+{after}+80], xmm5",
                    "movdqu [{p}+{after}+96], xmm6", "movdqu [{p}+{after}+112], xmm7",
                    "ldmxcsr [{p}+{caller}]",
                    p=in(reg) frame as *mut VectorFrame,
                    input=const std::mem::offset_of!(VectorFrame,input),
                    before=const std::mem::offset_of!(VectorFrame,before),
                    after=const std::mem::offset_of!(VectorFrame,after),
                    req=const std::mem::offset_of!(VectorFrame,requested),
                    pre=const std::mem::offset_of!(VectorFrame,pre_mxcsr),
                    post=const std::mem::offset_of!(VectorFrame,post_mxcsr),
                    caller=const std::mem::offset_of!(VectorFrame,caller),
                    inout("eax") a, inout("ecx") c, in("edx") d, inout("edi") f,
                    out("xmm0") _,out("xmm1") _,out("xmm2") _,out("xmm3") _,
                    out("xmm4") _,out("xmm5") _,out("xmm6") _,out("xmm7") _,
                    options(preserves_flags));
            }
            (a,c,f)
        }
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Andn,
    Bextr,
    Blsi,
    Blsmsk,
    Blsr,
    Bzhi,
    Mulx,
    Pdep,
    Pext,
    Rorx,
    Sarx,
    Shlx,
    Shrx,
}
struct Arithmetic {
    ebx: u32,
    ecx: Option<u32>,
    flags: u32,
}
impl Op {
    // The only native interface: an enumerated register operation and data.
    // Other GPRs and memory are not advertised as hardware observations.
    fn observe(self, gpr: &[u32; 8], flags: u32, frame: &mut VectorFrame) -> Arithmetic {
        // Only ordinary rounding and sticky bits may vary; every exception stays masked.
        assert_eq!(frame.requested & !0x603f, state::MXCSR_DEFAULT);
        type Fixed = fn(u32, u32, u32, u32, &mut VectorFrame) -> (u32, u32, u32);
        let run: Fixed = match self {
            Self::Andn => fixed!("andn eax, eax, ecx"),
            Self::Bextr => fixed!("bextr eax, eax, ecx"),
            Self::Blsi => fixed!("blsi eax, eax"),
            Self::Blsmsk => fixed!("blsmsk eax, eax"),
            Self::Blsr => fixed!("blsr eax, eax"),
            Self::Bzhi => fixed!("bzhi eax, eax, ecx"),
            Self::Mulx => fixed!("mulx eax, ecx, ecx"),
            Self::Pdep => fixed!("pdep eax, eax, ecx"),
            Self::Pext => fixed!("pext eax, eax, ecx"),
            Self::Rorx => fixed!("rorx eax, eax, 37"),
            Self::Sarx => fixed!("sarx eax, eax, ecx"),
            Self::Shlx => fixed!("shlx eax, eax, ecx"),
            Self::Shrx => fixed!("shrx eax, eax, ecx"),
        };
        let dual = self == Self::Mulx;
        let (result, other, flags) =
            run(gpr[0], gpr[if dual { 6 } else { 1 }], gpr[2], flags, frame);
        Arithmetic {
            ebx: result,
            ecx: dual.then_some(other),
            flags,
        }
    }
}

fn forms() -> [Form; 13] {
    [
        Form {
            name: "andn ebx,eax,ecx",
            flags: RESULT_FLAGS,
            encode: |a| a.andn(ebx, eax, ecx),
            op: Op::Andn,
        },
        Form {
            name: "bextr ebx,eax,ecx",
            flags: BEXTR_FLAGS,
            encode: |a| a.bextr(ebx, eax, ecx),
            op: Op::Bextr,
        },
        Form {
            name: "blsi ebx,eax",
            flags: RESULT_FLAGS,
            encode: |a| a.blsi(ebx, eax),
            op: Op::Blsi,
        },
        Form {
            name: "blsmsk ebx,eax",
            flags: RESULT_FLAGS,
            encode: |a| a.blsmsk(ebx, eax),
            op: Op::Blsmsk,
        },
        Form {
            name: "blsr ebx,eax",
            flags: RESULT_FLAGS,
            encode: |a| a.blsr(ebx, eax),
            op: Op::Blsr,
        },
        Form {
            name: "bzhi ebx,eax,ecx",
            flags: RESULT_FLAGS,
            encode: |a| a.bzhi(ebx, eax, ecx),
            op: Op::Bzhi,
        },
        Form {
            name: "mulx ebx,ecx,esi",
            flags: ALL,
            encode: |a| a.mulx(ebx, ecx, esi),
            op: Op::Mulx,
        },
        Form {
            name: "pdep ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.pdep(ebx, eax, ecx),
            op: Op::Pdep,
        },
        Form {
            name: "pext ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.pext(ebx, eax, ecx),
            op: Op::Pext,
        },
        Form {
            name: "rorx ebx,eax,37",
            flags: ALL,
            encode: |a| a.rorx(ebx, eax, 37i32),
            op: Op::Rorx,
        },
        Form {
            name: "sarx ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.sarx(ebx, eax, ecx),
            op: Op::Sarx,
        },
        Form {
            name: "shlx ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.shlx(ebx, eax, ecx),
            op: Op::Shlx,
        },
        Form {
            name: "shrx ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.shrx(ebx, eax, ecx),
            op: Op::Shrx,
        },
    ]
}

fn capability(
    present: [bool; 2],
    required: [bool; 2],
    capture: bool,
) -> Result<bool, &'static str> {
    for (i, name) in ["BMI1", "BMI2"].iter().enumerate() {
        if !present[i] && (required[i] || capture) {
            return Err(name);
        }
    }
    Ok(present == [true, true])
}

#[test]
fn missing_feature_is_not_comparison_evidence() {
    assert_eq!(capability([false, false], [false, false], false), Ok(false));
    assert_eq!(capability([false, true], [false, false], true), Err("BMI1"));
    assert_eq!(capability([true, false], [false, false], true), Err("BMI2"));
    assert_eq!(
        capability([false, false], [false, true], false),
        Err("BMI2")
    );
    assert_eq!(capability([true, true], [false, false], true), Ok(true));
}

#[test]
fn fixed_vector_witness_restores_caller_mxcsr() {
    if !(std::is_x86_feature_detected!("sse2") && std::is_x86_feature_detected!("bmi1")) {
        return;
    }
    fn caller_mxcsr() -> u32 {
        let mut mx = 0u32;
        // SAFETY: SSE2 was checked. This instruction only writes a local word.
        unsafe {
            core::arch::asm!("stmxcsr [{}]",in(reg) &mut mx,options(nostack,preserves_flags));
        }
        mx
    }
    let caller = caller_mxcsr();
    // Different rounding setting and a sticky flag; keep every exception masked.
    let requested = state::MXCSR_DEFAULT | ((caller ^ 0x6000) & 0x6000) | 0x20;
    let mut frame = VectorFrame {
        requested,
        input: std::array::from_fn(|i| 1u128 << (16 * i + 3)),
        ..Default::default()
    };
    Op::Blsi.observe(&[0x41; 8], 0x202, &mut frame);
    let restored = caller_mxcsr();
    assert_eq!((frame.pre_mxcsr, frame.post_mxcsr), (requested, requested));
    assert_eq!((frame.caller, restored), (caller, caller));
    assert_eq!(frame.before, frame.input);
    assert_eq!(frame.after, frame.input);
}

#[test]
fn register_forms_match_win32_silicon() {
    let emit_rows = std::env::var_os("REMU64_PRINT_BMI32_ROWS").is_some();
    let present = [
        std::is_x86_feature_detected!("bmi1"),
        std::is_x86_feature_detected!("bmi2"),
    ];
    let required = ["REMU64_REQUIRE_BMI1", "REMU64_REQUIRE_BMI2"]
        .map(|k| std::env::var(k).as_deref() == Ok("1"));
    if !std::is_x86_feature_detected!("sse2") {
        assert!(
            !emit_rows && !required.contains(&true),
            "native XMM witness requires SSE2"
        );
        return;
    }
    match capability(present, required, emit_rows) {
        Err(name) => panic!("required fixed hardware comparison cannot run without {name}"),
        Ok(false) => {
            eprintln!("Win32 BMI reference needs BMI1 and BMI2");
            return;
        }
        Ok(true) => {}
    }
    let mut e = engine(EngineMode::Mode32);
    let mut scratch = [0u8; SCRATCH];
    let mut after = [0u8; SCRATCH];
    let seed = env_num("REMU64_DIFF_SEED", DEFAULT_SEED);
    let draws = usize::try_from(env_num("REMU64_DIFF_ITERS", DRAWS as u64))
        .expect("draw count must fit usize");
    assert!(draws > 0, "a zero-draw run provides no BMI evidence");
    if emit_rows {
        assert_eq!(
            draws, DRAWS,
            "capture schema 1 requires the full 320-draw roster"
        );
        println!("BMI32META 2 {seed:016x} {draws}");
    }
    let mut checked = 0;
    for (id, form) in forms().into_iter().enumerate() {
        let mut asm = CodeAssembler::new(32).unwrap();
        (form.encode)(&mut asm).unwrap();
        let code = asm.assemble(CODE).unwrap();
        e.memory.write_code(CODE, &code).unwrap();
        if emit_rows {
            println!(
                "BMI32FORM {id} {} {:x} {}",
                form.name.split_whitespace().next().unwrap(),
                form.flags,
                code.iter().map(|v| format!("{v:02x}")).collect::<String>()
            );
        }
        let mut rng = Rng::new(seed_for(seed, form.name));
        for draw in 0..draws {
            let st = gen_state(&mut rng, SP, DEFAULT_LANES, LaneKind::Int, false);
            let mut expected = [0u32; 8];
            for (i, slot) in expected.iter_mut().enumerate() {
                *slot = st.gpr[i] as u32;
                e.reg_write(GPR_REGS[i], u64::from(*slot));
                e.xmm_write(XMM_REGS[i], st.xmm[i]);
            }
            for chunk in scratch.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            e.memory.write(PAGE + 0x400, &scratch).unwrap();
            e.reg_write(Register::RFLAGS, st.rflags);
            e.cpu.mxcsr = st.mxcsr;
            let mut vectors = VectorFrame {
                input: st.xmm[..8].try_into().unwrap(),
                requested: st.mxcsr,
                ..Default::default()
            };
            let native = form.op.observe(&expected, st.rflags as u32, &mut vectors);
            assert_eq!(
                vectors.before, vectors.input,
                "{} draw {draw}: native XMM setup",
                form.name
            );
            assert_eq!(
                vectors.pre_mxcsr, st.mxcsr,
                "{} draw {draw}: native MXCSR setup",
                form.name
            );
            let mut guest_xmm = [0u128; 8];
            expected[3] = native.ebx;
            if let Some(other) = native.ecx {
                expected[1] = other;
            }
            let end = CODE + code.len() as u64;
            e.emu_start(CODE, end, 0, 1).unwrap();
            assert_eq!(
                e.reg_read(Register::RIP),
                end,
                "{} draw {draw}: RIP",
                form.name
            );
            for i in 0..8 {
                assert_eq!(
                    e.reg_read(GPR_REGS[i]),
                    u64::from(expected[i]),
                    "{} draw {draw}: {:?}",
                    form.name,
                    GPR_REGS[i]
                );
                guest_xmm[i] = e.xmm_read(XMM_REGS[i]);
                assert_eq!(
                    vectors.before[i], vectors.after[i],
                    "{} draw {draw}: native XMM{i}",
                    form.name
                );
                assert_eq!(
                    guest_xmm[i], vectors.after[i],
                    "{} draw {draw}: XMM{i}",
                    form.name
                );
            }
            for i in 8..16 {
                assert_eq!(
                    e.reg_read(GPR_REGS[i]),
                    0,
                    "{} draw {draw}: absent GPR{i}",
                    form.name
                );
                assert_eq!(
                    e.xmm_read(XMM_REGS[i]),
                    0,
                    "{} draw {draw}: absent XMM{i}",
                    form.name
                );
            }
            let flags = e.reg_read(Register::RFLAGS);
            assert_eq!(
                flags & form.flags,
                u64::from(native.flags) & form.flags,
                "{} draw {draw}: defined flags",
                form.name
            );
            assert_eq!(
                flags & DF,
                u64::from(native.flags) & DF,
                "{} draw {draw}: DF",
                form.name
            );
            assert_eq!(
                vectors.post_mxcsr, vectors.pre_mxcsr,
                "{} draw {draw}: native MXCSR",
                form.name
            );
            assert_eq!(
                e.cpu.mxcsr, vectors.post_mxcsr,
                "{} draw {draw}: MXCSR",
                form.name
            );
            e.memory.read(PAGE + 0x400, &mut after).unwrap();
            assert!(
                scratch == after,
                "{} draw {draw}: scratch changed",
                form.name
            );
            if emit_rows {
                // Encode both XMM comparisons losslessly as XOR deltas.
                print!(
                    "BMI32V {id} {draw} {:x} {:x} {:x}",
                    vectors.pre_mxcsr, vectors.post_mxcsr, e.cpu.mxcsr
                );
                for v in vectors.before {
                    print!(" {v:032x}");
                }
                for (a, b) in vectors.before.iter().zip(vectors.after) {
                    print!(" {:x}", a ^ b);
                }
                for (a, b) in vectors.after.iter().zip(guest_xmm) {
                    print!(" {:x}", a ^ b);
                }
                println!();
                print!("BMI32 {id} {draw}");
                for &v in &st.gpr[..8] {
                    print!(" {:08x}", v as u32);
                }
                println!(
                    " {:x} {:08x} {:08x} {:x} {:x}",
                    st.rflags,
                    expected[3],
                    expected[1],
                    flags & (form.flags | DF),
                    e.reg_read(Register::RIP)
                );
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 13 * draws);
    eprintln!("Win32 BMI: 13 forms x {draws} draws = {checked} hardware comparisons");
}
