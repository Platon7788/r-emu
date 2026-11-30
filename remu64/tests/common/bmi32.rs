//! Independent Win32 reference for the 13 fixed register BMI instructions.
//! Each CPU instruction is compiled into this test, not read from guest memory.
//! The data generator and the full-size scratch draw come from the differential
//! schedule. Only the unused stack *address* is relocated. The reference measures
//! arithmetic destinations and status flags; the other guest fields are checked
//! against their input, not presented as native snapshots.
use super::engine;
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
    hw: fn(u32, u32, u32, u32) -> (u32, u32, u32),
}

// EAX/ECX carry two inputs; EDX is MULX's implicit multiplicand.
// Never load guest ESP, user control flags or addresses on the host.
// EDI starts as a bounded flag word; restore the actual host flags afterwards.
macro_rules! fixed {
    ($op:literal) => {
        |mut a, mut c, d, seed| {
            let mut f = 0x202 | (seed & ARITH_FLAGS as u32);
            // SAFETY: the test checked BMI1/2; each literal is nonfaulting
            // register arithmetic. Stack traffic is balanced within this block.
            unsafe {
                core::arch::asm!("pushfd", "push edi", "popfd", $op,
                    "pushfd", "pop edi", "popfd",
                    inout("eax") a, inout("ecx") c, in("edx") d, inout("edi") f,
                    options(preserves_flags));
            }
            (a,c,f)
        }
    };
}

fn forms() -> [Form; 13] {
    [
        Form {
            name: "andn ebx,eax,ecx",
            flags: RESULT_FLAGS,
            encode: |a| a.andn(ebx, eax, ecx),
            hw: fixed!("andn eax, eax, ecx"),
        },
        Form {
            name: "bextr ebx,eax,ecx",
            flags: BEXTR_FLAGS,
            encode: |a| a.bextr(ebx, eax, ecx),
            hw: fixed!("bextr eax, eax, ecx"),
        },
        Form {
            name: "blsi ebx,eax",
            flags: RESULT_FLAGS,
            encode: |a| a.blsi(ebx, eax),
            hw: fixed!("blsi eax, eax"),
        },
        Form {
            name: "blsmsk ebx,eax",
            flags: RESULT_FLAGS,
            encode: |a| a.blsmsk(ebx, eax),
            hw: fixed!("blsmsk eax, eax"),
        },
        Form {
            name: "blsr ebx,eax",
            flags: RESULT_FLAGS,
            encode: |a| a.blsr(ebx, eax),
            hw: fixed!("blsr eax, eax"),
        },
        Form {
            name: "bzhi ebx,eax,ecx",
            flags: RESULT_FLAGS,
            encode: |a| a.bzhi(ebx, eax, ecx),
            hw: fixed!("bzhi eax, eax, ecx"),
        },
        Form {
            name: "mulx ebx,ecx,esi",
            flags: ALL,
            encode: |a| a.mulx(ebx, ecx, esi),
            hw: fixed!("mulx eax, ecx, ecx"),
        },
        Form {
            name: "pdep ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.pdep(ebx, eax, ecx),
            hw: fixed!("pdep eax, eax, ecx"),
        },
        Form {
            name: "pext ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.pext(ebx, eax, ecx),
            hw: fixed!("pext eax, eax, ecx"),
        },
        Form {
            name: "rorx ebx,eax,37",
            flags: ALL,
            encode: |a| a.rorx(ebx, eax, 37i32),
            hw: fixed!("rorx eax, eax, 37"),
        },
        Form {
            name: "sarx ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.sarx(ebx, eax, ecx),
            hw: fixed!("sarx eax, eax, ecx"),
        },
        Form {
            name: "shlx ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.shlx(ebx, eax, ecx),
            hw: fixed!("shlx eax, eax, ecx"),
        },
        Form {
            name: "shrx ebx,eax,ecx",
            flags: ALL,
            encode: |a| a.shrx(ebx, eax, ecx),
            hw: fixed!("shrx eax, eax, ecx"),
        },
    ]
}

fn case_seed(name: &str) -> u64 {
    DEFAULT_SEED
        ^ name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

#[test]
fn register_forms_match_win32_silicon() {
    let features = [
        (
            "BMI1",
            std::is_x86_feature_detected!("bmi1"),
            "REMU64_REQUIRE_BMI1",
        ),
        (
            "BMI2",
            std::is_x86_feature_detected!("bmi2"),
            "REMU64_REQUIRE_BMI2",
        ),
    ];
    for (name, present, strict) in &features {
        assert!(
            *present || std::env::var(strict).as_deref() != Ok("1"),
            "required {name} is absent"
        );
    }
    if features.iter().any(|(_, present, _)| !present) {
        eprintln!("Win32 BMI reference needs BMI1 and BMI2");
        return;
    }
    let mut e = engine(EngineMode::Mode32);
    let mut scratch = [0u8; SCRATCH];
    let mut after = [0u8; SCRATCH];
    let emit_rows = std::env::var_os("REMU64_PRINT_BMI32_ROWS").is_some();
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
        let mut rng = Rng::new(case_seed(form.name));
        for draw in 0..DRAWS {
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
            let mulx = form.name == "mulx ebx,ecx,esi";
            let (high, low, f) = (form.hw)(
                expected[0],
                expected[if mulx { 6 } else { 1 }],
                expected[2],
                st.rflags as u32,
            );
            expected[3] = high;
            if mulx {
                expected[1] = low;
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
                assert_eq!(
                    e.xmm_read(XMM_REGS[i]),
                    st.xmm[i],
                    "{} draw {draw}: XMM{i}",
                    form.name
                );
            }
            let flags = e.reg_read(Register::RFLAGS);
            assert_eq!(
                flags & form.flags,
                u64::from(f) & form.flags,
                "{} draw {draw}: defined flags",
                form.name
            );
            assert_eq!(flags & DF, st.rflags & DF, "{} draw {draw}: DF", form.name);
            assert_eq!(e.cpu.mxcsr, st.mxcsr, "{} draw {draw}: MXCSR", form.name);
            e.memory.read(PAGE + 0x400, &mut after).unwrap();
            assert!(
                scratch == after,
                "{} draw {draw}: scratch changed",
                form.name
            );
            if emit_rows {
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
    assert_eq!(checked, 13 * DRAWS);
    eprintln!("Win32 BMI: 13 forms x {DRAWS} draws = {checked} hardware comparisons");
}
