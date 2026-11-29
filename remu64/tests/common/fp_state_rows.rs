//! Numerical rows for pre-timing state checks. The four historical Unicorn
//! traces contain no XMM or MXCSR observations; these are not peer goldens.
use super::*;

const N: u64 = 1 << 52; // binary64 minimum normal
const SIGN: u64 = 1 << 63;
const ONE: u64 = 0x3ff0_0000_0000_0000;
const HIGH: u64 = 0x1357_9bdf_2468_ace0;
const CSR: u32 = 0x1f84; // nearest; pre-existing divide-by-zero sticky bit
const FTZ: u32 = 1 << 15;
const UP: u32 = 2 << 13;

#[derive(Clone, Copy)]
struct Row {
    id: &'static str,
    opcode: u8, // only legacy MULSD or DIVSD xmm0,xmm1
    lhs: u64,
    rhs: u64,
    csr: u32,
    want: u64,
    raised: u32,
}

fn rows() -> [Row; 8] {
    let mul = |id, lhs, rhs, csr, want, raised| Row {
        id,
        opcode: 0x59,
        lhs,
        rhs,
        csr,
        want,
        raised,
    };
    let div = |id, csr, want| Row {
        id,
        opcode: 0x5e,
        lhs: ONE,
        rhs: 0x4008_0000_0000_0000,
        csr,
        want,
        raised: 0x20,
    };
    [
        div("third_nearest", CSR, 0x3fd5_5555_5555_5555),
        div("third_up", CSR | UP, 0x3fd5_5555_5555_5556),
        mul("exact_tiny", SIGN | N, ONE - N, CSR, SIGN | (N / 2), 0),
        mul("flush_exact", SIGN | N, ONE - N, CSR | FTZ, SIGN, 0x30),
        mul("round_up_to_normal", N, ONE - 1, CSR, N, 0x30),
        mul("flush_tiny_before_round", N, ONE - 1, CSR | FTZ, 0, 0x30),
        mul("same_normal_not_tiny", N + 1, ONE - 2, CSR | FTZ, N, 0x20),
        mul(
            "invalid_zero_times_inf",
            0,
            0x7ff0_0000_0000_0000,
            CSR,
            0xfff8_0000_0000_0000,
            1,
        ),
    ]
}

fn pair(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

#[test]
fn remu64_simd_state_frontier() {
    verify_rows(false);
}

#[test]
fn guest_memory_round_trips_simd_status() {
    verify_rows(true);
}

fn verify_rows(guest_csr: bool) {
    for row in rows() {
        let mut e = Engine::new(EngineMode::Mode64);
        let code = [0xf2, 0x0f, row.opcode, 0xc1];
        e.memory
            .map(CODE, PAGE, Permission::READ | Permission::EXEC)
            .unwrap();
        e.memory.write_code(CODE, &code).unwrap();
        e.ymm_write(Register::YMM0, [pair(row.lhs, HIGH), u128::MAX]);
        e.ymm_write(Register::YMM1, [pair(row.rhs, !HIGH), 0x5678]);
        e.reg_write(Register::RFLAGS, 0xed7);
        if guest_csr {
            // Keep the arithmetic at CODE in both profiles. LDMXCSR from DATA
            // and STMXCSR to DATA+4 are fixed RIP-relative instructions.
            e.memory
                .map(DATA, PAGE, Permission::READ | Permission::WRITE)
                .unwrap();
            e.memory.write_u32(DATA, row.csr).unwrap();
            e.memory.write_u32(DATA + 4, 0xdeadbeef).unwrap();
            for (at, modrm, address) in [(CODE + 16, 0x15, DATA), (CODE + 4, 0x1d, DATA + 4)] {
                let mut op = vec![0x0f, 0xae, modrm];
                op.extend_from_slice(&i32::try_from(address - at - 7).unwrap().to_le_bytes());
                e.memory.write_code(at, &op).unwrap();
            }
            e.emu_start(CODE + 16, CODE + 23, 0, 1).unwrap();
            assert_eq!(e.cpu.mxcsr, row.csr, "{}: load", row.id);
        } else {
            e.cpu.mxcsr = row.csr;
        }
        let end = CODE + code.len() as u64;
        e.emu_start(CODE, end, 0, 1).unwrap();
        let dst = e.ymm_read(Register::YMM0);
        let src = e.ymm_read(Register::YMM1);
        assert_eq!(
            (dst, src),
            (
                [pair(row.want, HIGH), u128::MAX],
                [pair(row.rhs, !HIGH), 0x5678]
            ),
            "{}",
            row.id
        );
        assert_eq!(
            (e.cpu.rip, e.cpu.mxcsr, e.reg_read(Register::RFLAGS) & 0xed5),
            (end, row.csr | row.raised, 0xed5),
            "{}",
            row.id
        );
        if guest_csr {
            e.emu_start(end, end + 7, 0, 1).unwrap();
            assert_eq!(
                (
                    e.cpu.rip,
                    e.memory.read_u32(DATA).unwrap(),
                    e.memory.read_u32(DATA + 4).unwrap()
                ),
                (end + 7, row.csr, row.csr | row.raised),
                "{}: guest store",
                row.id
            );
            continue;
        }
        println!(
            "backend=remu64 id={} code=f20f{:02x}c1 lhs={:016x} rhs={:016x} mxcsr_in={:04x} xmm0={:032x} xmm1={:032x} mxcsr_out={:04x} rip={:x} peer=unmeasured",
            row.id, row.opcode, row.lhs, row.rhs, row.csr, dst[0], src[0], e.cpu.mxcsr, e.cpu.rip
        );
    }
}

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
#[test]
fn native_sse2_checks_the_same_xmm_and_mxcsr_fields() {
    // Each block is one fixed instruction, never input-supplied code. The
    // thread's original MXCSR is restored before any Rust code can resume.
    for row in rows() {
        let lhs = pair(row.lhs, HIGH);
        let rhs = pair(row.rhs, !HIGH);
        let mut out = [0u128; 2];
        let inputs = [lhs, rhs];
        // Three pointers also fit the i686 register file: saved, input and output
        // MXCSR are consecutive u32s, and each XMM image is 16 bytes.
        let mut status = [0, row.csr, 0];
        macro_rules! measure {
            ($op:literal) => {{
                // SAFETY: this target has SSE2; all memory operands below
                // refer to live, suitably sized objects (unaligned vector moves).
                // Only supported RC/FTZ and status bits, exceptions masked.
                unsafe { core::arch::asm!(
                    "stmxcsr [{status}]", "ldmxcsr [{status}+4]",
                    "movdqu xmm0,[{inputs}]", "movdqu xmm1,[{inputs}+16]",
                    $op,
                    "movdqu [{out}],xmm0", "movdqu [{out}+16],xmm1",
                    "stmxcsr [{status}+8]", "ldmxcsr [{status}]",
                    status=in(reg) status.as_mut_ptr(), inputs=in(reg) inputs.as_ptr(),
                    out=in(reg) out.as_mut_ptr(),
                    out("xmm0") _, out("xmm1") _, options(nostack)
                ) };
            }};
        }
        match row.opcode {
            0x59 => measure!("mulsd xmm0,xmm1"),
            0x5e => measure!("divsd xmm0,xmm1"),
            _ => unreachable!(),
        }
        assert_eq!(
            (out, status[2]),
            ([pair(row.want, HIGH), rhs], row.csr | row.raised),
            "{}",
            row.id
        );
    }
}
