//! MMX, against the hardware (task MMX 3.4; `openspec/changes/mmx`).
//!
//! The oracle's stub transfers GPRs, XMM, MXCSR and RFLAGS and no x87 state,
//! and `MMi` lives in the x87 register file, so every case here is a sequence,
//! as `x87.rs`'s are: `MOVDQ2Q` brings the drawn `XMM0`/`XMM1` into `MM0`/`MM1`,
//! the instruction under test runs, `MOVQ2DQ` brings `MM0` back into `XMM0`
//! where both engines' results are compared, and `FNSTENV` writes the control,
//! status and tag words into the scratch page, which is compared byte for
//! byte. The stub's `FNINIT` makes TOP 0 and every tag empty on both sides, so
//! that last store is what shows the transition every MMX instruction makes:
//! TOP 0 and every register in use, or, for `EMMS`, every tag empty.
//!
//! Each instruction is run in the register shape and, where it has one, the
//! memory shape (`[rsp + X87_SRC_B]`, where the harness plants the drawn
//! `XMM1`). The memory forms of `CVTPI2PS`/`CVTPI2PD` make no transition, as
//! measured on the host (`proposal.md`); their `FNSTENV` shows the `FNINIT`
//! state.
//!
//! A pending unmasked x87 exception before an MMX instruction (#MF), and
//! whether a faulting memory operand transitions first (task 1.3), are the
//! last two tests here; both run on the x87 image and the VEH path.
//!
//! `CODE32`: the sequences are never a case's own subject, so the twin rule
//! cannot compose with them. [`mmx_alone_with_an_x87_image`] runs every
//! encoding again as a case's whole blob, between an `FRSTOR` of a drawn x87
//! image and an `FNSAVE` the scratch-page comparison holds (task MMX 4.1,
//! `x87_image.rs`), and those are the twins the `CODE32` rows compose with.

use iced_x86::code_asm::*;

use remu64::AccessKind;

use crate::state::{RCX_INDEX, RDI_INDEX};
use crate::{Case, Harness, X87_DST, X87_ENV, X87_SRC_B, asm};

/// `FNSTENV`, then the fields no comparison can hold: the reserved upper halves
/// of the three state words (this host fills them with ones, remu64 with
/// zeros; the SDM reserves them) and the address fields, which are each
/// engine's own addresses. The control, status and tag words stay.
fn env(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fnstenv(ptr(rsp + X87_ENV))?;
    crate::x87::erase_env_and_fip(a, X87_ENV, true)
}

/// Every `MM` register holds a known value before the instruction runs.
/// `FNSTENV` derives the tags of a register in use from its contents, and a
/// register no case wrote holds whatever the host's last run left in it.
fn fill(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.movdq2q(mm0, xmm0)?;
    a.movdq2q(mm1, xmm1)?;
    for r in [mm2, mm3, mm4, mm5, mm6, mm7] {
        a.pxor(r, r)?;
    }
    Ok(())
}

type Op = fn(&mut CodeAssembler) -> Result<(), IcedError>;
/// An instruction with its immediate count.
type OpImm = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;

/// `MM0` <- `XMM0`, `MM1` <- `XMM1`, then `op`, then `XMM0` <- `MM0` and the
/// x87 environment into the scratch page.
fn around(op: Op) -> Vec<u8> {
    asm(|a| {
        fill(a)?;
        op(a)?;
        a.movq2dq(xmm0, mm0)?;
        env(a)
    })
}

fn packed(name: &str, lanes: u32, op: Op) -> Case {
    Case::packed(name, lanes, around(op))
}

fn from_memory(name: &str, lanes: u32, op: Op) -> Case {
    Case::packed(name, lanes, around(op)).from_memory()
}

macro_rules! both {
    ($cases:ident, $name:literal, $lanes:literal, $m:ident) => {
        $cases.push(packed(concat!($name, " mm,mm"), $lanes, |a| a.$m(mm0, mm1)));
        $cases.push(from_memory(concat!($name, " mm,m64"), $lanes, |a| {
            a.$m(mm0, qword_ptr(rsp + X87_SRC_B))
        }));
    };
}

/// `MM0` <- `XMM0`, `MM1` <- `XMM1`, then `FNINIT; FLD1; FLDZ` — TOP 6, two
/// tags in use and six empty — then `op`, and the x87 environment stored at
/// once, before anything else MMX can make the transition for it. Every case
/// above starts from a state the transition does not change (TOP 0, every
/// register in use), so it cannot see whether an instruction made it; these
/// can, and the tag word they store is the one the hardware derives from the
/// registers' contents. `XMM0` <- `MM0` follows, for the value.
fn visible(op: Op) -> Vec<u8> {
    asm(|a| {
        fill(a)?;
        a.fninit()?;
        a.fld1()?;
        a.fldz()?;
        op(a)?;
        env(a)?;
        a.movq2dq(xmm0, mm0)
    })
}

/// The transition, one case per path the engine takes to it: an `MM`
/// destination, a general register, memory, an `XMM` destination from an
/// `MM` source, the two conversions each way, `MASKMOVQ`, and the two that
/// must *not* transition — `EMMS`, which empties the tags instead, and the
/// memory forms of `CVTPI2PS`/`CVTPI2PD`, which touch no `MM` register.
#[test]
fn mmx_transition_is_visible() {
    let c = vec![
        Case::new("transition: paddb mm,mm", visible(|a| a.paddb(mm0, mm1))),
        Case::new(
            "transition: paddb mm,m64",
            visible(|a| a.paddb(mm0, qword_ptr(rsp + X87_SRC_B))),
        ),
        Case::new("transition: movd r32,mm", visible(|a| a.movd(ecx, mm1))),
        Case::new(
            "transition: movq m64,mm",
            visible(|a| a.movq(qword_ptr(rsp + X87_DST), mm1)),
        ),
        Case::new(
            "transition: movq2dq xmm,mm",
            visible(|a| a.movq2dq(xmm2, mm1)),
        ),
        Case::new(
            "transition: pmovmskb r32,mm",
            visible(|a| a.pmovmskb(ecx, mm1)),
        ),
        Case::new(
            "transition: pextrw r32,mm,1",
            visible(|a| a.pextrw(ecx, mm1, 1)),
        ),
        Case::new(
            "transition: cvtps2pi mm,xmm",
            visible(|a| a.cvtps2pi(mm0, xmm1)),
        ),
        Case::new(
            "transition: cvttpd2pi mm,m128",
            visible(|a| a.cvttpd2pi(mm0, xmmword_ptr(rsp + X87_SRC_B))),
        ),
        Case::new(
            "transition: cvtpi2ps xmm,mm",
            visible(|a| a.cvtpi2ps(xmm2, mm1)),
        ),
        Case::new(
            "transition: cvtpi2pd xmm,mm",
            visible(|a| a.cvtpi2pd(xmm2, mm1)),
        ),
        Case::new(
            "no transition: cvtpi2ps xmm,m64",
            visible(|a| a.cvtpi2ps(xmm2, qword_ptr(rsp + X87_SRC_B))),
        ),
        Case::new(
            "no transition: cvtpi2pd xmm,m64",
            visible(|a| a.cvtpi2pd(xmm2, qword_ptr(rsp + X87_SRC_B))),
        ),
        Case::new("emms empties the tags", visible(|a| a.emms())),
        Case::new("transition: maskmovq", visible(|a| a.maskmovq(mm0, mm1)))
            .pointing(RDI_INDEX, X87_DST),
    ];
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

#[test]
fn mmx_arithmetic_and_logic() {
    let mut c = Vec::new();
    both!(c, "paddb", 8, paddb);
    both!(c, "paddw", 16, paddw);
    both!(c, "paddd", 32, paddd);
    both!(c, "paddq", 64, paddq);
    both!(c, "psubb", 8, psubb);
    both!(c, "psubw", 16, psubw);
    both!(c, "psubd", 32, psubd);
    both!(c, "psubq", 64, psubq);
    both!(c, "paddsb", 8, paddsb);
    both!(c, "paddsw", 16, paddsw);
    both!(c, "paddusb", 8, paddusb);
    both!(c, "paddusw", 16, paddusw);
    both!(c, "psubsb", 8, psubsb);
    both!(c, "psubsw", 16, psubsw);
    both!(c, "psubusb", 8, psubusb);
    both!(c, "psubusw", 16, psubusw);
    both!(c, "pand", 64, pand);
    both!(c, "pandn", 64, pandn);
    both!(c, "por", 64, por);
    both!(c, "pxor", 64, pxor);
    both!(c, "pcmpeqb", 8, pcmpeqb);
    both!(c, "pcmpeqw", 16, pcmpeqw);
    both!(c, "pcmpeqd", 32, pcmpeqd);
    both!(c, "pcmpgtb", 8, pcmpgtb);
    both!(c, "pcmpgtw", 16, pcmpgtw);
    both!(c, "pcmpgtd", 32, pcmpgtd);
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

#[test]
fn mmx_multiplies_averages_and_extremes() {
    let mut c = Vec::new();
    both!(c, "pmullw", 16, pmullw);
    both!(c, "pmulhw", 16, pmulhw);
    both!(c, "pmulhuw", 16, pmulhuw);
    both!(c, "pmulhrsw", 16, pmulhrsw);
    both!(c, "pmuludq", 64, pmuludq);
    both!(c, "pmaddwd", 32, pmaddwd);
    both!(c, "pmaddubsw", 16, pmaddubsw);
    both!(c, "pavgb", 8, pavgb);
    both!(c, "pavgw", 16, pavgw);
    both!(c, "pmaxsw", 16, pmaxsw);
    both!(c, "pminsw", 16, pminsw);
    both!(c, "pmaxub", 8, pmaxub);
    both!(c, "pminub", 8, pminub);
    both!(c, "psadbw", 16, psadbw);
    both!(c, "pabsb", 8, pabsb);
    both!(c, "pabsw", 16, pabsw);
    both!(c, "pabsd", 32, pabsd);
    both!(c, "psignb", 8, psignb);
    both!(c, "psignw", 16, psignw);
    both!(c, "psignd", 32, psignd);
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

#[test]
fn mmx_cross_lane() {
    let mut c = Vec::new();
    both!(c, "phaddw", 16, phaddw);
    both!(c, "phaddd", 32, phaddd);
    both!(c, "phaddsw", 16, phaddsw);
    both!(c, "phsubw", 16, phsubw);
    both!(c, "phsubd", 32, phsubd);
    both!(c, "phsubsw", 16, phsubsw);
    both!(c, "pshufb", 8, pshufb);
    both!(c, "packsswb", 8, packsswb);
    both!(c, "packssdw", 16, packssdw);
    both!(c, "packuswb", 8, packuswb);
    both!(c, "punpckhbw", 8, punpckhbw);
    both!(c, "punpckhwd", 16, punpckhwd);
    both!(c, "punpckhdq", 32, punpckhdq);
    c.push(packed("punpcklbw mm,mm", 8, |a| a.punpcklbw(mm0, mm1)));
    c.push(packed("punpcklwd mm,mm", 16, |a| a.punpcklwd(mm0, mm1)));
    c.push(packed("punpckldq mm,mm", 32, |a| a.punpckldq(mm0, mm1)));
    c.push(from_memory("punpcklbw mm,m32", 8, |a| {
        a.punpcklbw(mm0, dword_ptr(rsp + X87_SRC_B))
    }));
    c.push(from_memory("punpcklwd mm,m32", 16, |a| {
        a.punpcklwd(mm0, dword_ptr(rsp + X87_SRC_B))
    }));
    c.push(from_memory("punpckldq mm,m32", 32, |a| {
        a.punpckldq(mm0, dword_ptr(rsp + X87_SRC_B))
    }));
    let imms: [(&str, Op, Op); 5] = [
        (
            "0",
            |a| a.palignr(mm0, mm1, 0),
            |a| a.pshufw(mm0, mm1, 0x1B),
        ),
        (
            "3",
            |a| a.palignr(mm0, mm1, 3),
            |a| a.pshufw(mm0, mm1, 0xE4),
        ),
        (
            "8",
            |a| a.palignr(mm0, mm1, 8),
            |a| a.pshufw(mm0, mm1, 0x00),
        ),
        (
            "13",
            |a| a.palignr(mm0, mm1, 13),
            |a| a.pshufw(mm0, mm1, 0x93),
        ),
        (
            "16",
            |a| a.palignr(mm0, mm1, 16),
            |a| a.pshufw(mm0, mm1, 0xFF),
        ),
    ];
    for (imm, palignr, pshufw) in imms {
        // A count of 16 or more shifts everything out: the answer is zero
        // for every draw, which the packed reach checks rightly call weak.
        c.push(if imm == "16" {
            Case::new(format!("palignr mm,mm,{imm}"), around(palignr))
        } else {
            packed(&format!("palignr mm,mm,{imm}"), 8, palignr)
        });
        c.push(packed(&format!("pshufw mm,mm (row {imm})"), 16, pshufw));
    }
    c.push(from_memory("palignr mm,m64,5", 8, |a| {
        a.palignr(mm0, qword_ptr(rsp + X87_SRC_B), 5)
    }));
    c.push(from_memory("pshufw mm,m64,0x4E", 16, |a| {
        a.pshufw(mm0, qword_ptr(rsp + X87_SRC_B), 0x4E)
    }));
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

/// A logical shift by the lane width or more answers zero for every draw: a
/// real edge, compared byte for byte, but not a packed case, whose reach
/// checks would rightly call a constant answer weak input.
fn shift_case(name: String, lanes: u32, bytes: Vec<u8>, count: u64) -> Case {
    let logical = !name.starts_with("psra");
    if logical && count >= u64::from(lanes) {
        Case::new(name, bytes)
    } else {
        Case::packed(name, lanes, bytes)
    }
}

#[test]
fn mmx_shifts() {
    let mut c = Vec::new();
    // Counts from a register: the drawn quadword, which is almost always past
    // every lane, and then pinned counts at the edges through RCX.
    both!(c, "psllw", 16, psllw);
    both!(c, "pslld", 32, pslld);
    both!(c, "psllq", 64, psllq);
    both!(c, "psrlw", 16, psrlw);
    both!(c, "psrld", 32, psrld);
    both!(c, "psrlq", 64, psrlq);
    both!(c, "psraw", 16, psraw);
    both!(c, "psrad", 32, psrad);
    let by_rcx: [(&str, u32, Op); 8] = [
        ("psllw", 16, |a| a.psllw(mm0, mm1)),
        ("pslld", 32, |a| a.pslld(mm0, mm1)),
        ("psllq", 64, |a| a.psllq(mm0, mm1)),
        ("psrlw", 16, |a| a.psrlw(mm0, mm1)),
        ("psrld", 32, |a| a.psrld(mm0, mm1)),
        ("psrlq", 64, |a| a.psrlq(mm0, mm1)),
        ("psraw", 16, |a| a.psraw(mm0, mm1)),
        ("psrad", 32, |a| a.psrad(mm0, mm1)),
    ];
    for (name, lanes, op) in by_rcx {
        for count in [1u64, u64::from(lanes) - 1, u64::from(lanes), 0x1_0000_0001] {
            let bytes = asm(|a| {
                fill(a)?;
                a.movq(mm1, rcx)?;
                op(a)?;
                a.movq2dq(xmm0, mm0)?;
                env(a)
            });
            let name = format!("{name} mm,mm count {count:#x}");
            c.push(shift_case(name, lanes, bytes, count).pin_gpr(RCX_INDEX, count));
        }
    }
    let imm: [(&str, u32, OpImm); 8] = [
        ("psllw", 16, |a, n| a.psllw(mm0, n)),
        ("pslld", 32, |a, n| a.pslld(mm0, n)),
        ("psllq", 64, |a, n| a.psllq(mm0, n)),
        ("psrlw", 16, |a, n| a.psrlw(mm0, n)),
        ("psrld", 32, |a, n| a.psrld(mm0, n)),
        ("psrlq", 64, |a, n| a.psrlq(mm0, n)),
        ("psraw", 16, |a, n| a.psraw(mm0, n)),
        ("psrad", 32, |a, n| a.psrad(mm0, n)),
    ];
    for (name, lanes, op) in imm {
        for n in [0, 1, lanes - 1, lanes, 255] {
            let bytes = asm(|a| {
                fill(a)?;
                op(a, n)?;
                a.movq2dq(xmm0, mm0)?;
                env(a)
            });
            c.push(shift_case(
                format!("{name} mm,{n}"),
                lanes,
                bytes,
                u64::from(n),
            ));
        }
    }
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

/// The moves, in every direction, and the word inserts and extracts. Results
/// that land in a general register or in memory are compared there.
#[test]
fn mmx_transfers() {
    let seq = |f: Op| {
        asm(|a| {
            fill(a)?;
            f(a)?;
            a.movq2dq(xmm0, mm0)?;
            env(a)
        })
    };
    let to_gpr = |name: &str, f: Op| Case::new(name, seq(f));
    let mut c = vec![
        packed("movq mm,mm (0F 6F)", 64, |a| a.movq(mm0, mm1)),
        // 0F 7F /r with a register destination: `movq mm0, mm1` the other way.
        packed("movq mm,mm (0F 7F)", 64, |a| a.db(&[0x0F, 0x7F, 0xC8])),
        from_memory("movq mm,m64", 64, |a| {
            a.movq(mm0, qword_ptr(rsp + X87_SRC_B))
        }),
        to_gpr("movq m64,mm", |a| a.movq(qword_ptr(rsp + X87_DST), mm1)),
        to_gpr("movntq m64,mm", |a| a.movntq(qword_ptr(rsp + X87_DST), mm1)),
        to_gpr("movd mm,r32", |a| a.movd(mm0, ecx)),
        to_gpr("movd r32,mm", |a| a.movd(ecx, mm1)),
        to_gpr("movq mm,r64", |a| a.movq(mm0, rcx)),
        to_gpr("movq r64,mm", |a| a.movq(rcx, mm1)),
        from_memory("movd mm,m32", 32, |a| {
            a.movd(mm0, dword_ptr(rsp + X87_SRC_B))
        }),
        to_gpr("movd m32,mm", |a| a.movd(dword_ptr(rsp + X87_DST), mm1)),
        to_gpr("pmovmskb r32,mm", |a| a.pmovmskb(ecx, mm1)),
        to_gpr("pmovmskb r64,mm", |a| a.pmovmskb(rcx, mm1)),
        to_gpr("emms", |a| a.emms()),
        to_gpr("maskmovq", |a| a.maskmovq(mm0, mm1)).pointing(RDI_INDEX, X87_DST),
    ];
    for pick in 0..4u32 {
        c.push(to_gpr(
            &format!("pextrw r32,mm,{pick}"),
            match pick {
                0 => |a| a.pextrw(ecx, mm1, 0),
                1 => |a| a.pextrw(ecx, mm1, 1),
                2 => |a| a.pextrw(ecx, mm1, 2),
                _ => |a| a.pextrw(ecx, mm1, 7),
            },
        ));
        c.push(to_gpr(
            &format!("pinsrw mm,r32,{pick}"),
            match pick {
                0 => |a| a.pinsrw(mm0, ecx, 0),
                1 => |a| a.pinsrw(mm0, ecx, 1),
                2 => |a| a.pinsrw(mm0, ecx, 2),
                _ => |a| a.pinsrw(mm0, ecx, 7),
            },
        ));
    }
    // The REX.W spellings: PEXTRW zero-extends into all 64 bits, PINSRW reads
    // the low word of a 64-bit register. Index 5 picks a lane the 32-bit
    // spellings above do not.
    c.push(to_gpr("pextrw r64,mm,5", |a| a.pextrw(rcx, mm1, 5)));
    c.push(to_gpr("pinsrw mm,r64,5", |a| a.pinsrw(mm0, rcx, 5)));
    c.push(from_memory("pinsrw mm,m16,2", 16, |a| {
        a.pinsrw(mm0, word_ptr(rsp + X87_SRC_B), 2)
    }));
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

/// The conversions between `MM` integers and SSE floats, rounded by MXCSR.
/// `MOVQ2DQ` brings an `MM` result into `XMM0`, so the packed checks read it.
#[test]
fn mmx_conversions() {
    let to_xmm = |name: &str, lanes: u32, op: Op| {
        let bytes = asm(|a| {
            a.movdq2q(mm1, xmm1)?;
            op(a)?;
            env(a)
        });
        Case::float(name, lanes, bytes).integer_sources()
    };
    let to_mm = |name: &str, lanes: u32, op: Op| {
        let bytes = asm(|a| {
            fill(a)?;
            op(a)?;
            a.movq2dq(xmm0, mm0)?;
            env(a)
        });
        Case::float(name, lanes, bytes)
    };
    let c = vec![
        to_xmm("cvtpi2ps xmm,mm", 32, |a| a.cvtpi2ps(xmm0, mm1)),
        to_xmm("cvtpi2ps xmm,m64", 32, |a| {
            a.cvtpi2ps(xmm0, qword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
        to_xmm("cvtpi2pd xmm,mm", 64, |a| a.cvtpi2pd(xmm0, mm1)),
        to_xmm("cvtpi2pd xmm,m64", 64, |a| {
            a.cvtpi2pd(xmm0, qword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
        to_mm("cvtps2pi mm,xmm", 32, |a| a.cvtps2pi(mm0, xmm1)),
        to_mm("cvtps2pi mm,m64", 32, |a| {
            a.cvtps2pi(mm0, qword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
        to_mm("cvttps2pi mm,xmm", 32, |a| a.cvttps2pi(mm0, xmm1)),
        to_mm("cvttps2pi mm,m64", 32, |a| {
            a.cvttps2pi(mm0, qword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
        to_mm("cvtpd2pi mm,xmm", 64, |a| a.cvtpd2pi(mm0, xmm1)),
        to_mm("cvtpd2pi mm,m128", 64, |a| {
            a.cvtpd2pi(mm0, xmmword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
        to_mm("cvttpd2pi mm,xmm", 64, |a| a.cvttpd2pi(mm0, xmm1)),
        to_mm("cvttpd2pi mm,m128", 64, |a| {
            a.cvttpd2pi(mm0, xmmword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    ];
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

/// Every MMX encoding as a case's **whole blob**, between an `FRSTOR` of a
/// drawn x87 image and an `FNSAVE` (`x87_image.rs`). The sequences above build
/// their operands through `XMM` and so are never a case's own subject; these
/// are, which is what lets the census's twin rule carry each one to its
/// `CODE32` row. The image draws TOP, tags and register contents, so the
/// transition shows in the stored image on almost every draw, and the
/// register values reach the edges the sequences reach through `XMM`.
#[test]
fn mmx_alone_with_an_x87_image() {
    let alone = |name: &str, op: Op| Case::new(format!("{name} (image)"), asm(op)).x87_image();
    let mut c = Vec::new();
    macro_rules! rm {
        ($name:literal, $m:ident) => {
            c.push(alone(concat!($name, " mm,mm"), |a| a.$m(mm0, mm1)));
            c.push(
                alone(concat!($name, " mm,m64"), |a| {
                    a.$m(mm0, qword_ptr(rsp + X87_SRC_B))
                })
                .from_memory(),
            );
        };
    }
    rm!("paddb", paddb);
    rm!("paddw", paddw);
    rm!("paddd", paddd);
    rm!("paddq", paddq);
    rm!("psubb", psubb);
    rm!("psubw", psubw);
    rm!("psubd", psubd);
    rm!("psubq", psubq);
    rm!("paddsb", paddsb);
    rm!("paddsw", paddsw);
    rm!("paddusb", paddusb);
    rm!("paddusw", paddusw);
    rm!("psubsb", psubsb);
    rm!("psubsw", psubsw);
    rm!("psubusb", psubusb);
    rm!("psubusw", psubusw);
    rm!("pand", pand);
    rm!("pandn", pandn);
    rm!("por", por);
    rm!("pxor", pxor);
    rm!("pcmpeqb", pcmpeqb);
    rm!("pcmpeqw", pcmpeqw);
    rm!("pcmpeqd", pcmpeqd);
    rm!("pcmpgtb", pcmpgtb);
    rm!("pcmpgtw", pcmpgtw);
    rm!("pcmpgtd", pcmpgtd);
    rm!("pmullw", pmullw);
    rm!("pmulhw", pmulhw);
    rm!("pmulhuw", pmulhuw);
    rm!("pmulhrsw", pmulhrsw);
    rm!("pmuludq", pmuludq);
    rm!("pmaddwd", pmaddwd);
    rm!("pmaddubsw", pmaddubsw);
    rm!("pavgb", pavgb);
    rm!("pavgw", pavgw);
    rm!("pmaxsw", pmaxsw);
    rm!("pminsw", pminsw);
    rm!("pmaxub", pmaxub);
    rm!("pminub", pminub);
    rm!("psadbw", psadbw);
    rm!("pabsb", pabsb);
    rm!("pabsw", pabsw);
    rm!("pabsd", pabsd);
    rm!("psignb", psignb);
    rm!("psignw", psignw);
    rm!("psignd", psignd);
    rm!("phaddw", phaddw);
    rm!("phaddd", phaddd);
    rm!("phaddsw", phaddsw);
    rm!("phsubw", phsubw);
    rm!("phsubd", phsubd);
    rm!("phsubsw", phsubsw);
    rm!("pshufb", pshufb);
    rm!("packsswb", packsswb);
    rm!("packssdw", packssdw);
    rm!("packuswb", packuswb);
    rm!("punpckhbw", punpckhbw);
    rm!("punpckhwd", punpckhwd);
    rm!("punpckhdq", punpckhdq);
    rm!("psllw", psllw);
    rm!("pslld", pslld);
    rm!("psllq", psllq);
    rm!("psrlw", psrlw);
    rm!("psrld", psrld);
    rm!("psrlq", psrlq);
    rm!("psraw", psraw);
    rm!("psrad", psrad);
    c.push(alone("punpcklbw mm,mm", |a| a.punpcklbw(mm0, mm1)));
    c.push(alone("punpcklwd mm,mm", |a| a.punpcklwd(mm0, mm1)));
    c.push(alone("punpckldq mm,mm", |a| a.punpckldq(mm0, mm1)));
    c.push(
        alone("punpcklbw mm,m32", |a| {
            a.punpcklbw(mm0, dword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    c.push(
        alone("punpcklwd mm,m32", |a| {
            a.punpcklwd(mm0, dword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    c.push(
        alone("punpckldq mm,m32", |a| {
            a.punpckldq(mm0, dword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    // A small count reaches the lane arithmetic; the drawn register counts
    // above are almost always past every lane.
    let imm: [(&str, OpImm); 8] = [
        ("psllw", |a, n| a.psllw(mm0, n)),
        ("pslld", |a, n| a.pslld(mm0, n)),
        ("psllq", |a, n| a.psllq(mm0, n)),
        ("psrlw", |a, n| a.psrlw(mm0, n)),
        ("psrld", |a, n| a.psrld(mm0, n)),
        ("psrlq", |a, n| a.psrlq(mm0, n)),
        ("psraw", |a, n| a.psraw(mm0, n)),
        ("psrad", |a, n| a.psrad(mm0, n)),
    ];
    for (name, op) in imm {
        let bytes = asm(|a| op(a, 3));
        c.push(Case::new(format!("{name} mm,3 (image)"), bytes).x87_image());
    }
    c.push(alone("palignr mm,mm,3", |a| a.palignr(mm0, mm1, 3)));
    c.push(
        alone("palignr mm,m64,5", |a| {
            a.palignr(mm0, qword_ptr(rsp + X87_SRC_B), 5)
        })
        .from_memory(),
    );
    c.push(alone("pshufw mm,mm,0x1B", |a| a.pshufw(mm0, mm1, 0x1B)));
    c.push(
        alone("pshufw mm,m64,0x4E", |a| {
            a.pshufw(mm0, qword_ptr(rsp + X87_SRC_B), 0x4E)
        })
        .from_memory(),
    );
    // Moves, every direction.
    c.push(alone("movq mm,mm (0F 6F)", |a| a.movq(mm0, mm1)));
    c.push(alone("movq mm,mm (0F 7F)", |a| a.db(&[0x0F, 0x7F, 0xC8])));
    c.push(alone("movq mm,m64", |a| a.movq(mm0, qword_ptr(rsp + X87_SRC_B))).from_memory());
    c.push(alone("movq m64,mm", |a| {
        a.movq(qword_ptr(rsp + X87_DST), mm1)
    }));
    c.push(alone("movntq m64,mm", |a| {
        a.movntq(qword_ptr(rsp + X87_DST), mm1)
    }));
    c.push(alone("movd mm,r32", |a| a.movd(mm0, ecx)));
    c.push(alone("movd r32,mm", |a| a.movd(ecx, mm1)));
    c.push(alone("movd mm,m32", |a| a.movd(mm0, dword_ptr(rsp + X87_SRC_B))).from_memory());
    c.push(alone("movd m32,mm", |a| {
        a.movd(dword_ptr(rsp + X87_DST), mm1)
    }));
    c.push(alone("movq mm,r64", |a| a.movq(mm0, rcx)));
    c.push(alone("movq r64,mm", |a| a.movq(rcx, mm1)));
    c.push(alone("movq2dq xmm,mm", |a| a.movq2dq(xmm0, mm1)));
    c.push(alone("movdq2q mm,xmm", |a| a.movdq2q(mm0, xmm1)));
    c.push(alone("pmovmskb r32,mm", |a| a.pmovmskb(ecx, mm1)));
    c.push(alone("pextrw r32,mm,2", |a| a.pextrw(ecx, mm1, 2)));
    c.push(alone("pinsrw mm,r32,1", |a| a.pinsrw(mm0, ecx, 1)));
    c.push(
        alone("pinsrw mm,m16,3", |a| {
            a.pinsrw(mm0, word_ptr(rsp + X87_SRC_B), 3)
        })
        .from_memory(),
    );
    c.push(alone("maskmovq", |a| a.maskmovq(mm0, mm1)).pointing(RDI_INDEX, X87_DST));
    c.push(alone("emms", |a| a.emms()));
    // The conversions, register and memory forms; the memory forms of
    // CVTPI2PS/CVTPI2PD leave the image as it was loaded.
    c.push(alone("cvtpi2ps xmm,mm", |a| a.cvtpi2ps(xmm0, mm1)));
    c.push(
        alone("cvtpi2ps xmm,m64", |a| {
            a.cvtpi2ps(xmm0, qword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    c.push(alone("cvtpi2pd xmm,mm", |a| a.cvtpi2pd(xmm0, mm1)));
    c.push(
        alone("cvtpi2pd xmm,m64", |a| {
            a.cvtpi2pd(xmm0, qword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    c.push(alone("cvtps2pi mm,xmm", |a| a.cvtps2pi(mm0, xmm1)));
    c.push(
        alone("cvtps2pi mm,m64", |a| {
            a.cvtps2pi(mm0, qword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    c.push(alone("cvttps2pi mm,xmm", |a| a.cvttps2pi(mm0, xmm1)));
    c.push(
        alone("cvttps2pi mm,m64", |a| {
            a.cvttps2pi(mm0, qword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    c.push(alone("cvtpd2pi mm,xmm", |a| a.cvtpd2pi(mm0, xmm1)));
    c.push(
        alone("cvtpd2pi mm,m128", |a| {
            a.cvtpd2pi(mm0, xmmword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    c.push(alone("cvttpd2pi mm,xmm", |a| a.cvttpd2pi(mm0, xmm1)));
    c.push(
        alone("cvttpd2pi mm,m128", |a| {
            a.cvttpd2pi(mm0, xmmword_ptr(rsp + X87_SRC_B))
        })
        .from_memory(),
    );
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

/// A pending unmasked x87 exception is taken before the instruction does
/// anything (task MMX 1.3): the image holds IE unmasked and flagged, and both
/// engines must refuse every draw, the host with `FLOAT_INVALID_OPERATION` and
/// remu64 with #MF. One case per path through `execute_mmx`: a register and a
/// memory source, a store, a general-register destination, `MASKMOVQ`,
/// `EMMS`, and the conversions in both register directions. The memory forms
/// of `CVTPI2PS`/`CVTPI2PD` do not take it; see the test after this one.
#[test]
fn mmx_takes_a_pending_x87_exception_first() {
    let pending = |name: &str, op: Op| Case::new(format!("{name} (#MF)"), asm(op)).x87_pending();
    let c = vec![
        pending("paddb mm,mm", |a| a.paddb(mm0, mm1)),
        pending("paddb mm,m64", |a| a.paddb(mm0, qword_ptr(rsp + X87_SRC_B))).from_memory(),
        pending("movq m64,mm", |a| a.movq(qword_ptr(rsp + X87_DST), mm1)),
        pending("movd r32,mm", |a| a.movd(ecx, mm1)),
        pending("maskmovq", |a| a.maskmovq(mm0, mm1)).pointing(RDI_INDEX, X87_DST),
        pending("emms", |a| a.emms()),
        pending("cvtpi2ps xmm,mm", |a| a.cvtpi2ps(xmm0, mm1)),
        pending("cvtps2pi mm,xmm", |a| a.cvtps2pi(mm0, xmm1)),
    ];
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

/// The memory forms of `CVTPI2PS`/`CVTPI2PD` touch no x87 state, and the
/// hardware does not take a pending x87 exception on them either (measured
/// here first, task MMX 1.3): both complete, and the `FNSAVE` after them
/// stores the exception still pending, which the scratch page compares.
#[test]
fn mmx_conversion_loads_leave_a_pending_x87_exception_pending() {
    let untaken = |name: &str, op: Op| {
        Case::new(format!("{name} (pending, untaken)"), asm(op))
            .x87_pending_untaken()
            .from_memory()
    };
    let c = vec![
        untaken("cvtpi2ps xmm,m64", |a| {
            a.cvtpi2ps(xmm0, qword_ptr(rsp + X87_SRC_B))
        }),
        untaken("cvtpi2pd xmm,m64", |a| {
            a.cvtpi2pd(xmm0, qword_ptr(rsp + X87_SRC_B))
        }),
    ];
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}

/// A faulting memory operand comes before the transition (task MMX 1.3): the
/// operand is at an unmapped address, both engines must refuse every draw,
/// and the x87 state at the fault must be the image as loaded, TOP and tags,
/// on the host (read from the fault's `CONTEXT`) and in remu64. One case per
/// way an MMX instruction touches memory: a load, a store and a conversion
/// load. Not `MASKMOVQ`: with an all-zero mask, whether it faults is the
/// implementation's choice (SDM), and the image draws such masks.
#[test]
fn mmx_faulting_operand_leaves_the_x87_state_as_it_was() {
    const UNMAPPED: u64 = 0x10;
    // The access each engine must report is pinned, so a refusal for any
    // other reason (an unsupported encoding, before any operand) is a
    // divergence rather than two refusals that happen to agree.
    let at = |name: &str, kind: AccessKind, op: Op| {
        Case::new(format!("{name} (operand faults)"), asm(op))
            .x87_image()
            .faulting_at(kind, UNMAPPED)
            .pin_gpr(RCX_INDEX, UNMAPPED)
    };
    let c = vec![
        at("paddb mm,m64", AccessKind::Read, |a| {
            a.paddb(mm0, qword_ptr(rcx))
        }),
        at("movq mm,m64", AccessKind::Read, |a| {
            a.movq(mm0, qword_ptr(rcx))
        }),
        at("movq m64,mm", AccessKind::Write, |a| {
            a.movq(qword_ptr(rcx), mm1)
        }),
        at("movd m32,mm", AccessKind::Write, |a| {
            a.movd(dword_ptr(rcx), mm1)
        }),
        at("cvtps2pi mm,m64", AccessKind::Read, |a| {
            a.cvtps2pi(mm0, qword_ptr(rcx))
        }),
    ];
    let mut h = Harness::new();
    h.run_all(c);
    h.finish();
}
