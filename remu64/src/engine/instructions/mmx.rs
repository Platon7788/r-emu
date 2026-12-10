//! MMX: the eight 64-bit `MM` registers over the x87 register file (task MMX,
//! PLAN 2.5; `openspec/changes/mmx`).
//!
//! `MMi` is the significand of **physical** x87 register `Ri`
//! ([`crate::cpu::FpuState::mm_read`]), so there is no second register file
//! and every save format, context and trace delta that carries the x87
//! registers carries MMX too. Every MMX instruction except `EMMS` puts the
//! x87 unit in its MMX state, TOP 0 and every tag in use
//! ([`crate::cpu::FpuState::enter_mmx`]).
//!
//! Every instruction of the family arrives here, by [`is_mmx`], ahead of the
//! mnemonic dispatch that shares its mnemonics with SSE, and is computed by
//! [`Op::of`]'s table through one funnel (`execute_mmx`). `FEMMS` and 3DNow!
//! are AMD's and not MMX: they go back to the mnemonic dispatch and are
//! refused there, as before. `CPUID.(01H):EDX` bit 23 is set.

use super::RoundingMode;
use super::fp_exceptions::{FpFlags, flagged_float_to_int, flagged_int_to_float};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::Result;
use crate::memory::MemoryTrait;
use iced_x86::{Code, Instruction, Mnemonic, OpKind};

/// Whether `inst` belongs to the MMX family: it names an `MM` register, is
/// `EMMS` (or AMD's `FEMMS`), or is the memory form of `CVTPI2PS`/`CVTPI2PD`,
/// whose `m64` source is MMX-shaped with no `MM` register in sight.
pub(crate) fn is_mmx(inst: &Instruction) -> bool {
    // Most instructions leave at the mnemonic, which compiles to a table: this
    // runs ahead of every instruction's dispatch.
    if !has_an_mmx_form(inst.mnemonic()) {
        return false;
    }
    matches!(inst.mnemonic(), Mnemonic::Emms | Mnemonic::Femms)
        || matches!(
            inst.code(),
            Code::Cvtpi2ps_xmm_mmm64 | Code::Cvtpi2pd_xmm_mmm64
        )
        || (0..inst.op_count())
            .any(|i| inst.op_kind(i) == OpKind::Register && inst.op_register(i).is_mm())
}

/// Every mnemonic one of whose encodings has an `MM` operand, as iced 1.22
/// lists them (MMX, the SSE and SSSE3 forms on `MM`, AMD's 3DNow! and Cyrix's
/// extensions), and `EMMS`/`FEMMS`. The test below holds this list to iced's
/// own operand tables.
fn has_an_mmx_form(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Emms
            | Mnemonic::Femms
            | Mnemonic::Cvtpd2pi
            | Mnemonic::Cvtpi2pd
            | Mnemonic::Cvtpi2ps
            | Mnemonic::Cvtps2pi
            | Mnemonic::Cvttpd2pi
            | Mnemonic::Cvttps2pi
            | Mnemonic::Maskmovq
            | Mnemonic::Movd
            | Mnemonic::Movdq2q
            | Mnemonic::Movntq
            | Mnemonic::Movq
            | Mnemonic::Movq2dq
            | Mnemonic::Pabsb
            | Mnemonic::Pabsd
            | Mnemonic::Pabsw
            | Mnemonic::Packssdw
            | Mnemonic::Packsswb
            | Mnemonic::Packuswb
            | Mnemonic::Paddb
            | Mnemonic::Paddd
            | Mnemonic::Paddq
            | Mnemonic::Paddsb
            | Mnemonic::Paddsiw
            | Mnemonic::Paddsw
            | Mnemonic::Paddusb
            | Mnemonic::Paddusw
            | Mnemonic::Paddw
            | Mnemonic::Palignr
            | Mnemonic::Pand
            | Mnemonic::Pandn
            | Mnemonic::Paveb
            | Mnemonic::Pavgb
            | Mnemonic::Pavgusb
            | Mnemonic::Pavgw
            | Mnemonic::Pcmpeqb
            | Mnemonic::Pcmpeqd
            | Mnemonic::Pcmpeqw
            | Mnemonic::Pcmpgtb
            | Mnemonic::Pcmpgtd
            | Mnemonic::Pcmpgtw
            | Mnemonic::Pdistib
            | Mnemonic::Pextrw
            | Mnemonic::Pf2id
            | Mnemonic::Pf2iw
            | Mnemonic::Pfacc
            | Mnemonic::Pfadd
            | Mnemonic::Pfcmpeq
            | Mnemonic::Pfcmpge
            | Mnemonic::Pfcmpgt
            | Mnemonic::Pfmax
            | Mnemonic::Pfmin
            | Mnemonic::Pfmul
            | Mnemonic::Pfnacc
            | Mnemonic::Pfpnacc
            | Mnemonic::Pfrcp
            | Mnemonic::Pfrcpit1
            | Mnemonic::Pfrcpit2
            | Mnemonic::Pfrcpv
            | Mnemonic::Pfrsqit1
            | Mnemonic::Pfrsqrt
            | Mnemonic::Pfrsqrtv
            | Mnemonic::Pfsub
            | Mnemonic::Pfsubr
            | Mnemonic::Phaddd
            | Mnemonic::Phaddsw
            | Mnemonic::Phaddw
            | Mnemonic::Phsubd
            | Mnemonic::Phsubsw
            | Mnemonic::Phsubw
            | Mnemonic::Pi2fd
            | Mnemonic::Pi2fw
            | Mnemonic::Pinsrw
            | Mnemonic::Pmachriw
            | Mnemonic::Pmaddubsw
            | Mnemonic::Pmaddwd
            | Mnemonic::Pmagw
            | Mnemonic::Pmaxsw
            | Mnemonic::Pmaxub
            | Mnemonic::Pminsw
            | Mnemonic::Pminub
            | Mnemonic::Pmovmskb
            | Mnemonic::Pmulhriw
            | Mnemonic::Pmulhrsw
            | Mnemonic::Pmulhrw
            | Mnemonic::Pmulhuw
            | Mnemonic::Pmulhw
            | Mnemonic::Pmullw
            | Mnemonic::Pmuludq
            | Mnemonic::Pmvgezb
            | Mnemonic::Pmvlzb
            | Mnemonic::Pmvnzb
            | Mnemonic::Pmvzb
            | Mnemonic::Por
            | Mnemonic::Psadbw
            | Mnemonic::Pshufb
            | Mnemonic::Pshufw
            | Mnemonic::Psignb
            | Mnemonic::Psignd
            | Mnemonic::Psignw
            | Mnemonic::Pslld
            | Mnemonic::Psllq
            | Mnemonic::Psllw
            | Mnemonic::Psrad
            | Mnemonic::Psraw
            | Mnemonic::Psrld
            | Mnemonic::Psrlq
            | Mnemonic::Psrlw
            | Mnemonic::Psubb
            | Mnemonic::Psubd
            | Mnemonic::Psubq
            | Mnemonic::Psubsb
            | Mnemonic::Psubsiw
            | Mnemonic::Psubsw
            | Mnemonic::Psubusb
            | Mnemonic::Psubusw
            | Mnemonic::Psubw
            | Mnemonic::Pswapd
            | Mnemonic::Punpckhbw
            | Mnemonic::Punpckhdq
            | Mnemonic::Punpckhwd
            | Mnemonic::Punpcklbw
            | Mnemonic::Punpckldq
            | Mnemonic::Punpcklwd
            | Mnemonic::Pxor
    )
}

/// The register number of `MMi`.
fn mm_index(register: iced_x86::Register) -> u8 {
    (register as u32 - iced_x86::Register::MM0 as u32) as u8
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// An MMX-family instruction.
    ///
    /// One order for all of them: a pending unmasked x87 exception first
    /// (#MF, as each instruction's exception list in the SDM says), then every
    /// operand read, then the x87 unit enters its MMX state, then the result is
    /// written; a store is written first and the transition follows it. So a
    /// faulting operand leaves the x87 state as it was (task MMX 1.3 measures
    /// this on the host). An instruction with no `MM` register in it (the
    /// memory forms of `CVTPI2PS`/`CVTPI2PD`) makes no transition and takes
    /// no #MF, as measured. FEMMS and 3DNow! are not MMX and stay refused.
    pub(crate) fn execute_mmx(&mut self, inst: &Instruction) -> Result<()> {
        if inst.code() == Code::Emms {
            self.check_x87_wait(inst.ip())?;
            self.engine.cpu.fpu.emms();
            return Ok(());
        }
        let Some(op) = Op::of(inst.code()) else {
            return self.dispatch_instruction(inst);
        };
        // The memory forms of CVTPI2PS/CVTPI2PD touch no x87 state at all:
        // no transition, and no #MF for a pending x87 exception either
        // (measured on the host by the oracle's x87-image cases, task MMX 1.3).
        let touches_x87 =
            !matches!(op, Op::IntsToFloats { .. }) || inst.op_kind(1) == OpKind::Register;
        if touches_x87 {
            self.check_x87_wait(inst.ip())?;
        }
        match op {
            Op::Binary(f) => {
                let a = self.mm_source(inst, 0)?;
                let b = self.mm_source(inst, 1)?;
                let imm = imm8(inst);
                self.mm_put(inst, 0, f(a, b, imm))
            }
            Op::Unary(f) => {
                let b = self.mm_source(inst, 1)?;
                self.mm_put(inst, 0, f(b))
            }
            Op::ShiftImm(f) => {
                let a = self.mm_source(inst, 0)?;
                self.mm_put(inst, 0, f(a, u64::from(inst.immediate8())))
            }
            Op::Shift(f) => {
                let a = self.mm_source(inst, 0)?;
                let count = self.mm_source(inst, 1)?;
                self.mm_put(inst, 0, f(a, count))
            }
            Op::Move => {
                let value = self.mm_source(inst, 1)?;
                self.mm_put(inst, 0, value)
            }
            Op::ToXmm => {
                // MOVQ2DQ: the whole XMM register, upper half zero; a legacy
                // SSE write, so the YMM upper half is kept.
                let value = self.mm_source(inst, 1)?;
                let dst = self.convert_register(inst.op_register(0))?;
                self.engine.cpu.fpu.enter_mmx();
                self.engine.cpu.try_write_xmm_legacy(dst, u128::from(value))
            }
            Op::Pinsrw => {
                let a = self.mm_source(inst, 0)?;
                let word = self.read_operand(inst, 1)? & 0xFFFF;
                let shift = u32::from(inst.immediate8() & 3) * 16;
                self.mm_put(inst, 0, (a & !(0xFFFF << shift)) | (word << shift))
            }
            Op::Pextrw => {
                let b = self.mm_source(inst, 1)?;
                let shift = u32::from(inst.immediate8() & 3) * 16;
                self.mm_put(inst, 0, (b >> shift) & 0xFFFF)
            }
            Op::Pmovmskb => {
                let b = self.mm_source(inst, 1)?;
                let mask = (0..8).fold(0u64, |m, i| m | (((b >> (i * 8 + 7)) & 1) << i));
                self.mm_put(inst, 0, mask)
            }
            Op::Maskmovq => {
                let base = self.implicit_di_pointer(inst)?;
                let data = self.mm_source(inst, 1)?.to_le_bytes();
                let mask = self.mm_source(inst, 2)?.to_le_bytes();
                // Every byte's rights are checked, as MASKMOVDQU's are on the
                // AMD host; the oracle's guard-page rows hold both.
                let checked: [(u64, usize); 8] = std::array::from_fn(|i| (base.at(i), 1));
                let pieces: Vec<(u64, &[u8])> = (0..8)
                    .filter(|&i| mask[i] & 0x80 != 0)
                    .map(|i| (base.at(i), std::slice::from_ref(&data[i])))
                    .collect();
                self.masked_store(&pieces, &checked)?;
                self.engine.cpu.fpu.enter_mmx();
                Ok(())
            }
            Op::IntsToFloats { double } => self.cvtpi2p(inst, double),
            Op::FloatsToInts { double, truncate } => self.cvtp2pi(inst, double, truncate),
        }
    }

    /// An operand of an MMX instruction as 64 bits: an `MM` register, the
    /// low quadword of an `XMM` register, a general register, or memory at the
    /// width the encoding names (`m32` for `MOVD` and the low unpacks,
    /// zero-extended).
    fn mm_source(&mut self, inst: &Instruction, i: u32) -> Result<u64> {
        if inst.op_kind(i) == OpKind::Register {
            let register = inst.op_register(i);
            if register.is_mm() {
                return Ok(self.engine.cpu.fpu.mm_read(mm_index(register)));
            }
        }
        self.read_operand(inst, i)
    }

    /// Write an MMX result to operand `i`: into an `MM` register after the
    /// transition, or to a general register or memory with the transition
    /// only once the write has succeeded.
    fn mm_put(&mut self, inst: &Instruction, i: u32, value: u64) -> Result<()> {
        if inst.op_kind(i) == OpKind::Register && inst.op_register(i).is_mm() {
            let index = mm_index(inst.op_register(i));
            self.engine.cpu.fpu.enter_mmx();
            self.engine.cpu.fpu.mm_write(index, value);
            return Ok(());
        }
        self.write_operand(inst, i, value)?;
        self.engine.cpu.fpu.enter_mmx();
        Ok(())
    }

    /// `CVTPI2PS`/`CVTPI2PD`: two signed doublewords to floats. The single
    /// form rounds under MXCSR.RC and writes the low quadword only; the double
    /// form is exact and writes the whole register.
    fn cvtpi2p(&mut self, inst: &Instruction, double: bool) -> Result<()> {
        let source = self.mm_source(inst, 1)?;
        let from_mm = inst.op_kind(1) == OpKind::Register;
        let dst = self.convert_register(inst.op_register(0))?;
        let ints = [source as u32 as i32, (source >> 32) as u32 as i32];
        let (value, raised) = if double {
            let lo = u128::from(f64::from(ints[0]).to_bits());
            let hi = u128::from(f64::from(ints[1]).to_bits());
            (lo | (hi << 64), 0)
        } else {
            let old = self.engine.cpu.try_read_xmm(dst)?;
            let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
            let flags = FpFlags::new();
            let lo = flagged_int_to_float::<f32>(&flags, i64::from(ints[0]), mode).to_bits();
            let hi = flagged_int_to_float::<f32>(&flags, i64::from(ints[1]), mode).to_bits();
            let low = u128::from(lo) | (u128::from(hi) << 32);
            ((old & !u128::from(u64::MAX)) | low, flags.take())
        };
        if from_mm {
            self.engine.cpu.fpu.enter_mmx();
        }
        self.engine.cpu.try_write_xmm_legacy(dst, value)?;
        self.raise_mxcsr(raised);
        Ok(())
    }

    /// `CVT[T]PS2PI`/`CVT[T]PD2PI`: two floats to signed doublewords in an
    /// `MM` register, the out-of-range answer the integer indefinite.
    fn cvtp2pi(&mut self, inst: &Instruction, double: bool, truncate: bool) -> Result<()> {
        let mxcsr = self.engine.cpu.mxcsr;
        let mode = if truncate {
            RoundingMode::Zero
        } else {
            RoundingMode::from_mxcsr(mxcsr)
        };
        let source: u128 = if inst.op_kind(1) == OpKind::Register {
            let reg = self.convert_register(inst.op_register(1))?;
            self.engine.cpu.try_read_xmm(reg)?
        } else {
            let addr = self.calculate_memory_address(inst, 1)?;
            if double {
                self.read_memory_128(addr)?
            } else {
                u128::from(self.read_memory_64(addr)?)
            }
        };
        let flags = FpFlags::new();
        let lane = |i: u32| -> u64 {
            let int = if double {
                let v = f64::from_bits((source >> (64 * i)) as u64);
                flagged_float_to_int(&flags, v, 32, mode, mxcsr)
            } else {
                let v = f32::from_bits((source >> (32 * i)) as u32);
                flagged_float_to_int(&flags, v, 32, mode, mxcsr)
            };
            u64::from(int as u32)
        };
        let value = lane(0) | (lane(1) << 32);
        self.mm_put(inst, 0, value)?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }
}

fn imm8(inst: &Instruction) -> u8 {
    if inst.op_count() > 2 && inst.op_kind(2) == OpKind::Immediate8 {
        inst.immediate8()
    } else {
        0
    }
}

/// What an MMX encoding does, by shape.
#[derive(Clone, Copy)]
enum Op {
    /// `dst = f(dst, src, imm8)`.
    Binary(fn(u64, u64, u8) -> u64),
    /// `dst = f(src)`.
    Unary(fn(u64) -> u64),
    /// `dst = f(dst, imm8)`.
    ShiftImm(fn(u64, u64) -> u64),
    /// `dst = f(dst, count)`, the count all 64 bits of the source.
    Shift(fn(u64, u64) -> u64),
    Move,
    ToXmm,
    Pinsrw,
    Pextrw,
    Pmovmskb,
    Maskmovq,
    IntsToFloats {
        double: bool,
    },
    FloatsToInts {
        double: bool,
        truncate: bool,
    },
}

impl Op {
    /// `None` for an encoding this module does not compute: FEMMS, 3DNow!,
    /// and Cyrix EMMI, which are not MMX.
    fn of(code: Code) -> Option<Op> {
        use Code::*;
        use lanes::*;
        Some(match code {
            Movd_mm_rm32 | Movq_mm_rm64 | Movq_mm_mmm64 | Movd_rm32_mm | Movq_rm64_mm
            | Movq_mmm64_mm | Movntq_m64_mm | Movdq2q_mm_xmm => Op::Move,
            Movq2dq_xmm_mm => Op::ToXmm,
            Paddb_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 8, u64::wrapping_add)),
            Paddw_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 16, u64::wrapping_add)),
            Paddd_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 32, u64::wrapping_add)),
            Paddq_mm_mmm64 => Op::Binary(|a, b, _| a.wrapping_add(b)),
            Psubb_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 8, u64::wrapping_sub)),
            Psubw_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 16, u64::wrapping_sub)),
            Psubd_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 32, u64::wrapping_sub)),
            Psubq_mm_mmm64 => Op::Binary(|a, b, _| a.wrapping_sub(b)),
            Paddsb_mm_mmm64 => Op::Binary(|a, b, _| sat(a, b, 8, true, true)),
            Paddsw_mm_mmm64 => Op::Binary(|a, b, _| sat(a, b, 16, true, true)),
            Paddusb_mm_mmm64 => Op::Binary(|a, b, _| sat(a, b, 8, false, true)),
            Paddusw_mm_mmm64 => Op::Binary(|a, b, _| sat(a, b, 16, false, true)),
            Psubsb_mm_mmm64 => Op::Binary(|a, b, _| sat(a, b, 8, true, false)),
            Psubsw_mm_mmm64 => Op::Binary(|a, b, _| sat(a, b, 16, true, false)),
            Psubusb_mm_mmm64 => Op::Binary(|a, b, _| sat(a, b, 8, false, false)),
            Psubusw_mm_mmm64 => Op::Binary(|a, b, _| sat(a, b, 16, false, false)),
            Pand_mm_mmm64 => Op::Binary(|a, b, _| a & b),
            Pandn_mm_mmm64 => Op::Binary(|a, b, _| !a & b),
            Por_mm_mmm64 => Op::Binary(|a, b, _| a | b),
            Pxor_mm_mmm64 => Op::Binary(|a, b, _| a ^ b),
            Pcmpeqb_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 8, |x, y| all(x == y))),
            Pcmpeqw_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 16, |x, y| all(x == y))),
            Pcmpeqd_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 32, |x, y| all(x == y))),
            Pcmpgtb_mm_mmm64 => {
                Op::Binary(|a, b, _| map2(a, b, 8, |x, y| all(sx(x, 8) > sx(y, 8))))
            }
            Pcmpgtw_mm_mmm64 => {
                Op::Binary(|a, b, _| map2(a, b, 16, |x, y| all(sx(x, 16) > sx(y, 16))))
            }
            Pcmpgtd_mm_mmm64 => {
                Op::Binary(|a, b, _| map2(a, b, 32, |x, y| all(sx(x, 32) > sx(y, 32))))
            }
            Pmullw_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 16, u64::wrapping_mul)),
            Pmulhw_mm_mmm64 => {
                Op::Binary(|a, b, _| map2(a, b, 16, |x, y| ((sx(x, 16) * sx(y, 16)) >> 16) as u64))
            }
            Pmulhuw_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 16, |x, y| (x * y) >> 16)),
            Pmulhrsw_mm_mmm64 => Op::Binary(|a, b, _| {
                map2(a, b, 16, |x, y| {
                    ((((sx(x, 16) * sx(y, 16)) >> 14) + 1) >> 1) as u64
                })
            }),
            Pmuludq_mm_mmm64 => Op::Binary(|a, b, _| (a & 0xFFFF_FFFF) * (b & 0xFFFF_FFFF)),
            Pmaddwd_mm_mmm64 => Op::Binary(|a, b, _| pmaddwd(a, b)),
            Pmaddubsw_mm_mmm64 => Op::Binary(|a, b, _| pmaddubsw(a, b)),
            Pavgb_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 8, |x, y| (x + y + 1) >> 1)),
            Pavgw_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 16, |x, y| (x + y + 1) >> 1)),
            Pmaxsw_mm_mmm64 => Op::Binary(|a, b, _| {
                map2(a, b, 16, |x, y| if sx(x, 16) >= sx(y, 16) { x } else { y })
            }),
            Pminsw_mm_mmm64 => Op::Binary(|a, b, _| {
                map2(a, b, 16, |x, y| if sx(x, 16) <= sx(y, 16) { x } else { y })
            }),
            Pmaxub_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 8, u64::max)),
            Pminub_mm_mmm64 => Op::Binary(|a, b, _| map2(a, b, 8, u64::min)),
            Psadbw_mm_mmm64 => Op::Binary(|a, b, _| {
                (0..8)
                    .map(|i| lane(a, i, 8).abs_diff(lane(b, i, 8)))
                    .sum::<u64>()
            }),
            Pabsb_mm_mmm64 => Op::Unary(|b| map1(b, 8, |x| sx(x, 8).unsigned_abs())),
            Pabsw_mm_mmm64 => Op::Unary(|b| map1(b, 16, |x| sx(x, 16).unsigned_abs())),
            Pabsd_mm_mmm64 => Op::Unary(|b| map1(b, 32, |x| sx(x, 32).unsigned_abs())),
            Psignb_mm_mmm64 => Op::Binary(|a, b, _| sign(a, b, 8)),
            Psignw_mm_mmm64 => Op::Binary(|a, b, _| sign(a, b, 16)),
            Psignd_mm_mmm64 => Op::Binary(|a, b, _| sign(a, b, 32)),
            Phaddw_mm_mmm64 => Op::Binary(|a, b, _| horizontal(a, b, 16, u64::wrapping_add)),
            Phaddd_mm_mmm64 => Op::Binary(|a, b, _| horizontal(a, b, 32, u64::wrapping_add)),
            Phsubw_mm_mmm64 => Op::Binary(|a, b, _| horizontal(a, b, 16, u64::wrapping_sub)),
            Phsubd_mm_mmm64 => Op::Binary(|a, b, _| horizontal(a, b, 32, u64::wrapping_sub)),
            Phaddsw_mm_mmm64 => Op::Binary(|a, b, _| {
                horizontal(a, b, 16, |x, y| clamp_signed(sx(x, 16) + sx(y, 16), 16))
            }),
            Phsubsw_mm_mmm64 => Op::Binary(|a, b, _| {
                horizontal(a, b, 16, |x, y| clamp_signed(sx(x, 16) - sx(y, 16), 16))
            }),
            Pshufb_mm_mmm64 => Op::Binary(|a, b, _| {
                map1(b, 8, |s| {
                    if s & 0x80 != 0 {
                        0
                    } else {
                        lane(a, (s & 7) as u32, 8)
                    }
                })
            }),
            Palignr_mm_mmm64_imm8 => Op::Binary(|a, b, imm| {
                let joined = (u128::from(a) << 64) | u128::from(b);
                let shift = u32::from(imm) * 8;
                if shift >= 128 {
                    0
                } else {
                    (joined >> shift) as u64
                }
            }),
            Pshufw_mm_mmm64_imm8 => Op::Binary(|_, b, imm| {
                (0..4).fold(0, |r, i| {
                    r | (lane(b, u32::from((imm >> (2 * i)) & 3), 16) << (16 * i))
                })
            }),
            Packsswb_mm_mmm64 => Op::Binary(|a, b, _| pack(a, b, 16, |v| clamp_signed(v, 8))),
            Packssdw_mm_mmm64 => Op::Binary(|a, b, _| pack(a, b, 32, |v| clamp_signed(v, 16))),
            Packuswb_mm_mmm64 => Op::Binary(|a, b, _| pack(a, b, 16, |v| v.clamp(0, 0xFF) as u64)),
            Punpcklbw_mm_mmm32 => Op::Binary(|a, b, _| interleave(a, b, 8, false)),
            Punpcklwd_mm_mmm32 => Op::Binary(|a, b, _| interleave(a, b, 16, false)),
            Punpckldq_mm_mmm32 => Op::Binary(|a, b, _| interleave(a, b, 32, false)),
            Punpckhbw_mm_mmm64 => Op::Binary(|a, b, _| interleave(a, b, 8, true)),
            Punpckhwd_mm_mmm64 => Op::Binary(|a, b, _| interleave(a, b, 16, true)),
            Punpckhdq_mm_mmm64 => Op::Binary(|a, b, _| interleave(a, b, 32, true)),
            Psllw_mm_mmm64 => Op::Shift(|a, n| shl(a, n, 16)),
            Pslld_mm_mmm64 => Op::Shift(|a, n| shl(a, n, 32)),
            Psllq_mm_mmm64 => Op::Shift(|a, n| shl(a, n, 64)),
            Psrlw_mm_mmm64 => Op::Shift(|a, n| shr(a, n, 16)),
            Psrld_mm_mmm64 => Op::Shift(|a, n| shr(a, n, 32)),
            Psrlq_mm_mmm64 => Op::Shift(|a, n| shr(a, n, 64)),
            Psraw_mm_mmm64 => Op::Shift(|a, n| sar(a, n, 16)),
            Psrad_mm_mmm64 => Op::Shift(|a, n| sar(a, n, 32)),
            Psllw_mm_imm8 => Op::ShiftImm(|a, n| shl(a, n, 16)),
            Pslld_mm_imm8 => Op::ShiftImm(|a, n| shl(a, n, 32)),
            Psllq_mm_imm8 => Op::ShiftImm(|a, n| shl(a, n, 64)),
            Psrlw_mm_imm8 => Op::ShiftImm(|a, n| shr(a, n, 16)),
            Psrld_mm_imm8 => Op::ShiftImm(|a, n| shr(a, n, 32)),
            Psrlq_mm_imm8 => Op::ShiftImm(|a, n| shr(a, n, 64)),
            Psraw_mm_imm8 => Op::ShiftImm(|a, n| sar(a, n, 16)),
            Psrad_mm_imm8 => Op::ShiftImm(|a, n| sar(a, n, 32)),
            Pinsrw_mm_r32m16_imm8 | Pinsrw_mm_r64m16_imm8 => Op::Pinsrw,
            Pextrw_r32_mm_imm8 | Pextrw_r64_mm_imm8 => Op::Pextrw,
            Pmovmskb_r32_mm | Pmovmskb_r64_mm => Op::Pmovmskb,
            Maskmovq_rDI_mm_mm => Op::Maskmovq,
            Cvtpi2ps_xmm_mmm64 => Op::IntsToFloats { double: false },
            Cvtpi2pd_xmm_mmm64 => Op::IntsToFloats { double: true },
            Cvtps2pi_mm_xmmm64 => Op::FloatsToInts {
                double: false,
                truncate: false,
            },
            Cvttps2pi_mm_xmmm64 => Op::FloatsToInts {
                double: false,
                truncate: true,
            },
            Cvtpd2pi_mm_xmmm128 => Op::FloatsToInts {
                double: true,
                truncate: false,
            },
            Cvttpd2pi_mm_xmmm128 => Op::FloatsToInts {
                double: true,
                truncate: true,
            },
            _ => return None,
        })
    }
}

/// Lane arithmetic on a 64-bit `MM` value. A lane is handed out
/// zero-extended in a `u64`; [`sx`](lanes::sx) reads one signed.
mod lanes {
    pub(super) fn width_mask(bits: u32) -> u64 {
        if bits == 64 {
            u64::MAX
        } else {
            (1 << bits) - 1
        }
    }

    pub(super) fn lane(v: u64, i: u32, bits: u32) -> u64 {
        (v >> (i * bits)) & width_mask(bits)
    }

    pub(super) fn sx(v: u64, bits: u32) -> i64 {
        ((v << (64 - bits)) as i64) >> (64 - bits)
    }

    /// All ones for `true`, the shape of a packed compare's answer.
    pub(super) fn all(set: bool) -> u64 {
        if set { u64::MAX } else { 0 }
    }

    pub(super) fn map1(a: u64, bits: u32, f: impl Fn(u64) -> u64) -> u64 {
        (0..64 / bits).fold(0, |r, i| {
            r | ((f(lane(a, i, bits)) & width_mask(bits)) << (i * bits))
        })
    }

    pub(super) fn map2(a: u64, b: u64, bits: u32, f: impl Fn(u64, u64) -> u64) -> u64 {
        (0..64 / bits).fold(0, |r, i| {
            r | ((f(lane(a, i, bits), lane(b, i, bits)) & width_mask(bits)) << (i * bits))
        })
    }

    pub(super) fn clamp_signed(v: i64, bits: u32) -> u64 {
        let max = (1i64 << (bits - 1)) - 1;
        v.clamp(-max - 1, max) as u64
    }

    /// Saturating add or subtract, signed or unsigned.
    pub(super) fn sat(a: u64, b: u64, bits: u32, signed: bool, add: bool) -> u64 {
        map2(a, b, bits, |x, y| {
            if signed {
                let (x, y) = (sx(x, bits), sx(y, bits));
                clamp_signed(if add { x + y } else { x - y }, bits)
            } else if add {
                (x + y).min(width_mask(bits))
            } else {
                x.saturating_sub(y)
            }
        })
    }

    pub(super) fn pmaddwd(a: u64, b: u64) -> u64 {
        (0..2).fold(0, |r, i| {
            let product = |j: u32| sx(lane(a, j, 16), 16) * sx(lane(b, j, 16), 16);
            let sum = product(2 * i) + product(2 * i + 1);
            r | (((sum as u64) & 0xFFFF_FFFF) << (32 * i))
        })
    }

    /// Unsigned bytes of the destination times signed bytes of the source,
    /// adjacent products summed with signed saturation.
    pub(super) fn pmaddubsw(a: u64, b: u64) -> u64 {
        (0..4).fold(0, |r, i| {
            let product = |j: u32| lane(a, j, 8) as i64 * sx(lane(b, j, 8), 8);
            let sum = product(2 * i) + product(2 * i + 1);
            r | ((clamp_signed(sum, 16) & 0xFFFF) << (16 * i))
        })
    }

    pub(super) fn sign(a: u64, b: u64, bits: u32) -> u64 {
        map2(a, b, bits, |x, y| match sx(y, bits).signum() {
            -1 => x.wrapping_neg(),
            0 => 0,
            _ => x,
        })
    }

    /// The adjacent pairs of the destination, then those of the source.
    pub(super) fn horizontal(a: u64, b: u64, bits: u32, f: impl Fn(u64, u64) -> u64) -> u64 {
        let per = 32 / bits;
        (0..2 * per).fold(0, |r, i| {
            let (src, j) = if i < per { (a, i) } else { (b, i - per) };
            let value = f(lane(src, 2 * j, bits), lane(src, 2 * j + 1, bits)) & width_mask(bits);
            r | (value << (i * bits))
        })
    }

    /// The destination's lanes narrowed into the low half, the source's into
    /// the high half.
    pub(super) fn pack(a: u64, b: u64, bits: u32, narrow: impl Fn(i64) -> u64) -> u64 {
        let half = bits / 2;
        let per = 64 / bits;
        (0..2 * per).fold(0, |r, i| {
            let (src, j) = if i < per { (a, i) } else { (b, i - per) };
            r | ((narrow(sx(lane(src, j, bits), bits)) & width_mask(half)) << (i * half))
        })
    }

    pub(super) fn interleave(a: u64, b: u64, bits: u32, high: bool) -> u64 {
        let per = 32 / bits;
        let first = if high { per } else { 0 };
        (0..per).fold(0, |r, i| {
            r | (lane(a, first + i, bits) << (2 * i * bits))
                | (lane(b, first + i, bits) << ((2 * i + 1) * bits))
        })
    }

    pub(super) fn shl(a: u64, count: u64, bits: u32) -> u64 {
        if count >= u64::from(bits) {
            0
        } else {
            map1(a, bits, |x| x << count)
        }
    }

    pub(super) fn shr(a: u64, count: u64, bits: u32) -> u64 {
        if count >= u64::from(bits) {
            0
        } else {
            map1(a, bits, |x| x >> count)
        }
    }

    pub(super) fn sar(a: u64, count: u64, bits: u32) -> u64 {
        let count = count.min(u64::from(bits) - 1);
        map1(a, bits, |x| (sx(x, bits) >> count) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::{has_an_mmx_form, is_mmx};
    use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, OpCodeOperandKind};

    #[test]
    fn every_encoding_with_an_mm_operand_passes_the_mnemonic_filter() {
        let mut seen = 0;
        for code in Code::values() {
            let op_code = code.op_code();
            let has_mm = (0..op_code.op_count()).any(|i| {
                matches!(
                    op_code.op_kind(i),
                    OpCodeOperandKind::mm_reg
                        | OpCodeOperandKind::mm_rm
                        | OpCodeOperandKind::mm_or_mem
                )
            });
            if has_mm {
                seen += 1;
                assert!(has_an_mmx_form(code.mnemonic()), "{code:?}");
            }
        }
        // iced 1.22 has 140 such encodings; a much smaller count means the scan
        // stopped seeing them.
        assert!(seen >= 140, "{seen}");
    }

    /// The other direction: the filter admits nothing else. A filter that
    /// admitted every mnemonic would still route correctly (`Op::of` hands a
    /// non-MMX code back to the dispatch), so only this test sees it; it is
    /// the cheap exit ahead of every executed instruction, and the mutation
    /// sweep found it unpinned (2026-12-10).
    #[test]
    fn the_mnemonic_filter_admits_only_mnemonics_with_an_mmx_form() {
        let mmx_form = |mnemonic: Mnemonic| {
            matches!(mnemonic, Mnemonic::Emms | Mnemonic::Femms)
                || Code::values().any(|code| {
                    let op_code = code.op_code();
                    code.mnemonic() == mnemonic
                        && (0..op_code.op_count()).any(|i| {
                            matches!(
                                op_code.op_kind(i),
                                OpCodeOperandKind::mm_reg
                                    | OpCodeOperandKind::mm_rm
                                    | OpCodeOperandKind::mm_or_mem
                            )
                        })
                })
        };
        for mnemonic in Mnemonic::values() {
            assert_eq!(
                has_an_mmx_form(mnemonic),
                mmx_form(mnemonic),
                "{mnemonic:?}"
            );
        }
    }

    /// A mnemonic MMX shares with SSE is MMX only in its `MM` forms.
    #[test]
    fn an_sse_form_of_a_shared_mnemonic_is_not_mmx() {
        let decode = |bytes: &[u8]| Decoder::new(64, bytes, DecoderOptions::NONE).decode();
        for (bytes, mmx) in [
            (&[0x0F, 0xFC, 0xC1][..], true),        // paddb mm0, mm1
            (&[0x0F, 0xFC, 0x00][..], true),        // paddb mm0, [rax]
            (&[0x66, 0x0F, 0xFC, 0xC1][..], false), // paddb xmm0, xmm1
            (&[0x66, 0x0F, 0xFC, 0x00][..], false), // paddb xmm0, [rax]
            (&[0x0F, 0x2A, 0x00][..], true),        // cvtpi2ps xmm0, [rax]
            (&[0xF3, 0x0F, 0x2A, 0xC0][..], false), // cvtsi2ss xmm0, eax
        ] {
            let inst = decode(bytes);
            assert_eq!(is_mmx(&inst), mmx, "{inst}");
        }
    }
}
