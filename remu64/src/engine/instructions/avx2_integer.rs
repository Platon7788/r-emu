//! VEX-encoded packed-integer ARITHMETIC: the AVX/AVX2 counterparts of the
//! SSE/SSSE3/SSE4.1 instructions in `packed_integer.rs` and `packed_misc.rs`,
//! at both VEX.128 (xmm) and VEX.256 (ymm) widths.
//!
//! # Shape shared with every handler here
//!
//! Every one of these instructions is non-destructive 3-operand (`dst = op0`,
//! `src1 = op1`, `src2 = op2/m128/m256`) except PABS*/PSIGN's absolute-value
//! forms, which are 2-operand (`dst = op0`, `src = op1/m128/m256`). None of
//! them cross the 128-bit lane boundary at 256 bits: a YMM operation is
//! architecturally just the same 128-bit operation run twice, independently,
//! on the low and high halves. That means every handler below is exactly
//! [`execute_vex_binop`] or [`execute_vex_unop`] (the VEX plumbing — operand
//! decode, memory-vs-register source, and the width-dependent write: a full
//! `try_write_ymm` at 256 bits, a `try_write_xmm` that architecturally zeroes
//! YMM bits 255:128 at 128 bits) plus a per-128-bit-half closure carrying the
//! actual math.
//!
//! # Where the math comes from
//!
//! Wherever an identical SSE instruction already exists, its per-lane math is
//! reused rather than re-derived: `sign_extend_lane`, `packed_abs`,
//! `packed_sign` and `packed_minmax` from `packed_integer.rs` (exposed
//! `pub(super)` for exactly this) operate on a `u128` lane-block, which is
//! precisely one 128-bit YMM half, so the same function serves both widths.
//! PAVGB/W and PSADBW have no reusable helper — `packed_misc.rs`'s SSE forms
//! inline their math directly in the operand-decode match rather than
//! factoring it out — so their local closures below (`avg_lanes`,
//! `sad_halves`) reproduce that inlined math instead.
//!
//! The saturating add/sub family (PADDSB/PADDUSB/PSUBSB/PSUBUSB and their word
//! forms) has no SSE counterpart in this codebase at all — see the note in
//! `tests/differential/packed.rs` — so `sat_add_sub` below is new math, not a
//! reuse, built directly on `i8`/`u8`/`i16`/`u16::saturating_add`/`saturating_sub`.

use super::packed_integer::{packed_abs, packed_minmax, packed_sign};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// Wrapping add/sub at `lane_bits`-wide lanes (8, 16, 32 or 64). `u128` is wide
/// enough that the widest lane (64 bits) never risks overflowing the
/// accumulator itself; the wraparound the hardware performs at the lane's own
/// width is reproduced by masking after the add/sub rather than by relying on
/// the primitive integer types' own wrapping.
fn wrapping_add_sub(a: u128, b: u128, lane_bits: u32, is_add: bool) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let mut result = 0u128;
    let mut shift = 0;
    while shift < 128 {
        let av = (a >> shift) & lane_mask;
        let bv = (b >> shift) & lane_mask;
        let r = if is_add {
            av.wrapping_add(bv)
        } else {
            av.wrapping_sub(bv)
        };
        result |= (r & lane_mask) << shift;
        shift += lane_bits;
    }
    result
}

/// Saturating add/sub at byte or word lanes, signed or unsigned per `signed`.
/// PADDSB/PADDSW/PSUBSB/PSUBSW are the signed forms; PADDUSB/PADDUSW/
/// PSUBUSB/PSUBUSW the unsigned ones. `lane_bits` is 8 or 16 — this family has
/// no dword or qword form.
fn sat_add_sub(a: u128, b: u128, lane_bits: u32, signed: bool, is_add: bool) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let mut result = 0u128;
    let mut shift = 0;
    while shift < 128 {
        let araw = (a >> shift) & lane_mask;
        let braw = (b >> shift) & lane_mask;
        let lane = match (signed, lane_bits) {
            (true, 8) => {
                let av = araw as u8 as i8;
                let bv = braw as u8 as i8;
                let r = if is_add {
                    av.saturating_add(bv)
                } else {
                    av.saturating_sub(bv)
                };
                r as u8 as u128
            }
            (true, 16) => {
                let av = araw as u16 as i16;
                let bv = braw as u16 as i16;
                let r = if is_add {
                    av.saturating_add(bv)
                } else {
                    av.saturating_sub(bv)
                };
                r as u16 as u128
            }
            (false, 8) => {
                let av = araw as u8;
                let bv = braw as u8;
                let r = if is_add {
                    av.saturating_add(bv)
                } else {
                    av.saturating_sub(bv)
                };
                r as u128
            }
            (false, 16) => {
                let av = araw as u16;
                let bv = braw as u16;
                let r = if is_add {
                    av.saturating_add(bv)
                } else {
                    av.saturating_sub(bv)
                };
                r as u128
            }
            _ => unreachable!("saturating add/sub is only defined at byte or word lanes"),
        };
        result |= lane << shift;
        shift += lane_bits;
    }
    result
}

/// PMULLW: signed 16x16 multiply, low 16 bits of each product kept.
fn mullw(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..8 {
        let shift = i * 16;
        let av = ((a >> shift) & 0xFFFF) as i16;
        let bv = ((b >> shift) & 0xFFFF) as i16;
        let product = (av as i32) * (bv as i32);
        result |= ((product & 0xFFFF) as u128) << shift;
    }
    result
}

/// PMULHW: signed 16x16 multiply, high 16 bits of each 32-bit product kept.
fn mulhw(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..8 {
        let shift = i * 16;
        let av = ((a >> shift) & 0xFFFF) as i16;
        let bv = ((b >> shift) & 0xFFFF) as i16;
        let product = (av as i32) * (bv as i32);
        result |= (((product >> 16) & 0xFFFF) as u128) << shift;
    }
    result
}

/// PMULHUW: unsigned 16x16 multiply, high 16 bits of each 32-bit product kept.
fn mulhuw(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..8 {
        let shift = i * 16;
        let av = ((a >> shift) & 0xFFFF) as u16;
        let bv = ((b >> shift) & 0xFFFF) as u16;
        let product = (av as u32) * (bv as u32);
        result |= (((product >> 16) & 0xFFFF) as u128) << shift;
    }
    result
}

/// PMULHRSW: signed 16x16 multiply, keep bits [30:14] of the product rounded
/// to the nearest (with ties rounding up, per the SDM's `+ 1` before the final
/// shift) into a signed 16-bit result.
fn mulhrsw(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..8 {
        let shift = i * 16;
        let av = ((a >> shift) & 0xFFFF) as u16 as i16 as i32;
        let bv = ((b >> shift) & 0xFFFF) as u16 as i16 as i32;
        let temp = av * bv;
        let rounded = (((temp >> 14) + 1) >> 1) as i16;
        result |= (rounded as u16 as u128) << shift;
    }
    result
}

/// PMULLD: signed 32x32 multiply, low 32 bits of each product kept (wrapping,
/// same as the SSE4.1 `execute_pmulld`).
fn mulld(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..4 {
        let shift = i * 32;
        let av = ((a >> shift) & 0xFFFF_FFFF) as u32 as i32;
        let bv = ((b >> shift) & 0xFFFF_FFFF) as u32 as i32;
        let product = av.wrapping_mul(bv);
        result |= (product as u32 as u128) << shift;
    }
    result
}

/// PMULUDQ: unsigned 32x32->64 multiply of the even dwords (0 and 2) only;
/// dwords 1 and 3 are ignored. Dword 0 feeds result qword 0, dword 2 feeds
/// result qword 1.
fn muludq(a: u128, b: u128) -> u128 {
    let a0 = (a & 0xFFFF_FFFF) as u32 as u64;
    let b0 = (b & 0xFFFF_FFFF) as u32 as u64;
    let low = a0 * b0;

    let a2 = ((a >> 64) & 0xFFFF_FFFF) as u32 as u64;
    let b2 = ((b >> 64) & 0xFFFF_FFFF) as u32 as u64;
    let high = a2 * b2;

    (low as u128) | ((high as u128) << 64)
}

/// PMULDQ: signed 32x32->64 multiply of the even dwords (0 and 2) only, same
/// lane selection as [`muludq`] but sign-extended before multiplying.
fn muldq(a: u128, b: u128) -> u128 {
    let a0 = (a & 0xFFFF_FFFF) as u32 as i32 as i64;
    let b0 = (b & 0xFFFF_FFFF) as u32 as i32 as i64;
    let low = a0.wrapping_mul(b0);

    let a2 = ((a >> 64) & 0xFFFF_FFFF) as u32 as i32 as i64;
    let b2 = ((b >> 64) & 0xFFFF_FFFF) as u32 as i32 as i64;
    let high = a2.wrapping_mul(b2);

    (low as u64 as u128) | ((high as u64 as u128) << 64)
}

/// PAVGB/PAVGW: unsigned rounding average `(a + b + 1) >> 1` at `lane_bits`
/// (8 or 16) lanes. Matches `packed_misc.rs`'s inlined SSE math.
fn avg_lanes(a: u128, b: u128, lane_bits: u32) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let mut result = 0u128;
    let mut shift = 0;
    while shift < 128 {
        let av = (a >> shift) & lane_mask;
        let bv = (b >> shift) & lane_mask;
        let avg = (av + bv + 1) >> 1;
        result |= (avg & lane_mask) << shift;
        shift += lane_bits;
    }
    result
}

/// PSADBW: eight unsigned byte |a - b| differences, summed into the low
/// quadword; the same for the high eight bytes, summed into the high
/// quadword. Matches `packed_misc.rs`'s `execute_psadbw`.
fn sad_halves(a: u128, b: u128) -> u128 {
    let mut sum_low = 0u16;
    for i in 0..8 {
        let shift = i * 8;
        let av = ((a >> shift) & 0xFF) as u8;
        let bv = ((b >> shift) & 0xFF) as u8;
        sum_low += av.abs_diff(bv) as u16;
    }
    let mut sum_high = 0u16;
    for i in 8..16 {
        let shift = i * 8;
        let av = ((a >> shift) & 0xFF) as u8;
        let bv = ((b >> shift) & 0xFF) as u8;
        sum_high += av.abs_diff(bv) as u16;
    }
    (sum_low as u128) | ((sum_high as u128) << 64)
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// The VEX 3-operand plumbing shared by every instruction in this file:
    /// `dst = op0`, `src1 = op1`, `src2 = op2/m128/m256`. Applies `op`
    /// independently to each 128-bit half (one half at VEX.128, two at
    /// VEX.256 — AVX2 packed-integer instructions never cross that boundary)
    /// and writes with the width-correct VEX semantics: `try_write_ymm` for
    /// the full 256-bit destination at 256 bits, `try_write_xmm` — which
    /// architecturally zeroes YMM bits 255:128 — at 128 bits.
    pub(crate) fn execute_vex_binop(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        op: impl Fn(u128, u128) -> u128,
    ) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 3 operands"
            )));
        }

        let is_256bit = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;

        if is_256bit {
            let src1 = self.engine.cpu.try_read_ymm(src1_reg)?;
            let src2 = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported {mnemonic} source operand type: {kind:?}"
                    )));
                }
            };

            let result = [op(src1[0], src2[0]), op(src1[1], src2[1])];
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            let src1 = self.engine.cpu.try_read_xmm(src1_reg)?;
            let src2 = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported {mnemonic} source operand type: {kind:?}"
                    )));
                }
            };

            let result = op(src1, src2);
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    /// The VEX 2-operand plumbing for PABSB/PABSW/PABSD's AVX forms:
    /// `dst = op0`, `src = op1/m128/m256`. Same per-half application and
    /// width-correct write as [`execute_vex_binop`].
    pub(crate) fn execute_vex_unop(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        op: impl Fn(u128) -> u128,
    ) -> Result<()> {
        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 2 operands"
            )));
        }

        let is_256bit = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;

        if is_256bit {
            let src = match inst.op_kind(1) {
                OpKind::Register => {
                    let src_reg = self.convert_register(inst.op_register(1))?;
                    self.engine.cpu.try_read_ymm(src_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 1)?,
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported {mnemonic} source operand type: {kind:?}"
                    )));
                }
            };

            let result = [op(src[0]), op(src[1])];
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            let src = match inst.op_kind(1) {
                OpKind::Register => {
                    let src_reg = self.convert_register(inst.op_register(1))?;
                    self.engine.cpu.try_read_xmm(src_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 1)?;
                    self.read_memory_128(addr)?
                }
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported {mnemonic} source operand type: {kind:?}"
                    )));
                }
            };

            let result = op(src);
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    // -- Add/sub, wrapping ---------------------------------------------------

    pub(crate) fn execute_vpaddb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPADDB", |a, b| wrapping_add_sub(a, b, 8, true))
    }
    pub(crate) fn execute_vpaddw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPADDW", |a, b| wrapping_add_sub(a, b, 16, true))
    }
    pub(crate) fn execute_vpaddd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPADDD", |a, b| wrapping_add_sub(a, b, 32, true))
    }
    pub(crate) fn execute_vpaddq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPADDQ", |a, b| wrapping_add_sub(a, b, 64, true))
    }
    pub(crate) fn execute_vpsubb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSUBB", |a, b| wrapping_add_sub(a, b, 8, false))
    }
    pub(crate) fn execute_vpsubw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSUBW", |a, b| wrapping_add_sub(a, b, 16, false))
    }
    pub(crate) fn execute_vpsubd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSUBD", |a, b| wrapping_add_sub(a, b, 32, false))
    }
    pub(crate) fn execute_vpsubq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSUBQ", |a, b| wrapping_add_sub(a, b, 64, false))
    }

    // -- Add/sub, saturating --------------------------------------------------

    pub(crate) fn execute_vpaddsb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPADDSB", |a, b| sat_add_sub(a, b, 8, true, true))
    }
    pub(crate) fn execute_vpaddsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPADDSW", |a, b| sat_add_sub(a, b, 16, true, true))
    }
    pub(crate) fn execute_vpaddusb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPADDUSB", |a, b| sat_add_sub(a, b, 8, false, true))
    }
    pub(crate) fn execute_vpaddusw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPADDUSW", |a, b| sat_add_sub(a, b, 16, false, true))
    }
    pub(crate) fn execute_vpsubsb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSUBSB", |a, b| sat_add_sub(a, b, 8, true, false))
    }
    pub(crate) fn execute_vpsubsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSUBSW", |a, b| sat_add_sub(a, b, 16, true, false))
    }
    pub(crate) fn execute_vpsubusb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSUBUSB", |a, b| sat_add_sub(a, b, 8, false, false))
    }
    pub(crate) fn execute_vpsubusw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSUBUSW", |a, b| sat_add_sub(a, b, 16, false, false))
    }

    // -- Multiply ---------------------------------------------------------------

    pub(crate) fn execute_vpmullw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMULLW", mullw)
    }
    pub(crate) fn execute_vpmulld(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMULLD", mulld)
    }
    pub(crate) fn execute_vpmulhw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMULHW", mulhw)
    }
    pub(crate) fn execute_vpmulhuw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMULHUW", mulhuw)
    }
    pub(crate) fn execute_vpmulhrsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMULHRSW", mulhrsw)
    }
    pub(crate) fn execute_vpmuludq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMULUDQ", muludq)
    }
    pub(crate) fn execute_vpmuldq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMULDQ", muldq)
    }

    // -- Average ------------------------------------------------------------

    pub(crate) fn execute_vpavgb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPAVGB", |a, b| avg_lanes(a, b, 8))
    }
    pub(crate) fn execute_vpavgw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPAVGW", |a, b| avg_lanes(a, b, 16))
    }

    // -- Min/max ----------------------------------------------------------------

    pub(crate) fn execute_vpminsb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMINSB", |a, b| packed_minmax(a, b, 8, true, false))
    }
    pub(crate) fn execute_vpminsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMINSW", |a, b| packed_minmax(a, b, 16, true, false))
    }
    pub(crate) fn execute_vpminsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMINSD", |a, b| packed_minmax(a, b, 32, true, false))
    }
    pub(crate) fn execute_vpminub(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMINUB", |a, b| packed_minmax(a, b, 8, false, false))
    }
    pub(crate) fn execute_vpminuw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMINUW", |a, b| {
            packed_minmax(a, b, 16, false, false)
        })
    }
    pub(crate) fn execute_vpminud(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMINUD", |a, b| {
            packed_minmax(a, b, 32, false, false)
        })
    }
    pub(crate) fn execute_vpmaxsb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMAXSB", |a, b| packed_minmax(a, b, 8, true, true))
    }
    pub(crate) fn execute_vpmaxsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMAXSW", |a, b| packed_minmax(a, b, 16, true, true))
    }
    pub(crate) fn execute_vpmaxsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMAXSD", |a, b| packed_minmax(a, b, 32, true, true))
    }
    pub(crate) fn execute_vpmaxub(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMAXUB", |a, b| packed_minmax(a, b, 8, false, true))
    }
    pub(crate) fn execute_vpmaxuw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMAXUW", |a, b| packed_minmax(a, b, 16, false, true))
    }
    pub(crate) fn execute_vpmaxud(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMAXUD", |a, b| packed_minmax(a, b, 32, false, true))
    }

    // -- Absolute value / sign -----------------------------------------------

    pub(crate) fn execute_vpabsb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop(inst, "VPABSB", |src| packed_abs(src, 8))
    }
    pub(crate) fn execute_vpabsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop(inst, "VPABSW", |src| packed_abs(src, 16))
    }
    pub(crate) fn execute_vpabsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop(inst, "VPABSD", |src| packed_abs(src, 32))
    }
    pub(crate) fn execute_vpsignb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSIGNB", |a, b| packed_sign(a, b, 8))
    }
    pub(crate) fn execute_vpsignw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSIGNW", |a, b| packed_sign(a, b, 16))
    }
    pub(crate) fn execute_vpsignd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSIGND", |a, b| packed_sign(a, b, 32))
    }

    // -- Sum of absolute differences -----------------------------------------

    pub(crate) fn execute_vpsadbw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSADBW", sad_halves)
    }
}
