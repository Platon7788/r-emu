//! The AVX floating-point arithmetic, packed and scalar.
//!
//! Everything here goes through the same VEX plumbing the AVX2 integer
//! handlers use — [`execute_vex_binop`](ExecutionContext::execute_vex_binop)
//! and [`execute_vex_unop`](ExecutionContext::execute_vex_unop) for the packed
//! forms, [`execute_vex_scalar`](ExecutionContext::execute_vex_scalar) for the
//! scalar ones — so the two rules that make a VEX form different from its SSE
//! original are each written once:
//!
//! * **VEX.128 zeroes bits 255:128 of the destination** (SDM Vol. 1 §3.4.1.1).
//!   That lives in `try_write_xmm`, which every 128-bit path below reaches.
//! * **A VEX scalar form merges from source 1, not from the destination.**
//!   `VADDSD xmm1, xmm2, xmm3` computes lane 0 from xmm2 and xmm3 and takes
//!   `DEST[127:64]` from **xmm2** — the destination's own upper lanes are not
//!   read at all, which is exactly the opposite of `ADDSD xmm1, xmm2`. Taking
//!   them from the destination is the characteristic bug, and it is invisible
//!   to any test whose destination and first source are the same register, so
//!   the oracle cases in `tests/differential/avx.rs` deliberately use three
//!   distinct registers.
//!
//! The lane arithmetic itself is `sse_arithmetic.rs`'s: `map_packed`,
//! `map_lanes`, `sse_binary`, `sse_max`, `sse_min` and the rounding-aware
//! square roots. Nothing about a value changes when it is computed under a VEX
//! prefix, so a second copy of the NaN rules here would only be a second place
//! for them to be wrong.

use super::fp_exceptions::{
    FpFlags, flagged_add, flagged_div, flagged_max, flagged_min, flagged_mul, flagged_sqrt,
    flagged_sub,
};
use super::sse_arithmetic::{map_addsub, map_horizontal, map_lanes, map_packed};
use super::{RoundingMode, SseFloat, sse_reciprocal, sse_rsqrt};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// The bits a scalar form leaves as the merge source's: everything above lane 0.
pub(super) fn keep_above(lane_bits: u32) -> u128 {
    !((1u128 << lane_bits) - 1)
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    // -----------------------------------------------------------------------
    // The scalar plumbing. Three operands, one lane computed, the rest of the
    // 128 bits taken from source 1, and bits 255:128 zeroed.
    // -----------------------------------------------------------------------

    /// The low `lane_bits` bits of a VEX scalar form's third operand — an XMM
    /// register's lane 0, or a 4- or 8-byte load.
    ///
    /// The load width is the *lane* width and not 16 bytes, which matters:
    /// `VADDSD xmm1, xmm2, m64` reads eight bytes, and an implementation that
    /// read sixteen would fault on an operand sitting in the last eight bytes
    /// of a page.
    fn vex_scalar_source(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        lane_bits: u32,
    ) -> Result<u128> {
        match inst.op_kind(2) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(2))?;
                Ok(self.engine.cpu.try_read_xmm(src_reg)? & !keep_above(lane_bits))
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 2)?;
                if lane_bits == 32 {
                    Ok(self.read_memory_32(addr)? as u128)
                } else {
                    Ok(self.read_memory_64(addr)? as u128)
                }
            }
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {mnemonic} source operand type: {kind:?}"
            ))),
        }
    }

    /// `dst = op0`, `src1 = op1`, `src2 = op2/m32/m64`: lane 0 of the result is
    /// `op(src1_low, src2_low)`, bits 127:`lane_bits` come from **src1**, and
    /// bits 255:128 are zeroed.
    ///
    /// `op` receives the two low lanes already masked to `lane_bits` and
    /// returns the new low lane. The raw-bits signature is what lets the moves
    /// share this with the arithmetic: `VMOVSS`'s three-operand form is exactly
    /// this merge with `op = |_, src2| src2`, so "which bits does a VEX scalar
    /// form keep" is answered in one place for the whole family rather than
    /// once per mnemonic.
    pub(super) fn execute_vex_scalar(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        lane_bits: u32,
        op: impl FnOnce(u128, u128) -> u128,
    ) -> Result<()> {
        // Three operands, or four when the form carries an imm8 -- VCMPSS,
        // VCMPSD, VROUNDSS and VROUNDSD. The immediate is always last and the
        // three that matter here keep their positions, so the merge is the same
        // either way; the caller has already read the immediate off `inst`.
        let imm_form = inst.op_count() == 4 && inst.op_kind(3) == OpKind::Immediate8;
        if !(inst.op_count() == 3 || imm_form) {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires 3 operands, or 3 operands and an immediate"
            )));
        }

        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;
        let src1 = self.engine.cpu.try_read_xmm(src1_reg)?;
        let src2 = self.vex_scalar_source(inst, mnemonic, lane_bits)?;

        let low = op(src1 & !keep_above(lane_bits), src2) & !keep_above(lane_bits);
        let result = (src1 & keep_above(lane_bits)) | low;
        self.engine.cpu.try_write_xmm(dst_reg, result)
    }

    /// [`execute_vex_scalar`](Self::execute_vex_scalar) with the two lanes read
    /// as IEEE-754 values of the closure's own type, which is where the lane
    /// width comes from.
    fn execute_vex_scalar_float<T: SseFloat>(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        op: impl FnOnce(T, T) -> T,
    ) -> Result<()> {
        self.execute_vex_scalar(inst, mnemonic, T::LANE_BITS, |a, b| {
            op(T::from_lane(a), T::from_lane(b)).to_lane()
        })
    }

    // -----------------------------------------------------------------------
    // Packed arithmetic. The destination is a third operand rather than one of
    // the sources, so — unlike the SSE forms — source 1 is op1 and it is op1's
    // NaN that survives a pair of them. `execute_vex_binop` passes them to
    // `map_packed` in that order.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_vaddps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VADDPS", |a, b| {
            map_packed(a, b, |x: f32, y| flagged_add(&flags, mode, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vsubps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VSUBPS", |a, b| {
            map_packed(a, b, |x: f32, y| flagged_sub(&flags, mode, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vmulps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VMULPS", |a, b| {
            map_packed(a, b, |x: f32, y| flagged_mul(&flags, mode, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vdivps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VDIVPS", |a, b| {
            map_packed(a, b, |x: f32, y| flagged_div(&flags, mode, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vaddpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VADDPD", |a, b| {
            map_packed(a, b, |x: f64, y| flagged_add(&flags, mode, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vsubpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VSUBPD", |a, b| {
            map_packed(a, b, |x: f64, y| flagged_sub(&flags, mode, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vmulpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VMULPD", |a, b| {
            map_packed(a, b, |x: f64, y| flagged_mul(&flags, mode, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vdivpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VDIVPD", |a, b| {
            map_packed(a, b, |x: f64, y| flagged_div(&flags, mode, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    // MIN and MAX return *source 2* whenever either operand is a NaN or the two
    // are zeros of opposite sign — see `sse_max`, which is where that rule lives
    // and why `f64::max` cannot implement it.

    pub(crate) fn execute_vmaxps(&mut self, inst: &Instruction) -> Result<()> {
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VMAXPS", |a, b| {
            map_packed(a, b, |x: f32, y| flagged_max(&flags, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vminps(&mut self, inst: &Instruction) -> Result<()> {
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VMINPS", |a, b| {
            map_packed(a, b, |x: f32, y| flagged_min(&flags, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vmaxpd(&mut self, inst: &Instruction) -> Result<()> {
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VMAXPD", |a, b| {
            map_packed(a, b, |x: f64, y| flagged_max(&flags, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vminpd(&mut self, inst: &Instruction) -> Result<()> {
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VMINPD", |a, b| {
            map_packed(a, b, |x: f64, y| flagged_min(&flags, x, y))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    // The square roots are two-operand — the whole destination comes from the
    // source — and are the one family here that MXCSR's rounding control
    // actually reaches; see `RoundingMode::sqrt_f64`.

    pub(crate) fn execute_vsqrtps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_unop(inst, "VSQRTPS", |src| {
            map_lanes(src, |a: f32| flagged_sqrt(&flags, mode, a))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vsqrtpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_unop(inst, "VSQRTPD", |src| {
            map_lanes(src, |a: f64| flagged_sqrt(&flags, mode, a))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Scalar arithmetic. VEX.LIG, so there is no 256-bit form to branch on:
    // one lane is computed and the other 96 or 64 bits of the low half are
    // source 1's.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_vaddss(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VADDSS", |a: f32, b| flagged_add(&flags, mode, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vsubss(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VSUBSS", |a: f32, b| flagged_sub(&flags, mode, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vmulss(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VMULSS", |a: f32, b| flagged_mul(&flags, mode, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vdivss(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VDIVSS", |a: f32, b| flagged_div(&flags, mode, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vaddsd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VADDSD", |a: f64, b| flagged_add(&flags, mode, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vsubsd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VSUBSD", |a: f64, b| flagged_sub(&flags, mode, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vmulsd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VMULSD", |a: f64, b| flagged_mul(&flags, mode, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vdivsd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VDIVSD", |a: f64, b| flagged_div(&flags, mode, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    /// `VSQRTSS xmm1, xmm2, xmm3/m32`. The square root has one input, and it is
    /// **source 2**; source 1 contributes only the bits above lane 0. So this is
    /// still a three-operand merge and the first argument of the closure is
    /// deliberately unused — the SSE `SQRTSS` reads the same shape with the
    /// destination playing source 1, which is precisely the difference the
    /// three-register oracle cases pin.
    pub(crate) fn execute_vsqrtss(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VSQRTSS", |_src1: f32, src2| {
            flagged_sqrt(&flags, mode, src2)
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    /// `VSQRTSD xmm1, xmm2, xmm3/m64` — [`execute_vsqrtss`](Self::execute_vsqrtss)
    /// at double precision.
    pub(crate) fn execute_vsqrtsd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VSQRTSD", |_src1: f64, src2| {
            flagged_sqrt(&flags, mode, src2)
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    // -----------------------------------------------------------------------
    // VMOVSS and VMOVSD. They live beside the scalar arithmetic rather than in
    // `data_transfer.rs` because the thing they get wrong is the arithmetic
    // family's merge rule, not anything about moving data — and because they
    // are the one place in the ISA where the *same mnemonic* both merges and
    // zeroes depending on the operand form.
    // -----------------------------------------------------------------------

    /// `VMOVSS`/`VMOVSD`, whose two encodings do opposite things to the bits the
    /// instruction does not compute:
    ///
    /// * **three operands** (`VMOVSD xmm1, xmm2, xmm3`) is the register-source
    ///   merge — `DEST[63:0] := SRC2[63:0]`, `DEST[127:64] := SRC1[127:64]`,
    ///   `DEST[255:128] := 0`. Identical in shape to `VADDSD`, which is why it
    ///   goes through the same helper with the arithmetic replaced by "take
    ///   source 2".
    /// * **two operands** is a load or a store. The load
    ///   (`VMOVSD xmm1, m64`) **zeroes the entire rest of the register** —
    ///   `DEST[255:64] := 0`, not just the upper 128 — and the store writes the
    ///   lane and touches no register at all.
    ///
    /// An implementation that treated the load as a merge is right about lane 0
    /// and wrong about 192 bits, and only a draw whose destination had non-zero
    /// bits above lane 0 can tell the two apart.
    fn execute_vex_move_scalar(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        lane_bits: u32,
    ) -> Result<()> {
        if inst.op_count() == 3 {
            return self.execute_vex_scalar(inst, mnemonic, lane_bits, |_src1, src2| src2);
        }

        match (inst.op_kind(0), inst.op_kind(1)) {
            (OpKind::Register, OpKind::Memory) => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                let addr = self.calculate_memory_address(inst, 1)?;
                let value = if lane_bits == 32 {
                    self.read_memory_32(addr)? as u128
                } else {
                    self.read_memory_64(addr)? as u128
                };
                self.engine.cpu.try_write_xmm(dst_reg, value)
            }
            (OpKind::Memory, OpKind::Register) => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                let value = self.engine.cpu.try_read_xmm(src_reg)? as u64;
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, value, (lane_bits / 8) as usize)
            }
            (a, b) => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {mnemonic} operand types: {a:?}, {b:?}"
            ))),
        }
    }

    pub(crate) fn execute_vmovss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_move_scalar(inst, "VMOVSS", 32)
    }

    pub(crate) fn execute_vmovsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_move_scalar(inst, "VMOVSD", 64)
    }
    /// `VMAXSS`/`VMINSS`/`VMAXSD`/`VMINSD` -- the scalar members of a family
    /// whose packed forms were already here, and which the probe found missing
    /// while every packed sibling dispatched.
    ///
    /// [`sse_max`](super::sse_max)/[`sse_min`](super::sse_min) carry the rule
    /// that makes them not `f64::max`: a NaN in either operand returns **source
    /// 2**, unquieted, and so do two zeros of opposite sign. Nothing about that
    /// changes under a VEX prefix. What changes is where `DEST[127:32]` comes
    /// from, and that is `execute_vex_scalar_float`'s answer rather than a
    /// second one. The flags are `fp_exceptions::min_max_flags`', and are the
    /// one thing here that is *not* what the neighbouring arithmetic does: a
    /// quiet NaN operand is an invalid operation for this family alone.
    pub(crate) fn execute_vmaxss(&mut self, inst: &Instruction) -> Result<()> {
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VMAXSS", |a: f32, b| flagged_max(&flags, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vminss(&mut self, inst: &Instruction) -> Result<()> {
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VMINSS", |a: f32, b| flagged_min(&flags, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vmaxsd(&mut self, inst: &Instruction) -> Result<()> {
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VMAXSD", |a: f64, b| flagged_max(&flags, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vminsd(&mut self, inst: &Instruction) -> Result<()> {
        let flags = FpFlags::new();
        self.execute_vex_scalar_float(inst, "VMINSD", |a: f64, b| flagged_min(&flags, a, b))?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    // -----------------------------------------------------------------------
    // The reciprocal approximations. Single precision only -- there is no
    // VRCPPD. What remu64 returns, and why it is not bit-comparable to any
    // particular CPU, is set out on `sse_reciprocal`; the oracle compares the
    // pinned rows of the SDM's result table exactly and the rest under the
    // architectural error bound.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_vrcpps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop(inst, "VRCPPS", |src| map_lanes(src, sse_reciprocal))
    }

    pub(crate) fn execute_vrsqrtps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop(inst, "VRSQRTPS", |src| map_lanes(src, sse_rsqrt))
    }

    /// `VRCPSS xmm1, xmm2, xmm3/m32` -- the approximation is taken of **source
    /// 2**; source 1 contributes only the bits above lane 0, exactly as for
    /// `VSQRTSS`.
    pub(crate) fn execute_vrcpss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VRCPSS", |_src1: f32, src2| sse_reciprocal(src2))
    }

    pub(crate) fn execute_vrsqrtss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VRSQRTSS", |_src1: f32, src2| sse_rsqrt(src2))
    }

    // -----------------------------------------------------------------------
    // SSE3's float family under a VEX prefix. Every one of these is defined
    // **per 128-bit lane** at 256 bits -- `VHADDPS ymm0, ymm1, ymm2` pairs
    // neighbours inside each lane and interleaves source 1's sums with source
    // 2's within that lane, rather than treating the register as eight lanes --
    // so `execute_vex_binop`'s per-half application is the architecture and not
    // an approximation of it.
    //
    // The pairing, the direction and the parity all live on `map_horizontal`
    // and `map_addsub`, measured against silicon for the SSE forms and reused
    // here unchanged: a value does not change because it was computed under a
    // different prefix, and a second copy of those rules would only be a second
    // place for them to be wrong.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_vhaddps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VHADDPS", |a, b| {
            map_horizontal(a, b, |even: f32, odd| flagged_add(&flags, mode, even, odd))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vhaddpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VHADDPD", |a, b| {
            map_horizontal(a, b, |even: f64, odd| flagged_add(&flags, mode, even, odd))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vhsubps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VHSUBPS", |a, b| {
            map_horizontal(a, b, |even: f32, odd| flagged_sub(&flags, mode, even, odd))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vhsubpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VHSUBPD", |a, b| {
            map_horizontal(a, b, |even: f64, odd| flagged_sub(&flags, mode, even, odd))
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vaddsubps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VADDSUBPS", |a, b| {
            map_addsub::<f32>(&flags, mode, a, b)
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_vaddsubpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.execute_vex_binop(inst, "VADDSUBPD", |a, b| {
            map_addsub::<f64>(&flags, mode, a, b)
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    /// The merge half of every scalar form whose result lane is a *different*
    /// width from the operand it read, in **either** encoding: `CVTSS2SD` (32
    /// bits in, 64 out), `CVTSD2SS` (64 in, 32 out), `CVTSI2SS`/`CVTSI2SD`
    /// (whose source is a GPR or a memory operand and not a lane at all), and
    /// `ROUNDSS`/`ROUNDSD`, whose extra `imm8` puts source 1 in a different
    /// place from the arithmetic forms'.
    ///
    /// The rule is [`execute_vex_scalar`](Self::execute_vex_scalar)'s and is
    /// argued there, with `vex` choosing between its two halves:
    ///
    /// * **legacy SSE** keeps the bits above the destination's lane from the
    ///   **destination**, and leaves `DEST[255:128]` alone;
    /// * **VEX** keeps them from **source 1** — operand 1, which the SSE
    ///   encoding does not have — and zeroes `DEST[255:128]`.
    ///
    /// Taking them from the destination under a VEX prefix is the
    /// characteristic bug, and it is invisible to any case whose destination
    /// and source 1 are the same register.
    ///
    /// `value` is the already-computed low lane, because reading a GPR, reading
    /// an XMM lane and rounding one have nothing in common to share.
    pub(super) fn write_scalar_lane(
        &mut self,
        inst: &Instruction,
        dst_bits: u32,
        value: u128,
        vex: bool,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let merge_from = if vex {
            self.convert_register(inst.op_register(1))?
        } else {
            dst_reg
        };
        let kept = self.engine.cpu.try_read_xmm(merge_from)? & keep_above(dst_bits);
        let result = kept | (value & !keep_above(dst_bits));
        if vex {
            self.engine.cpu.try_write_xmm(dst_reg, result)
        } else {
            self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
        }
    }
}
