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

use super::sse_arithmetic::{map_lanes, map_packed};
use super::{RoundingMode, SseFloat, sse_binary, sse_max, sse_min, sse_unary};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// The bits a scalar form leaves as source 1's: everything above lane 0.
fn keep_above(lane_bits: u32) -> u128 {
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
    fn execute_vex_scalar(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        lane_bits: u32,
        op: impl FnOnce(u128, u128) -> u128,
    ) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 3 operands"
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
        self.execute_vex_binop(inst, "VADDPS", |a, b| {
            map_packed(a, b, |x: f32, y| sse_binary(x, y, |p, q| p + q))
        })
    }

    pub(crate) fn execute_vsubps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VSUBPS", |a, b| {
            map_packed(a, b, |x: f32, y| sse_binary(x, y, |p, q| p - q))
        })
    }

    pub(crate) fn execute_vmulps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VMULPS", |a, b| {
            map_packed(a, b, |x: f32, y| sse_binary(x, y, |p, q| p * q))
        })
    }

    pub(crate) fn execute_vdivps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VDIVPS", |a, b| {
            map_packed(a, b, |x: f32, y| sse_binary(x, y, |p, q| p / q))
        })
    }

    pub(crate) fn execute_vaddpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VADDPD", |a, b| {
            map_packed(a, b, |x: f64, y| sse_binary(x, y, |p, q| p + q))
        })
    }

    pub(crate) fn execute_vsubpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VSUBPD", |a, b| {
            map_packed(a, b, |x: f64, y| sse_binary(x, y, |p, q| p - q))
        })
    }

    pub(crate) fn execute_vmulpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VMULPD", |a, b| {
            map_packed(a, b, |x: f64, y| sse_binary(x, y, |p, q| p * q))
        })
    }

    pub(crate) fn execute_vdivpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VDIVPD", |a, b| {
            map_packed(a, b, |x: f64, y| sse_binary(x, y, |p, q| p / q))
        })
    }

    // MIN and MAX return *source 2* whenever either operand is a NaN or the two
    // are zeros of opposite sign — see `sse_max`, which is where that rule lives
    // and why `f64::max` cannot implement it.

    pub(crate) fn execute_vmaxps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VMAXPS", |a, b| map_packed(a, b, sse_max::<f32>))
    }

    pub(crate) fn execute_vminps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VMINPS", |a, b| map_packed(a, b, sse_min::<f32>))
    }

    pub(crate) fn execute_vmaxpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VMAXPD", |a, b| map_packed(a, b, sse_max::<f64>))
    }

    pub(crate) fn execute_vminpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VMINPD", |a, b| map_packed(a, b, sse_min::<f64>))
    }

    // The square roots are two-operand — the whole destination comes from the
    // source — and are the one family here that MXCSR's rounding control
    // actually reaches; see `RoundingMode::sqrt_f64`.

    pub(crate) fn execute_vsqrtps(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.execute_vex_unop(inst, "VSQRTPS", move |src| {
            map_lanes(src, |a: f32| sse_unary(a, |x| mode.sqrt_f32(x)))
        })
    }

    pub(crate) fn execute_vsqrtpd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.execute_vex_unop(inst, "VSQRTPD", move |src| {
            map_lanes(src, |a: f64| sse_unary(a, |x| mode.sqrt_f64(x)))
        })
    }

    // -----------------------------------------------------------------------
    // Scalar arithmetic. VEX.LIG, so there is no 256-bit form to branch on:
    // one lane is computed and the other 96 or 64 bits of the low half are
    // source 1's.
    // -----------------------------------------------------------------------

    pub(crate) fn execute_vaddss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VADDSS", |a: f32, b| sse_binary(a, b, |x, y| x + y))
    }

    pub(crate) fn execute_vsubss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VSUBSS", |a: f32, b| sse_binary(a, b, |x, y| x - y))
    }

    pub(crate) fn execute_vmulss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VMULSS", |a: f32, b| sse_binary(a, b, |x, y| x * y))
    }

    pub(crate) fn execute_vdivss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VDIVSS", |a: f32, b| sse_binary(a, b, |x, y| x / y))
    }

    pub(crate) fn execute_vaddsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VADDSD", |a: f64, b| sse_binary(a, b, |x, y| x + y))
    }

    pub(crate) fn execute_vsubsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VSUBSD", |a: f64, b| sse_binary(a, b, |x, y| x - y))
    }

    pub(crate) fn execute_vmulsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VMULSD", |a: f64, b| sse_binary(a, b, |x, y| x * y))
    }

    pub(crate) fn execute_vdivsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_scalar_float(inst, "VDIVSD", |a: f64, b| sse_binary(a, b, |x, y| x / y))
    }

    /// `VSQRTSS xmm1, xmm2, xmm3/m32`. The square root has one input, and it is
    /// **source 2**; source 1 contributes only the bits above lane 0. So this is
    /// still a three-operand merge and the first argument of the closure is
    /// deliberately unused — the SSE `SQRTSS` reads the same shape with the
    /// destination playing source 1, which is precisely the difference the
    /// three-register oracle cases pin.
    pub(crate) fn execute_vsqrtss(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.execute_vex_scalar_float(inst, "VSQRTSS", move |_src1: f32, src2| {
            sse_unary(src2, |x| mode.sqrt_f32(x))
        })
    }

    /// `VSQRTSD xmm1, xmm2, xmm3/m64` — [`execute_vsqrtss`](Self::execute_vsqrtss)
    /// at double precision.
    pub(crate) fn execute_vsqrtsd(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.execute_vex_scalar_float(inst, "VSQRTSD", move |_src1: f64, src2| {
            sse_unary(src2, |x| mode.sqrt_f64(x))
        })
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
}
