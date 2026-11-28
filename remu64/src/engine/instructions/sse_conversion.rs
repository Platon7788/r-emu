//! The SSE/AVX conversions, the `ROUND*` family and the dot products.
//!
//! Every instruction here exists in two encodings — a legacy SSE one and a VEX
//! one — and they differ in exactly two ways, neither of which is arithmetic:
//!
//! * **A VEX.128 write zeroes bits 255:128 of the destination** (SDM Vol. 1
//!   §3.4.1.1); a legacy write leaves them alone. That lives in
//!   `try_write_xmm` versus `try_write_xmm_legacy`, and every handler below
//!   reaches one of the two through a shared writer rather than choosing for
//!   itself.
//! * **A VEX scalar form merges from source 1, not from the destination.**
//!   `VCVTSI2SD xmm1, xmm2, rcx` writes lane 0 and takes `DEST[127:64]` from
//!   **xmm2**; `CVTSI2SD xmm1, rcx` takes them from xmm1. That lives in
//!   [`write_scalar_lane`](ExecutionContext::write_scalar_lane).
//!
//! So each family is one function taking a `vex` flag, and the value it
//! computes is written once for both encodings. A second handler per encoding
//! would be a second place for the rounding, the out-of-range answer and the
//! NaN quieting to be wrong — and, since the two would be tested by different
//! cases, a second place for them to be *differently* wrong.

use super::fp_exceptions::{
    AddSub, FpFlags, flagged_float_to_int, flagged_mul, flagged_round, int_to_float_flags,
    narrow_with_flags, widen_with_flags,
};
use super::sse_arithmetic::map_lanes;
use super::{RoundingMode, SseFloat};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// The rounding mode a `ROUND*` instruction operates in, from its `imm8` and the
/// current `MXCSR`. Bit 2 of the immediate ("round using MXCSR.RC") selects the
/// current SSE rounding mode; otherwise `imm8[1:0]` names the mode directly with
/// the same two-bit encoding MXCSR uses. Bit 3 (suppress precision exception)
/// does not select a mode; `flagged_round` handles it for the exception flags.
fn round_mode(imm8: u8, mxcsr: u32) -> RoundingMode {
    if imm8 & 0x04 != 0 {
        RoundingMode::from_mxcsr(mxcsr)
    } else {
        RoundingMode::from_imm2(imm8)
    }
}

/// Round an IEEE interchange encoding without executing host FP arithmetic.
/// The guest status is accounted for separately by `flagged_round`.
fn round_lane<T: SseFloat>(value: T, mode: RoundingMode) -> T {
    let bits = value.to_lane() as u64;
    let sign_bit = 1u64 << (T::LANE_BITS - 1);
    let sign = bits & sign_bit;
    let mag = bits & (sign_bit - 1);
    let exp = (mag >> T::MANT_BITS) as i32 - T::EXP_BIAS;
    if exp > T::EMAX {
        return if mag & ((1 << T::MANT_BITS) - 1) != 0 {
            value.quieted()
        } else {
            value // infinity
        };
    }
    if mag == 0 || exp >= T::MANT_BITS as i32 {
        return value; // signed zero, or no fractional positions
    }
    let away = |nearest: bool| match mode {
        RoundingMode::Nearest => nearest,
        RoundingMode::Down => sign != 0,
        RoundingMode::Up => sign == 0,
        RoundingMode::Zero => false,
    };
    let rounded = if exp < 0 {
        let half = ((T::EXP_BIAS - 1) as u64) << T::MANT_BITS;
        // An exact half ties to signed zero.
        if away(mag > half) {
            (T::EXP_BIAS as u64) << T::MANT_BITS
        } else {
            0
        }
    } else {
        let unit = 1u64 << (T::MANT_BITS - exp as u32);
        let fraction = mag & (unit - 1);
        if fraction == 0 {
            return value;
        }
        let truncated = mag - fraction;
        // At exponent zero the units bit is the implicit leading one.
        let odd = exp == 0 || truncated & unit != 0;
        let nearest = fraction > unit / 2 || (fraction == unit / 2 && odd);
        if away(nearest) {
            truncated + unit
        } else {
            truncated
        }
    };
    T::from_lane(u128::from(sign | rounded))
}

/// Element `index` of a 256-bit value split into `bits`-wide elements.
///
/// Elements are naturally aligned and `bits` is 32 or 64, so no element
/// straddles the boundary between the two halves and the word is a division.
fn get_element(value: &[u128; 2], index: u32, bits: u32) -> u64 {
    let pos = index * bits;
    let raw = (value[(pos / 128) as usize] >> (pos % 128)) as u64;
    if bits >= 64 {
        raw
    } else {
        raw & ((1u64 << bits) - 1)
    }
}

/// [`get_element`]'s inverse: write `value` into element `index`.
fn put_element(dest: &mut [u128; 2], index: u32, bits: u32, value: u64) {
    let pos = index * bits;
    let mask = if bits >= 64 {
        u128::from(u64::MAX)
    } else {
        (1u128 << bits) - 1
    };
    dest[(pos / 128) as usize] |= (u128::from(value) & mask) << (pos % 128);
}

/// `DPPS`/`DPPD` over one 128-bit lane, and their VEX forms over each lane.
///
/// The SDM fixes the set of products that enter the sum (`imm8[7:4]`) and
/// writes the add tree out explicitly, so the arithmetic is done in native
/// precision in precisely that order rather than as a fold. (What that
/// pseudocode pins and what it merely writes down are not the same thing — see
/// the NaN section below, where the difference is the whole point.)
///
/// ```text
///   T[i]   = (imm8 bit 4+i) ? src1[i] * src2[i] : +0.0
///   T4     = (T[0] + T[1]) + (T[2] + T[3])   -- this pairing, for DPPS
///   res[i] = (imm8 bit i) ? T4 : +0.0
/// ```
///
/// # NaN operands: the multiplies are pinned, the adds are not — for both
///
/// **The SDM says so in as many words**, in identical sentences in the `DPPS`
/// and `DPPD` entries: both "follow the NaN forwarding rules stated in the
/// Software Developer's Manual, vol. 1, table 4-7", those rules "do not cover
/// horizontal prioritization of NaNs", horizontal propagation of NaNs to the
/// destination and their positioning there "is implementation dependent", and
/// the only guarantee is that at least one NaN reaches the destination.
///
/// The two halves of the tree land on opposite sides of that sentence:
///
/// * **The multiplies are vertical**, lane against lane, so table 4-7 applies
///   and the answer is fixed. Every arithmetic step below goes through
///   [`sse_binary`], which implements it (`src1`'s NaN wins, quieted; an
///   invalid operation yields the indefinite rather than the host's choice).
///   Before that it used raw `*` and `+`, so remu64 returned **source 2's** NaN
///   where the hardware returns source 1's, and the oracle case that would have
///   caught it was constrained away instead — found by the review of the commit
///   that added the case. That fix stands and is the pinned part.
/// * **The intermediate adds are the horizontal step** the SDM declines to
///   specify. Which of two different NaN payloads survives the sum of two
///   products is therefore not an architectural fact, and remu64 and the
///   silicon may both be right while disagreeing.
///
/// **An earlier revision of this comment claimed `DPPD` was the pinned one of
/// the two and that this silicon agreed with the SDM about it. Both halves of
/// that were wrong, and `tests/differential/encoding_fuzz.rs` is what found
/// it** — the sampler has no per-family constraint, so it reached the operands
/// the rosters shape away. Reproduced directly, `dppd xmm4,xmm1,7Ah` with
/// `xmm4 = 0x7ff7ffffffffffff_267cd0f270749b14` and
/// `xmm1 = 0xfff8000000000000_7ff7fffffffffffe`:
///
/// ```text
///   Temp1 = src1[0]*src2[0]  quiets src2's SNaN  -> 0x7ffffffffffffffe
///   Temp2 = src1[1]*src2[1]  quiets src1's SNaN  -> 0x7fffffffffffffff
///   SDM:  the two products added in that order  =>  the first one's payload,
///                                                   0x...fe   (remu64)
///   host: 0x7fffffffffffffff0000000000000000  =>  the second one's payload
/// ```
///
/// (The SDM has renamed those intermediates across revisions — `Temp1`/`Temp2`
/// then `Temp3` in one, `Temp1[63:0]`/`Temp1[127:64]` then `Temp2` in another —
/// so the text above names them by position instead.)
///
/// `DPPS` diverges the same way and was already measured: `VDPPS` on this
/// silicon writes `Temp2+Temp3` to destination element 0 and `Temp3+Temp2` to
/// elements 2 and 3, disagreeing with the SDM's single `Temp4` when the two
/// half-sums are different NaNs. So the family is one case and not two, and the
/// rule is the SDM sentence rather than a per-mnemonic measurement.
///
/// **remu64 follows the SDM's pseudocode and is not adjusted to match the
/// host**, which would be picking one permitted answer because this machine
/// picked it. The differential rows in `tests/differential/vex_vector_forms.rs`
/// and `final_forms.rs` constrain their draws so they compare the arithmetic
/// rather than the payload, `tests/dpps_test.rs` holds the exact cases, and the
/// `KNOWN_FINDINGS` entry in `tests/differential/encoding_fuzz.rs` is where the
/// sampler's ~13-in-5,000,000 sightings are accounted for.
fn dot_product<T>(src1: u128, src2: u128, imm8: u8, mxcsr: u32, flags: &FpFlags) -> u128
where
    T: SseFloat + Default + std::ops::Add<Output = T> + std::ops::Mul<Output = T>,
{
    let lanes = 128 / T::LANE_BITS;
    let mut t = [T::default(); 4];
    for i in 0..lanes {
        if imm8 & (1 << (4 + i)) != 0 {
            let shift = i * T::LANE_BITS;
            t[i as usize] = flagged_mul(
                flags,
                mxcsr,
                T::from_lane(src1 >> shift),
                T::from_lane(src2 >> shift),
            );
        }
    }
    // DPPD's tree is `T[0] + T[1]` and stops there. Running the four-lane tree
    // and letting the unused entries be `+0.0` is *not* the same sum, and the
    // one input that separates them is a **signed zero**: `(-0.0) + (+0.0)` is
    // `+0.0` under round-to-nearest, so a DPPD whose two products are both
    // `-0.0` came out `+0.0` here and `-0.0` on the silicon. Found by the
    // differential oracle's `vdppd xmm imm 0x31` case on the first draw that
    // multiplied a zero by a negative number; a comment three lines up used to
    // claim the collapse was exact.
    let sums = AddSub::new(mxcsr);
    let add = |a: T, b: T| sums.add(a, b);
    let total = if lanes == 2 {
        add(t[0], t[1])
    } else {
        add(add(t[0], t[1]), add(t[2], t[3]))
    };
    flags.raise(sums.flags());

    let mut result = 0u128;
    for i in 0..lanes {
        let lane = if imm8 & (1 << i) != 0 {
            total
        } else {
            T::default()
        };
        result |= lane.to_lane() << (i * T::LANE_BITS);
    }
    result
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    // -----------------------------------------------------------------------
    // Packed conversions.
    // -----------------------------------------------------------------------

    /// The source of a packed conversion: `bytes` bytes (8, 16 or 32) from
    /// operand 1, register or memory.
    ///
    /// The load width is the operand's and not the register's, which is the
    /// half of `CVTDQ2PD`/`CVTPS2PD` an implementation forgets: those name a
    /// **quadword** source (`xmm2/m64`), so the memory form reads eight bytes
    /// and the register form uses only the low half of the register.
    fn conversion_source(
        &mut self,
        inst: &Instruction,
        bytes: usize,
        what: &str,
    ) -> Result<[u128; 2]> {
        match inst.op_kind(1) {
            OpKind::Register => {
                let reg = self.convert_register(inst.op_register(1))?;
                if inst.op_register(1).is_ymm() {
                    self.engine.cpu.try_read_ymm(reg)
                } else {
                    Ok([self.engine.cpu.try_read_xmm(reg)?, 0])
                }
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                match bytes {
                    8 => Ok([u128::from(self.read_memory_64(addr)?), 0]),
                    16 => Ok([self.read_memory_128(addr)?, 0]),
                    _ => self.read_ymm_memory(inst, 1),
                }
            }
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {what} source operand type: {kind:?}"
            ))),
        }
    }

    /// Write a packed vector result, choosing the destination width from the
    /// destination register and the upper-128 rule from the encoding.
    fn write_packed_result(
        &mut self,
        inst: &Instruction,
        value: [u128; 2],
        vex: bool,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        if inst.op_register(0).is_ymm() {
            self.engine.cpu.try_write_ymm(dst_reg, value)
        } else if vex {
            self.engine.cpu.try_write_xmm(dst_reg, value[0])
        } else {
            self.engine.cpu.try_write_xmm_legacy(dst_reg, value[0])
        }
    }

    /// Every packed conversion in the ISA, in both encodings and at both vector
    /// lengths: `CVTPS2PD`, `CVTPD2PS`, `CVTDQ2PD`, `CVTDQ2PS`, `CVTPS2DQ`,
    /// `CVTTPS2DQ`, `CVTPD2DQ`, `CVTTPD2DQ` and their eight `V` forms.
    ///
    /// **They all have one shape.** `count` elements are read from operand 1
    /// and `count` written to operand 0, where
    ///
    /// ```text
    ///   count = vector length / max(src_bits, dst_bits)
    /// ```
    ///
    /// and the vector length is 256 when either operand is 256 bits wide and
    /// 128 otherwise. That one line reproduces every operand table in the
    /// family: `CVTPS2PD xmm, xmm/m64` converts two, `VCVTPS2PD ymm, xmm/m128`
    /// four, `VCVTPS2DQ ymm, ymm/m256` eight, `VCVTPD2DQ xmm, ymm/m256` four.
    /// The source operand is therefore `count * src_bits / 8` bytes and the
    /// destination `count * dst_bits / 8`, **with everything above it zero**.
    ///
    /// Both halves of that have a characteristic bug and the same shape hides
    /// both. Reading the whole 128 bits of a widening conversion's source and
    /// converting four lanes is invisible in lane 0; leaving the destination's
    /// own bits above a narrowing conversion's result is invisible unless they
    /// were non-zero, which is why the SDM spells out `DEST[127:64] := 0` for
    /// `CVTPD2DQ` rather than leaving it to be inferred.
    fn convert_packed(
        &mut self,
        inst: &Instruction,
        what: &str,
        src_bits: u32,
        dst_bits: u32,
        vex: bool,
        elem: impl Fn(u64) -> u64,
    ) -> Result<()> {
        let src_is_256 = match inst.op_kind(1) {
            OpKind::Register => inst.op_register(1).is_ymm(),
            OpKind::Memory => inst.memory_size().size() == 32,
            _ => false,
        };
        let vector_bits = if inst.op_register(0).is_ymm() || src_is_256 {
            256
        } else {
            128
        };
        let count = vector_bits / src_bits.max(dst_bits);

        let src = self.conversion_source(inst, (count * src_bits / 8) as usize, what)?;
        let mut result = [0u128; 2];
        for i in 0..count {
            put_element(
                &mut result,
                i,
                dst_bits,
                elem(get_element(&src, i, src_bits)),
            );
        }
        self.write_packed_result(inst, result, vex)
    }

    /// `CVTPS2PD`: single-precision lanes widened to double.
    ///
    /// No rounding mode appears here and none is missing — every `f32` is
    /// exactly an `f64`, so all four MXCSR modes agree.
    fn cvtps2pd(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        let mxcsr = self.engine.cpu.mxcsr;
        let flags = FpFlags::new();
        self.convert_packed(inst, "CVTPS2PD", 32, 64, vex, |v| {
            let lane = f32::from_bits(v as u32);
            let (value, raised) = widen_with_flags(lane, mxcsr);
            flags.raise(raised);
            value.to_bits()
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    /// `CVTPD2PS`: narrow packed double lanes under guest RC and FTZ.
    fn cvtpd2ps(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        let mxcsr = self.engine.cpu.mxcsr;
        let flags = FpFlags::new();
        self.convert_packed(inst, "CVTPD2PS", 64, 32, vex, |v| {
            let lane = f64::from_bits(v);
            let (value, raised) = narrow_with_flags(lane, mxcsr);
            flags.raise(raised);
            u64::from(value.to_bits())
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    /// `CVTDQ2PD`: signed doublewords to doubles.
    ///
    /// No rounding mode, and again none is missing: every `i32` is exactly
    /// representable as an `f64` — 32 significand bits into 53 — so the
    /// conversion cannot round. Its `ps` sibling genuinely can, which is why
    /// that one takes a mode and this one does not.
    fn cvtdq2pd(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        // The flags are derived rather than skipped even though this direction
        // cannot raise one: an `i32` is at most 32 significant bits against a
        // double's 53, so `int_to_float_flags` returns zero for every input.
        // Writing the derivation anyway is what makes that a measured property
        // of the rule rather than a claim in a comment - and it is the one
        // conversion of the eight for which the oracle's agreement proves the
        // *absence* of a flag.
        let flags = FpFlags::new();
        self.convert_packed(inst, "CVTDQ2PD", 32, 64, vex, |v| {
            let int = i64::from(v as u32 as i32);
            flags.raise(int_to_float_flags::<f64>(int));
            (int as f64).to_bits()
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    /// `CVTDQ2PS`: signed doublewords to singles. Unlike `CVTDQ2PD` this really
    /// can round — an `i32` above 2^24 does not fit an `f32`'s significand — so
    /// it honours MXCSR.RC, through the exact bracketing `round_i64_to_f32`
    /// does rather than through the host's mode.
    fn cvtdq2ps(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        let flags = FpFlags::new();
        self.convert_packed(inst, "CVTDQ2PS", 32, 32, vex, |v| {
            let int = i64::from(v as u32 as i32);
            flags.raise(int_to_float_flags::<f32>(int));
            u64::from(mode.round_i64_to_f32(int).to_bits())
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    /// `CVTPS2DQ`/`CVTTPS2DQ`: single-precision lanes to signed doublewords.
    ///
    /// The two mnemonics differ only in where the rounding comes from — the
    /// truncating form ignores MXCSR.RC and always rounds toward zero — so they
    /// share everything else rather than being two copies that could disagree
    /// about the out-of-range answer, which is `float_to_int_checked`'s integer
    /// indefinite and not a saturated `i32::MAX`.
    fn cvtps2dq(&mut self, inst: &Instruction, mode: RoundingMode, vex: bool) -> Result<()> {
        let mxcsr = self.engine.cpu.mxcsr;
        let flags = FpFlags::new();
        self.convert_packed(inst, "CVTPS2DQ", 32, 32, vex, |v| {
            let lane = f32::from_bits(v as u32);
            flagged_float_to_int(&flags, lane, 32, mode, mxcsr) as u32 as u64
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    /// `CVTPD2DQ`/`CVTTPD2DQ`: double-precision lanes to signed doublewords,
    /// with the same rounding split as [`cvtps2dq`](Self::cvtps2dq).
    fn cvtpd2dq(&mut self, inst: &Instruction, mode: RoundingMode, vex: bool) -> Result<()> {
        let mxcsr = self.engine.cpu.mxcsr;
        let flags = FpFlags::new();
        self.convert_packed(inst, "CVTPD2DQ", 64, 32, vex, |v| {
            flagged_float_to_int(&flags, f64::from_bits(v), 32, mode, mxcsr) as u32 as u64
        })?;
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_cvtps2pd(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtps2pd(inst, false)
    }

    pub(crate) fn execute_vcvtps2pd(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtps2pd(inst, true)
    }

    pub(crate) fn execute_cvtpd2ps(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtpd2ps(inst, false)
    }

    pub(crate) fn execute_vcvtpd2ps(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtpd2ps(inst, true)
    }

    pub(crate) fn execute_cvtdq2pd(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtdq2pd(inst, false)
    }

    pub(crate) fn execute_vcvtdq2pd(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtdq2pd(inst, true)
    }

    pub(crate) fn execute_cvtdq2ps(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtdq2ps(inst, false)
    }

    pub(crate) fn execute_vcvtdq2ps(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtdq2ps(inst, true)
    }

    pub(crate) fn execute_cvtps2dq(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.cvtps2dq(inst, mode, false)
    }

    pub(crate) fn execute_vcvtps2dq(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.cvtps2dq(inst, mode, true)
    }

    /// The `T` is not a hint that MXCSR happens to say truncate: the
    /// instruction ignores MXCSR.RC entirely, which is why this passes the mode
    /// rather than reading it.
    pub(crate) fn execute_cvttps2dq(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtps2dq(inst, RoundingMode::Zero, false)
    }

    pub(crate) fn execute_vcvttps2dq(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtps2dq(inst, RoundingMode::Zero, true)
    }

    pub(crate) fn execute_cvtpd2dq(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.cvtpd2dq(inst, mode, false)
    }

    pub(crate) fn execute_vcvtpd2dq(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.cvtpd2dq(inst, mode, true)
    }

    pub(crate) fn execute_cvttpd2dq(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtpd2dq(inst, RoundingMode::Zero, false)
    }

    pub(crate) fn execute_vcvttpd2dq(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtpd2dq(inst, RoundingMode::Zero, true)
    }

    // -----------------------------------------------------------------------
    // Scalar conversions between the two float precisions, and from integers.
    //
    // Each is one function serving both encodings: the VEX form has three
    // operands, its source is the last of them and its merge comes from source
    // 1, and `write_scalar_lane` is where that is decided. The rest — the
    // rounding, the width the integer source is read at — is identical, and a
    // second handler per encoding would be a second place for it to be wrong.
    // -----------------------------------------------------------------------

    /// Which operand carries the source: the last one, whichever encoding this
    /// is. `imm`-carrying forms put the immediate after it, so those pass the
    /// index explicitly rather than using this.
    fn scalar_source_index(inst: &Instruction) -> u32 {
        inst.op_count() - 1
    }

    /// `CVTSS2SD`/`VCVTSS2SD`: one single-precision value widened to double.
    fn cvtss2sd(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        let op = Self::scalar_source_index(inst);
        let src = self.sse_scalar_source(inst, op, 32, "CVTSS2SD")?;
        let lane = f32::from_bits(src as u32);
        let (value, raised) = widen_with_flags(lane, self.engine.cpu.mxcsr);
        self.raise_mxcsr(raised);
        self.write_scalar_lane(inst, 64, u128::from(value.to_bits()), vex)
    }

    /// `CVTSD2SS`/`VCVTSD2SS`: one double narrowed to single under MXCSR.RC.
    fn cvtsd2ss(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        let op = Self::scalar_source_index(inst);
        let src = self.sse_scalar_source(inst, op, 64, "CVTSD2SS")?;
        let mxcsr = self.engine.cpu.mxcsr;
        let lane = f64::from_bits(src as u64);
        let (value, raised) = narrow_with_flags(lane, mxcsr);
        self.raise_mxcsr(raised);
        self.write_scalar_lane(inst, 32, u128::from(value.to_bits()), vex)
    }

    /// The integer source of `CVTSI2SS`/`CVTSI2SD`, read at the width the
    /// encoding selects and sign extended from it.
    ///
    /// **The width matters and the sign matters.** `cvtsi2ss xmm0, eax`
    /// converts EAX as a *signed doubleword*: reading the whole of RAX gives a
    /// different number whenever the upper half is non-zero, and reading the low
    /// 32 bits without extending gives a positive result for every negative
    /// input. The memory form always got this right; the register form read the
    /// full 64-bit register regardless.
    fn read_signed_integer_source(&mut self, inst: &Instruction, op: u32) -> Result<i64> {
        match inst.op_kind(op) {
            OpKind::Register => {
                let narrow = inst.op_register(op).size() == 4;
                let src = self.convert_register(inst.op_register(op))?;
                let raw = self.engine.cpu.try_read_reg(src)?;
                Ok(if narrow {
                    i64::from(raw as u32 as i32)
                } else {
                    raw as i64
                })
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, op)?;
                if inst.memory_size().size() == 4 {
                    Ok(i64::from(self.read_memory_32(addr)? as i32))
                } else {
                    Ok(self.read_memory_64(addr)? as i64)
                }
            }
            _ => Err(EmulatorError::UnsupportedOperandType),
        }
    }

    /// `CVTSI2SS`/`VCVTSI2SS`: a 32- or 64-bit signed integer to single
    /// precision, under MXCSR.RC — a 32-bit source above 2^24, or any 64-bit
    /// source, can round.
    fn cvtsi2ss(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        let op = Self::scalar_source_index(inst);
        let int = self.read_signed_integer_source(inst, op)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.raise_mxcsr(int_to_float_flags::<f32>(int));
        let value = mode.round_i64_to_f32(int);
        self.write_scalar_lane(inst, 32, u128::from(value.to_bits()), vex)
    }

    /// `CVTSI2SD`/`VCVTSI2SD`. The 32-bit source form is exact; only a 64-bit
    /// source above 2^53 can round.
    fn cvtsi2sd(&mut self, inst: &Instruction, vex: bool) -> Result<()> {
        let op = Self::scalar_source_index(inst);
        let int = self.read_signed_integer_source(inst, op)?;
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.raise_mxcsr(int_to_float_flags::<f64>(int));
        let value = mode.round_i64_to_f64(int);
        self.write_scalar_lane(inst, 64, u128::from(value.to_bits()), vex)
    }

    pub(crate) fn execute_cvtss2sd(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtss2sd(inst, false)
    }

    pub(crate) fn execute_vcvtss2sd(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtss2sd(inst, true)
    }

    pub(crate) fn execute_cvtsd2ss(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtsd2ss(inst, false)
    }

    pub(crate) fn execute_vcvtsd2ss(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtsd2ss(inst, true)
    }

    pub(crate) fn execute_cvtsi2ss(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtsi2ss(inst, false)
    }

    pub(crate) fn execute_vcvtsi2ss(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtsi2ss(inst, true)
    }

    pub(crate) fn execute_cvtsi2sd(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtsi2sd(inst, false)
    }

    pub(crate) fn execute_vcvtsi2sd(&mut self, inst: &Instruction) -> Result<()> {
        self.cvtsi2sd(inst, true)
    }

    // -----------------------------------------------------------------------
    // Float to signed integer, into a general-purpose register.
    //
    // These are the one family here whose VEX forms need no handler of their
    // own at all: the destination is a GPR, so there is no upper 128 bits to
    // zero and no merge to take from a source 1 the encoding does not have.
    // `VCVTSS2SI r32, xmm2/m32` is `CVTSS2SI` with a different prefix and the
    // same two operands, and the dispatch table says so by naming this
    // function twice.
    // -----------------------------------------------------------------------

    /// `CVT[T]SS2SI`/`CVT[T]SD2SI` and their VEX forms: the low lane of the
    /// source, rounded under `mode`, into a 32- or 64-bit GPR.
    ///
    /// Out of range is not saturation — a NaN, an infinity or a number the
    /// destination cannot hold gives `float_to_int_checked`'s integer indefinite.
    /// The truncating forms ignore MXCSR.RC entirely, which is why the caller
    /// passes the mode rather than this reading it.
    fn convert_to_integer(
        &mut self,
        inst: &Instruction,
        src_bits: u32,
        mode: RoundingMode,
        what: &str,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_scalar_source(inst, 1, src_bits, what)?;
        let dst_bits = if self.is_64bit_register(dst_reg) {
            64
        } else {
            32
        };
        let flags = FpFlags::new();
        let mxcsr = self.engine.cpu.mxcsr;
        let int = if src_bits == 32 {
            flagged_float_to_int(&flags, f32::from_bits(src as u32), dst_bits, mode, mxcsr)
        } else {
            flagged_float_to_int(&flags, f64::from_bits(src as u64), dst_bits, mode, mxcsr)
        };
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_reg(dst_reg, int as u64)
    }

    pub(crate) fn execute_cvtss2si(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.convert_to_integer(inst, 32, mode, "CVTSS2SI")
    }

    pub(crate) fn execute_cvtsd2si(&mut self, inst: &Instruction) -> Result<()> {
        let mode = RoundingMode::from_mxcsr(self.engine.cpu.mxcsr);
        self.convert_to_integer(inst, 64, mode, "CVTSD2SI")
    }

    pub(crate) fn execute_cvttss2si(&mut self, inst: &Instruction) -> Result<()> {
        self.convert_to_integer(inst, 32, RoundingMode::Zero, "CVTTSS2SI")
    }

    pub(crate) fn execute_cvttsd2si(&mut self, inst: &Instruction) -> Result<()> {
        self.convert_to_integer(inst, 64, RoundingMode::Zero, "CVTTSD2SI")
    }

    // -----------------------------------------------------------------------
    // ROUND (SSE4.1) and its VEX forms.
    //
    // `imm8[2]` is the part to get wrong: set, the mode comes from MXCSR.RC and
    // `imm8[1:0]` is ignored; clear, `imm8[1:0]` names the mode and MXCSR is
    // ignored. An implementation that read only one of the two sources agrees
    // with the hardware on every input where they happen to coincide — which,
    // with MXCSR left at its default, is every `imm8` whose low bits are 00.
    // See `round_mode`.
    // -----------------------------------------------------------------------

    /// `ROUNDPS`/`ROUNDPD` and `VROUNDPS`/`VROUNDPD` at both vector lengths.
    fn round_packed<T: SseFloat>(
        &mut self,
        inst: &Instruction,
        what: &str,
        vex: bool,
    ) -> Result<()> {
        let imm8 = inst.immediate8();
        let mxcsr = self.engine.cpu.mxcsr;
        let mode = round_mode(imm8, mxcsr);
        let flags = FpFlags::new();
        let lane = |src: T| flagged_round(&flags, src.with_daz(mxcsr), imm8, mode, round_lane);
        if vex {
            self.execute_vex_unop_imm(inst, what, |src, _| map_lanes(src, lane))?;
            self.raise_mxcsr(flags.take());
            return Ok(());
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_128(inst, what)?;
        let result = map_lanes(src, lane);
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    /// `ROUNDSS`/`ROUNDSD` and `VROUNDSS`/`VROUNDSD`: only lane 0 of the source
    /// is rounded, and the bits above it are the merge `write_scalar_lane`
    /// describes — the destination's for the SSE form, source 1's for the VEX
    /// form.
    fn round_scalar<T: SseFloat>(
        &mut self,
        inst: &Instruction,
        what: &str,
        vex: bool,
    ) -> Result<()> {
        let imm8 = inst.immediate8();
        let mxcsr = self.engine.cpu.mxcsr;
        let mode = round_mode(imm8, mxcsr);
        // The immediate is the last operand, so the source is the one before it.
        let op = inst.op_count() - 2;
        let src = self.sse_scalar_source(inst, op, T::LANE_BITS, what)?;
        let flags = FpFlags::new();
        let input = T::from_lane(src).with_daz(mxcsr);
        let value = flagged_round(&flags, input, imm8, mode, round_lane).to_lane();
        self.raise_mxcsr(flags.take());
        self.write_scalar_lane(inst, T::LANE_BITS, value, vex)
    }

    pub(crate) fn execute_roundps(&mut self, inst: &Instruction) -> Result<()> {
        self.round_packed::<f32>(inst, "ROUNDPS", false)
    }

    pub(crate) fn execute_vroundps(&mut self, inst: &Instruction) -> Result<()> {
        self.round_packed::<f32>(inst, "VROUNDPS", true)
    }

    pub(crate) fn execute_roundpd(&mut self, inst: &Instruction) -> Result<()> {
        self.round_packed::<f64>(inst, "ROUNDPD", false)
    }

    pub(crate) fn execute_vroundpd(&mut self, inst: &Instruction) -> Result<()> {
        self.round_packed::<f64>(inst, "VROUNDPD", true)
    }

    pub(crate) fn execute_roundss(&mut self, inst: &Instruction) -> Result<()> {
        self.round_scalar::<f32>(inst, "ROUNDSS", false)
    }

    pub(crate) fn execute_vroundss(&mut self, inst: &Instruction) -> Result<()> {
        self.round_scalar::<f32>(inst, "VROUNDSS", true)
    }

    pub(crate) fn execute_roundsd(&mut self, inst: &Instruction) -> Result<()> {
        self.round_scalar::<f64>(inst, "ROUNDSD", false)
    }

    pub(crate) fn execute_vroundsd(&mut self, inst: &Instruction) -> Result<()> {
        self.round_scalar::<f64>(inst, "VROUNDSD", true)
    }

    // -----------------------------------------------------------------------
    // The dot products. `VDPPS ymm` applies the same imm8 to each 128-bit lane
    // independently — it is not an eight-element dot product — which is
    // `execute_vex_binop_imm`'s per-half application. `VDPPD` has no 256-bit
    // form at all.
    // -----------------------------------------------------------------------

    /// `DPPS`/`DPPD` and `VDPPS`/`VDPPD`. See [`dot_product`].
    fn dot<T>(&mut self, inst: &Instruction, what: &str, vex: bool) -> Result<()>
    where
        T: SseFloat + Default + std::ops::Add<Output = T> + std::ops::Mul<Output = T>,
    {
        let mxcsr = self.engine.cpu.mxcsr;
        let flags = FpFlags::new();
        let dot = |a, b, mask| dot_product::<T>(a, b, mask, mxcsr, &flags);
        if vex {
            self.execute_vex_binop_imm(inst, what, |a, b, mask, _| dot(a, b, mask))?;
        } else {
            let dst_reg = self.convert_register(inst.op_register(0))?;
            let src = self.sse_source_128(inst, what)?;
            let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
            self.engine
                .cpu
                .try_write_xmm_legacy(dst_reg, dot(dst, src, inst.immediate8()))?;
        }
        self.raise_mxcsr(flags.take());
        Ok(())
    }

    pub(crate) fn execute_dpps(&mut self, inst: &Instruction) -> Result<()> {
        self.dot::<f32>(inst, "DPPS", false)
    }

    pub(crate) fn execute_vdpps(&mut self, inst: &Instruction) -> Result<()> {
        self.dot::<f32>(inst, "VDPPS", true)
    }

    pub(crate) fn execute_dppd(&mut self, inst: &Instruction) -> Result<()> {
        self.dot::<f64>(inst, "DPPD", false)
    }

    pub(crate) fn execute_vdppd(&mut self, inst: &Instruction) -> Result<()> {
        self.dot::<f64>(inst, "VDPPD", true)
    }
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_vcvtph2ps(&mut self, inst: &Instruction) -> Result<()> {
        let lanes = if inst.op_register(0).is_ymm() { 8 } else { 4 };
        let [src, _] = self.conversion_source(inst, 2 * lanes, "VCVTPH2PS")?;
        let mut out = [0; 2];
        let mut flags = 0;
        for i in 0..lanes {
            let (value, raised) = super::half_conversion::widen((src >> (16 * i)) as u16);
            out[i / 4] |= u128::from(value) << (32 * (i % 4));
            flags |= raised;
        }
        self.write_packed_result(inst, out, true)?;
        self.raise_mxcsr(flags);
        Ok(())
    }

    pub(crate) fn execute_vcvtps2ph(&mut self, inst: &Instruction) -> Result<()> {
        let lanes = if inst.op_register(1).is_ymm() { 8 } else { 4 };
        let src = self.conversion_source(inst, 4 * lanes, "VCVTPS2PH")?;
        let csr = self.engine.cpu.mxcsr;
        let mode = round_mode(inst.immediate8(), csr);
        let mut out = 0;
        let mut flags = 0;
        for i in 0..lanes {
            let bits = (src[i / 4] >> (32 * (i % 4))) as u32;
            let (value, raised) = super::half_conversion::narrow(bits, mode, csr & (1 << 6) != 0);
            out |= u128::from(value) << (16 * i);
            flags |= raised;
        }
        if inst.op_kind(0) == OpKind::Memory {
            let addr = self.calculate_memory_address(inst, 0)?;
            if lanes == 4 {
                self.write_memory_64(addr, out as u64)?;
            } else {
                self.write_memory_128(addr, out)?;
            }
        } else {
            self.write_packed_result(inst, [out, 0], true)?;
        }
        self.raise_mxcsr(flags);
        Ok(())
    }
}
