use crate::HookManager;
use crate::cpu::Flags;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind};

/// Shift each 16-, 32- or 64-bit element of a 128-bit half by the same count.
/// Unlike a scalar x86 shift, the entire low quadword is significant.
pub(super) fn logical_shift<const BITS: u32, const LEFT: bool>(value: u128, count: u64) -> u128 {
    const { assert!(matches!(BITS, 16 | 32 | 64)) };
    if count >= u64::from(BITS) {
        return 0;
    }

    // Lane starts are 0x0001_0001_... for words (similarly for dwords/qwords).
    // Subtracting each start from its shifted bit sets the bottom `count` bits
    // of every element, with no borrow between elements. A left shift must
    // clear those bits *after* shifting; a right shift clears them *before*,
    // so nothing spills from one element into its neighbour.
    let starts = const { u128::MAX / ((1u128 << BITS) - 1) };
    let keep = !((starts << count) - starts);
    if LEFT {
        (value << count) & keep
    } else {
        (value & keep) >> count
    }
}

/// PSRAW/PSRAD, over one 128-bit half. Complementing a negative element
/// makes a logical right shift supply the zeros that must become sign bits
/// when complemented back. For an out-of-range count the logical result is
/// zero, so the result is exactly the original per-element sign mask.
pub(super) fn arithmetic_shift_right<const BITS: u32>(value: u128, count: u64) -> u128 {
    const { assert!(matches!(BITS, 16 | 32)) };
    let element = const { (1u128 << BITS) - 1 };
    let starts = const { u128::MAX / ((1u128 << BITS) - 1) };
    let signs = (value >> (BITS - 1)) & starts;
    // Each isolated 1 expands within its own element, without overlap.
    let negative = signs * element;
    logical_shift::<BITS, false>(value ^ negative, count) ^ negative
}

/// Sign-extend the low `lane_bits` bits of `raw` to `i128`, so a lane pulled
/// out of a `u128` can be fed to `i128::wrapping_abs`/`wrapping_neg`.
///
/// `pub(super)`: the VEX/AVX2 integer handlers in `avx2_integer.rs` reuse this
/// (and `packed_abs`/`packed_sign`/`packed_minmax` below) so the 256-bit forms
/// share the exact same per-lane math as the SSE forms here rather than
/// re-deriving it.
pub(super) fn sign_extend_lane(raw: u128, lane_bits: u32) -> i128 {
    let sign_bit = 1u128 << (lane_bits - 1);
    if raw & sign_bit != 0 {
        (raw as i128) - (1i128 << lane_bits)
    } else {
        raw as i128
    }
}

/// PABSB/PABSW/PABSD (SSSE3): `dst = abs(src)` per lane of `lane_bits` bits
/// (8, 16, or 32). The signed-minimum lane has no positive representation, so
/// this widens to `i128` before calling `wrapping_abs` and truncates back —
/// the same wraparound the hardware performs at the lane's own width, since
/// the magnitude only ever needs one extra bit.
pub(super) fn packed_abs(src: u128, lane_bits: u32) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let mut result = 0u128;
    let mut shift = 0;
    while shift < 128 {
        let raw = (src >> shift) & lane_mask;
        let abs = sign_extend_lane(raw, lane_bits).wrapping_abs();
        result |= (abs as u128 & lane_mask) << shift;
        shift += lane_bits;
    }
    result
}

/// PSIGNB/PSIGNW/PSIGND (SSSE3): per lane of `lane_bits` bits, negate `dst` if
/// the matching `src` lane is negative, zero it if `src` is zero, or leave it
/// unchanged if `src` is positive. Uses `wrapping_neg` so a signed-minimum
/// `dst` lane negates back to itself, matching the hardware.
pub(super) fn packed_sign(dst: u128, src: u128, lane_bits: u32) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let mut result = 0u128;
    let mut shift = 0;
    while shift < 128 {
        let dst_raw = (dst >> shift) & lane_mask;
        let src_signed = sign_extend_lane((src >> shift) & lane_mask, lane_bits);
        let lane = match src_signed.signum() {
            0 => 0,
            s if s < 0 => sign_extend_lane(dst_raw, lane_bits).wrapping_neg() as u128 & lane_mask,
            _ => dst_raw,
        };
        result |= lane << shift;
        shift += lane_bits;
    }
    result
}

/// PHADDW/PHADDD/PHADDSW/PHSUBW/PHSUBD/PHSUBSW (SSSE3): horizontal add/subtract
/// of adjacent lanes within each 128-bit source, `dst` supplying the low half
/// of the result and `src` the high half. For `lane_bits`-wide lanes there are
/// `128 / lane_bits` lanes per operand, paired up `(0,1), (2,3), ...`; output
/// lane `k` (for `k` in `0..lanes/2`) is `dst_lane[2k] op dst_lane[2k+1]`, and
/// output lane `lanes/2 + k` is `src_lane[2k] op src_lane[2k+1]`. The
/// subtract forms compute first-minus-second. Only the word forms (16-bit
/// lanes) saturate; the dword forms always wrap, so `saturate` is expected
/// `false` whenever `lane_bits == 32`.
pub(super) fn packed_horizontal(
    dst: u128,
    src: u128,
    lane_bits: u32,
    is_add: bool,
    saturate: bool,
) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let lanes_per_operand = 128 / lane_bits;
    let half = lanes_per_operand / 2;

    let combine = |operand: u128, pair_idx: u32| -> i128 {
        let lo = sign_extend_lane(
            (operand >> (2 * pair_idx * lane_bits)) & lane_mask,
            lane_bits,
        );
        let hi = sign_extend_lane(
            (operand >> ((2 * pair_idx + 1) * lane_bits)) & lane_mask,
            lane_bits,
        );
        if is_add { lo + hi } else { lo - hi }
    };

    let mut result = 0u128;
    for k in 0..half {
        let value = combine(dst, k);
        let lane = if saturate {
            (value.clamp(i16::MIN as i128, i16::MAX as i128) as u128) & lane_mask
        } else {
            (value as u128) & lane_mask
        };
        result |= lane << (k * lane_bits);
    }
    for k in 0..half {
        let value = combine(src, k);
        let lane = if saturate {
            (value.clamp(i16::MIN as i128, i16::MAX as i128) as u128) & lane_mask
        } else {
            (value as u128) & lane_mask
        };
        result |= lane << ((half + k) * lane_bits);
    }
    result
}

/// One 128-bit lane of MPSADBW (SSE4.1) and VMPSADBW (AVX2): eight sums of
/// absolute differences of unsigned bytes.
///
/// `sel` is the three-bit block selector, and **which of its fields addresses
/// which operand is the whole of what this instruction gets wrong**:
///
/// ```text
///   a_off = ((sel >> 2) & 1) * 4        // the SLIDING window, in src1
///   b_off = (sel & 3) * 4               // the FIXED 4-byte block, in src2
///   out.word[j] = sum over k in 0..4 of |a.byte[a_off + j + k] - b.byte[b_off + k]|
/// ```
///
/// `a` (source 1, and the destination for the SSE form) supplies an
/// eleven-byte window that slides across the eight outputs, and its offset is
/// the *one-bit* field `sel[2]`; `b` supplies a fixed four bytes at the
/// *two-bit* offset `sel[1:0]`. The widths are what make the assignment
/// checkable without silicon: `a_off + 7 + 3` must stay inside sixteen bytes,
/// which it does for `a_off` in {0, 4} and does not for `a_off = 12`.
///
/// **remu64 had these two swapped, and the differential oracle did not
/// catch it**, because the roster ran `imm8 = 0` and `imm8 = 5` — the two
/// values for which the swap is invisible, since 0 makes both offsets zero and
/// 5 makes both four. `imm8 = 3` under the wrong assignment indexes byte 22 of
/// a sixteen-byte value, which is a `u128` shift of 176 and a panic in a debug
/// build; `imm8` of 1, 2 and 6 answer plausible wrong numbers instead. Cases
/// for all of them are now in `tests/differential/avx.rs`.
///
/// The differences are of two *unsigned* bytes taken as signed, and the sum of
/// four of them fits a `u16` without saturating.
///
/// It takes a bare `sel` rather than the whole imm8 because **VMPSADBW's imm8
/// is not repeated per lane**: bits `[2:0]` select for the low 128-bit lane and
/// bits `[5:3]` for the high one, so the caller shifts. The SSE form has one
/// lane and passes the imm8 through, where the masks below ignore everything
/// above bit 2 exactly as the SDM does.
pub(super) fn mpsadbw_lane(a: u128, b: u128, sel: u8) -> u128 {
    let a_off = (((sel >> 2) & 1) * 4) as u32;
    let b_off = ((sel & 3) * 4) as u32;

    let a_byte = |i: u32| ((a >> (i * 8)) & 0xFF) as i32;
    let b_byte = |i: u32| ((b >> (i * 8)) & 0xFF) as i32;

    let mut result = 0u128;
    for j in 0..8u32 {
        let mut sum = 0i32;
        for k in 0..4u32 {
            sum += (a_byte(a_off + j + k) - b_byte(b_off + k)).abs();
        }
        result |= (sum as u16 as u128) << (j * 16);
    }
    result
}

/// One 128-bit lane of PMADDUBSW/VPMADDUBSW (SSSE3): eight output word lanes,
/// each the saturated sum of two byte products.
///
/// **The asymmetry is the instruction.** `a` (source 1, the destination for the
/// SSE form) supplies *unsigned* bytes and `b` (source 2) supplies *signed*
/// ones, and the 16-bit sum saturates signed:
///
/// ```text
///   out.word[j] = saturate_i16(a.u8[2j] * b.i8[2j] + a.u8[2j+1] * b.i8[2j+1])
/// ```
pub(super) fn packed_madd_ubsw(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for j in 0..8 {
        let lo = 2 * j;
        let hi = 2 * j + 1;
        let a_lo = ((a >> (lo * 8)) & 0xFF) as u8 as i32;
        let a_hi = ((a >> (hi * 8)) & 0xFF) as u8 as i32;
        let b_lo = ((b >> (lo * 8)) & 0xFF) as u8 as i8 as i32;
        let b_hi = ((b >> (hi * 8)) & 0xFF) as u8 as i8 as i32;
        let sum = a_lo * b_lo + a_hi * b_hi;
        let saturated = sum.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        result |= (saturated as u16 as u128) << (j * 16);
    }
    result
}

/// PMINSB/PMAXSB/PMINSD/PMAXSD/PMINUW/PMAXUW/PMAXUD (SSE4.1, and PMINUD which
/// predates this family): elementwise `min`/`max` of `dst` and `src` at
/// `lane_bits`-wide lanes, either signed or unsigned per `signed`. Reuses
/// `sign_extend_lane` for the signed lanes so the comparison (and the stored
/// result) both happen in `i128`/`u128` before truncating back to the lane.
pub(super) fn packed_minmax(
    dst: u128,
    src: u128,
    lane_bits: u32,
    signed: bool,
    is_max: bool,
) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let mut result = 0u128;
    let mut shift = 0;
    while shift < 128 {
        let dst_raw = (dst >> shift) & lane_mask;
        let src_raw = (src >> shift) & lane_mask;
        let chosen = if signed {
            let dst_signed = sign_extend_lane(dst_raw, lane_bits);
            let src_signed = sign_extend_lane(src_raw, lane_bits);
            let pick = if is_max {
                dst_signed.max(src_signed)
            } else {
                dst_signed.min(src_signed)
            };
            pick as u128 & lane_mask
        } else if is_max {
            dst_raw.max(src_raw)
        } else {
            dst_raw.min(src_raw)
        };
        result |= chosen << shift;
        shift += lane_bits;
    }
    result
}

/// Saturating add/sub at byte or word lanes, signed or unsigned per `signed`.
/// PADDSB/PADDSW/PSUBSB/PSUBSW are the signed forms; PADDUSB/PADDUSW/
/// PSUBUSB/PSUBUSW the unsigned ones. `lane_bits` is 8 or 16 — this family has
/// no dword or qword form.
///
/// Saturation, rather than the wraparound of `PADDB`'s family, is the entire
/// content of these instructions: a signed lane clamps to `i8`/`i16`'s bounds
/// and an unsigned one to `0..=u8::MAX`/`u16::MAX`. An input that never reaches
/// a bound is therefore an input on which this and a plain wrapping add agree,
/// which is why `packed.rs`'s cases declare `LaneCross::Add`/`Sub` on the
/// unsigned forms — that declaration is the harness checking a draw actually
/// hit the clamp, rather than this comment asserting it.
///
/// `pub(super)` because both widths share it: the VEX/AVX2 forms in
/// `avx2_integer.rs` dispatched years before the legacy ones below did, so this
/// body was written there first and moved here when P1.7b closed the SSE side.
pub(super) fn sat_add_sub(a: u128, b: u128, lane_bits: u32, signed: bool, is_add: bool) -> u128 {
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

// ---------------------------------------------------------------------------
// Carry-less multiply: PCLMULQDQ, and its VEX.128/VEX.256 form VPCLMULQDQ.
//
// Every rule below was taken off this host with a probe before it was written,
// and is gated afterwards by `tests/differential/clmul.rs` against the silicon.
// The numbers quoted in the doc comments are that probe's output, not a
// paraphrase of the manual.
// ---------------------------------------------------------------------------

/// Carry-less multiply of two 64-bit values into a 128-bit product.
///
/// **This is not multiplication.** The product is the XOR-accumulation of the
/// shifted copies of `b` selected by the set bits of `a` — arithmetic in
/// GF(2)[x], where addition is XOR and nothing carries into the next column.
/// `(a as u128) * (b as u128)` is a different function on almost every input
/// (they agree only when no column accumulates two ones, e.g. when either
/// operand is a single bit), which is why the differential roster runs random
/// 64-bit draws rather than hand-chosen ones.
fn clmul64(a: u64, b: u64) -> u128 {
    let b = b as u128;
    let mut result = 0u128;
    for i in 0..64 {
        if (a >> i) & 1 == 1 {
            result ^= b << i;
        }
    }
    result
}

/// One 128-bit lane of PCLMULQDQ: pick a qword out of each source by `imm8`
/// and carry-lessly multiply them.
///
/// **The two selector bits are not adjacent, and every other bit is ignored.**
/// `imm8[0]` chooses the half of the first source and **`imm8[4]`** — not
/// `imm8[1]` — chooses the half of the second. Measured on this host: `0x1F`
/// answers identically to `0x11`, `0xEE` and `0x02` identically to `0x00`, and
/// `0xFF` identically to `0x11`. Both of the plausible mistakes here — reading
/// the second selector one bit up instead of four, and letting a reserved bit
/// reach the selection — are invisible to a roster of `0x00` and `0x11` alone,
/// so the oracle runs `0x01`, `0x10`, `0x1F` and `0xEE` as well.
///
/// At 256 bits the same `imm8` applies to each 128-bit lane independently,
/// with no multiplication across the lane boundary; that is why this is a
/// per-lane function handed to [`ExecutionContext::execute_vex_binop_imm`],
/// whose `lane` argument it therefore ignores.
fn clmul_lane(src1: u128, src2: u128, imm8: u8) -> u128 {
    let a = if imm8 & 0x01 != 0 {
        (src1 >> 64) as u64
    } else {
        src1 as u64
    };
    let b = if imm8 & 0x10 != 0 {
        (src2 >> 64) as u64
    } else {
        src2 as u64
    };
    clmul64(a, b)
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_paddb(&mut self, inst: &Instruction) -> Result<()> {
        // PADDB: Add packed byte integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PADDB source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Add 16 bytes
        for i in 0..16 {
            let dst_byte = ((dst_value >> (i * 8)) & 0xFF) as u8;
            let src_byte = ((src_value >> (i * 8)) & 0xFF) as u8;
            let sum = dst_byte.wrapping_add(src_byte);
            result |= (sum as u128) << (i * 8);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_paddw(&mut self, inst: &Instruction) -> Result<()> {
        // PADDW: Add packed word integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PADDW source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Add 8 words (16-bit values)
        for i in 0..8 {
            let dst_word = ((dst_value >> (i * 16)) & 0xFFFF) as u16;
            let src_word = ((src_value >> (i * 16)) & 0xFFFF) as u16;
            let sum = dst_word.wrapping_add(src_word);
            result |= (sum as u128) << (i * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_paddd(&mut self, inst: &Instruction) -> Result<()> {
        // PADDD: Add packed doubleword integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PADDD source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Add 4 doublewords (32-bit values)
        for i in 0..4 {
            let dst_dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as u32;
            let src_dword = ((src_value >> (i * 32)) & 0xFFFFFFFF) as u32;
            let sum = dst_dword.wrapping_add(src_dword);
            result |= (sum as u128) << (i * 32);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_paddq(&mut self, inst: &Instruction) -> Result<()> {
        // PADDQ: Add packed quadword integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PADDQ source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Add 2 quadwords (64-bit values)
        let dst_low = dst_value as u64;
        let dst_high = (dst_value >> 64) as u64;
        let src_low = src_value as u64;
        let src_high = (src_value >> 64) as u64;

        let sum_low = dst_low.wrapping_add(src_low);
        let sum_high = dst_high.wrapping_add(src_high);

        let result = (sum_low as u128) | ((sum_high as u128) << 64);

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psubb(&mut self, inst: &Instruction) -> Result<()> {
        // PSUBB: Subtract packed byte integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PSUBB source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Subtract 16 bytes
        for i in 0..16 {
            let dst_byte = ((dst_value >> (i * 8)) & 0xFF) as u8;
            let src_byte = ((src_value >> (i * 8)) & 0xFF) as u8;
            let diff = dst_byte.wrapping_sub(src_byte);
            result |= (diff as u128) << (i * 8);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psubw(&mut self, inst: &Instruction) -> Result<()> {
        // PSUBW: Subtract packed word integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PSUBW source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Subtract 8 words (16-bit values)
        for i in 0..8 {
            let dst_word = ((dst_value >> (i * 16)) & 0xFFFF) as u16;
            let src_word = ((src_value >> (i * 16)) & 0xFFFF) as u16;
            let diff = dst_word.wrapping_sub(src_word);
            result |= (diff as u128) << (i * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psubd(&mut self, inst: &Instruction) -> Result<()> {
        // PSUBD: Subtract packed doubleword integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PSUBD source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Subtract 4 doublewords (32-bit values)
        for i in 0..4 {
            let dst_dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as u32;
            let src_dword = ((src_value >> (i * 32)) & 0xFFFFFFFF) as u32;
            let diff = dst_dword.wrapping_sub(src_dword);
            result |= (diff as u128) << (i * 32);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psubq(&mut self, inst: &Instruction) -> Result<()> {
        // PSUBQ: Subtract packed quadword integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PSUBQ source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Subtract 2 quadwords (64-bit values)
        let dst_low = dst_value as u64;
        let dst_high = (dst_value >> 64) as u64;
        let src_low = src_value as u64;
        let src_high = (src_value >> 64) as u64;

        let diff_low = dst_low.wrapping_sub(src_low);
        let diff_high = dst_high.wrapping_sub(src_high);

        let result = (diff_low as u128) | ((diff_high as u128) << 64);

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    /// The legacy SSE2 saturating add/subtract family — `PADDSB`, `PADDSW`,
    /// `PADDUSB`, `PADDUSW`, `PSUBSB`, `PSUBSW`, `PSUBUSB`, `PSUBUSW` — as one
    /// body told the lane width, the signedness and the direction.
    ///
    /// Eight instructions rather than eight functions for the same reason
    /// `sse_bitwise` serves eight: everything except the three parameters is
    /// identical, and a second copy of the operand decode is only a second
    /// place for it to be wrong. The per-lane math is [`sat_add_sub`], shared
    /// with the `VPADDS*` handlers in `avx2_integer.rs` — those dispatched
    /// while these did not, which is the wrong way round and is exactly the
    /// shape a reader's list never catches.
    ///
    /// Two things here are the architecture rather than a choice:
    ///
    /// * the clamp is at the **lane's** bounds, `i8`/`i16` for the signed forms
    ///   and `0..=u8::MAX`/`u16::MAX` for the unsigned ones, so a draw that
    ///   never reaches a bound cannot tell this from a wrapping add — see
    ///   [`sat_add_sub`]; and
    /// * the write **preserves** YMM bits 255:128, because these are legacy SSE
    ///   encodings. Their VEX siblings zero that half, which is the one thing
    ///   this handler must not borrow from them along with the math.
    ///
    /// An `MM` operand is refused rather than quietly treated as a 64-bit XMM:
    /// `convert_register` has no mapping for `MM0..MM7`, so the first line
    /// turns `PADDSB mm1, mm2/m64` into an `UnsupportedInstruction`. That is
    /// the same refusal the other MMX encodings reaching an XMM handler give,
    /// and it is deliberately **not** an implementation of MMX — that stays the
    /// open decision P1.13 records, with the CPUID bit clear to match. The
    /// visible consequence is in `tests/isa_surface.expected`, where `Executes`
    /// means "a handler ran, to completion **or to its own error**": the eight
    /// `*_mm_mmm64` lines move to `Executes` because the handler now runs and
    /// refuses them.
    fn sse_saturating(
        &mut self,
        inst: &Instruction,
        what: &str,
        lane_bits: u32,
        signed: bool,
        is_add: bool,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, what)?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        self.engine.cpu.try_write_xmm_legacy(
            dst_reg,
            sat_add_sub(dst_value, src_value, lane_bits, signed, is_add),
        )
    }

    /// `PADDSB xmm1, xmm2/m128` — signed byte add, clamped to `i8`'s bounds.
    /// See [`sse_saturating`](Self::sse_saturating).
    pub(crate) fn execute_paddsb(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_saturating(inst, "PADDSB", 8, true, true)
    }

    /// `PADDSW xmm1, xmm2/m128` — signed word add, clamped to `i16`'s bounds.
    pub(crate) fn execute_paddsw(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_saturating(inst, "PADDSW", 16, true, true)
    }

    /// `PADDUSB xmm1, xmm2/m128` — unsigned byte add, clamped to `u8::MAX`.
    pub(crate) fn execute_paddusb(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_saturating(inst, "PADDUSB", 8, false, true)
    }

    /// `PADDUSW xmm1, xmm2/m128` — unsigned word add, clamped to `u16::MAX`.
    pub(crate) fn execute_paddusw(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_saturating(inst, "PADDUSW", 16, false, true)
    }

    /// `PSUBSB xmm1, xmm2/m128` — signed byte subtract, clamped to `i8`'s
    /// bounds.
    pub(crate) fn execute_psubsb(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_saturating(inst, "PSUBSB", 8, true, false)
    }

    /// `PSUBSW xmm1, xmm2/m128` — signed word subtract, clamped to `i16`'s
    /// bounds.
    pub(crate) fn execute_psubsw(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_saturating(inst, "PSUBSW", 16, true, false)
    }

    /// `PSUBUSB xmm1, xmm2/m128` — unsigned byte subtract, clamped at zero
    /// rather than borrowing.
    pub(crate) fn execute_psubusb(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_saturating(inst, "PSUBUSB", 8, false, false)
    }

    /// `PSUBUSW xmm1, xmm2/m128` — unsigned word subtract, clamped at zero.
    pub(crate) fn execute_psubusw(&mut self, inst: &Instruction) -> Result<()> {
        self.sse_saturating(inst, "PSUBUSW", 16, false, false)
    }

    pub(crate) fn execute_pmullw(&mut self, inst: &Instruction) -> Result<()> {
        // PMULLW: Multiply packed signed word integers and store low result
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMULLW source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Multiply each pair of 16-bit signed integers and store low 16 bits
        for i in 0..8 {
            let dst_word = ((dst_value >> (i * 16)) & 0xFFFF) as i16;
            let src_word = ((src_value >> (i * 16)) & 0xFFFF) as i16;
            let product = (dst_word as i32) * (src_word as i32);
            result |= ((product & 0xFFFF) as u128) << (i * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmulhw(&mut self, inst: &Instruction) -> Result<()> {
        // PMULHW: Multiply packed signed word integers and store high result
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMULHW source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Multiply each pair of 16-bit signed integers and store high 16 bits
        for i in 0..8 {
            let dst_word = ((dst_value >> (i * 16)) & 0xFFFF) as i16;
            let src_word = ((src_value >> (i * 16)) & 0xFFFF) as i16;
            let product = (dst_word as i32) * (src_word as i32);
            result |= (((product >> 16) & 0xFFFF) as u128) << (i * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmulhuw(&mut self, inst: &Instruction) -> Result<()> {
        // PMULHUW: Multiply packed unsigned word integers and store high result
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMULHUW source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let mut result = 0u128;

        // Multiply each pair of 16-bit unsigned integers and store high 16 bits
        for i in 0..8 {
            let dst_word = ((dst_value >> (i * 16)) & 0xFFFF) as u16;
            let src_word = ((src_value >> (i * 16)) & 0xFFFF) as u16;
            let product = (dst_word as u32) * (src_word as u32);
            result |= (((product >> 16) & 0xFFFF) as u128) << (i * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmuludq(&mut self, inst: &Instruction) -> Result<()> {
        // PMULUDQ: Multiply packed unsigned doubleword integers
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMULUDQ source".to_string(),
                ));
            }
        };

        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Multiply low dwords of each 64-bit element, store 64-bit results
        let dst_low_dword = (dst_value & 0xFFFFFFFF) as u32;
        let src_low_dword = (src_value & 0xFFFFFFFF) as u32;
        let product_low = (dst_low_dword as u64) * (src_low_dword as u64);

        let dst_high_dword = ((dst_value >> 64) & 0xFFFFFFFF) as u32;
        let src_high_dword = ((src_value >> 64) & 0xFFFFFFFF) as u32;
        let product_high = (dst_high_dword as u64) * (src_high_dword as u64);

        let result = (product_low as u128) | ((product_high as u128) << 64);

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pand(&mut self, inst: &Instruction) -> Result<()> {
        // PAND: Logical AND of packed data
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PAND source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Perform bitwise AND on the entire 128-bit value
        let result = dst_value & src_value;

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pandn(&mut self, inst: &Instruction) -> Result<()> {
        // PANDN: Logical AND NOT of packed data (NOT dst AND src)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PANDN source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Perform bitwise AND NOT: (~dst) & src
        let result = (!dst_value) & src_value;

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_por(&mut self, inst: &Instruction) -> Result<()> {
        // POR: Logical OR of packed data
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid POR source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Perform bitwise OR on the entire 128-bit value
        let result = dst_value | src_value;

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pxor(&mut self, inst: &Instruction) -> Result<()> {
        // PXOR: Logical XOR of packed data
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PXOR source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Perform bitwise XOR on the entire 128-bit value
        let result = dst_value ^ src_value;

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pcmpeqb(&mut self, inst: &Instruction) -> Result<()> {
        // PCMPEQB: Compare packed bytes for equality
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPEQB source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Compare each byte
        let mut result = 0u128;
        for i in 0..16 {
            let dst_byte = ((dst_value >> (i * 8)) & 0xFF) as u8;
            let src_byte = ((src_value >> (i * 8)) & 0xFF) as u8;
            if dst_byte == src_byte {
                result |= 0xFFu128 << (i * 8);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pcmpeqw(&mut self, inst: &Instruction) -> Result<()> {
        // PCMPEQW: Compare packed words for equality
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPEQW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Compare each 16-bit word
        let mut result = 0u128;
        for i in 0..8 {
            let dst_word = ((dst_value >> (i * 16)) & 0xFFFF) as u16;
            let src_word = ((src_value >> (i * 16)) & 0xFFFF) as u16;
            if dst_word == src_word {
                result |= 0xFFFFu128 << (i * 16);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pcmpeqd(&mut self, inst: &Instruction) -> Result<()> {
        // PCMPEQD: Compare packed doublewords for equality
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPEQD source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Compare each 32-bit doubleword
        let mut result = 0u128;
        for i in 0..4 {
            let dst_dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as u32;
            let src_dword = ((src_value >> (i * 32)) & 0xFFFFFFFF) as u32;
            if dst_dword == src_dword {
                result |= 0xFFFFFFFFu128 << (i * 32);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pcmpgtq(&mut self, inst: &Instruction) -> Result<()> {
        // PCMPGTQ (SSE4.2): compare packed qwords for signed greater-than. Each
        // of the two 64-bit lanes becomes all-ones when dst > src (signed),
        // all-zero otherwise.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPGTQ source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let mut result = 0u128;
        for i in 0..2 {
            let dst_qword = (dst_value >> (i * 64)) as u64 as i64;
            let src_qword = (src_value >> (i * 64)) as u64 as i64;
            if dst_qword > src_qword {
                result |= 0xFFFF_FFFF_FFFF_FFFFu128 << (i * 64);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pcmpeqq(&mut self, inst: &Instruction) -> Result<()> {
        // PCMPEQQ (SSE4.1): compare packed qwords for equality. Each of the two
        // 64-bit lanes becomes all-ones when equal, all-zero otherwise.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPEQQ source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let mut result = 0u128;
        for i in 0..2 {
            let dst_qword = (dst_value >> (i * 64)) as u64;
            let src_qword = (src_value >> (i * 64)) as u64;
            if dst_qword == src_qword {
                result |= 0xFFFF_FFFF_FFFF_FFFFu128 << (i * 64);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_phminposuw(&mut self, inst: &Instruction) -> Result<()> {
        // PHMINPOSUW (SSE4.1): find the minimum UNSIGNED word among the 8 words
        // of the SOURCE (operand 1). result.word[0] = min value,
        // result.word[1] = its index, result.word[2..8] = 0. On ties the lowest
        // index wins, so only a strictly-smaller word replaces the running min.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PHMINPOSUW source".to_string(),
                ));
            }
        };

        let mut min_val = ((src_value) & 0xFFFF) as u16;
        let mut min_idx = 0u16;
        for i in 1..8u32 {
            let word = ((src_value >> (i * 16)) & 0xFFFF) as u16;
            if word < min_val {
                min_val = word;
                min_idx = i as u16;
            }
        }

        let result = (min_val as u128) | ((min_idx as u128) << 16);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_mpsadbw(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "MPSADBW")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = mpsadbw_lane(dst_value, src_value, inst.immediate8());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pcmpgtb(&mut self, inst: &Instruction) -> Result<()> {
        // PCMPGTB: Compare packed signed bytes for greater than
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPGTB source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Compare each signed byte
        let mut result = 0u128;
        for i in 0..16 {
            let dst_byte = ((dst_value >> (i * 8)) & 0xFF) as u8 as i8;
            let src_byte = ((src_value >> (i * 8)) & 0xFF) as u8 as i8;
            if dst_byte > src_byte {
                result |= 0xFFu128 << (i * 8);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pcmpgtw(&mut self, inst: &Instruction) -> Result<()> {
        // PCMPGTW: Compare packed signed words for greater than
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPGTW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Compare each signed 16-bit word
        let mut result = 0u128;
        for i in 0..8 {
            let dst_word = ((dst_value >> (i * 16)) & 0xFFFF) as u16 as i16;
            let src_word = ((src_value >> (i * 16)) & 0xFFFF) as u16 as i16;
            if dst_word > src_word {
                result |= 0xFFFFu128 << (i * 16);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pcmpgtd(&mut self, inst: &Instruction) -> Result<()> {
        // PCMPGTD: Compare packed signed doublewords for greater than
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PCMPGTD source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        // Compare each signed 32-bit doubleword
        let mut result = 0u128;
        for i in 0..4 {
            let dst_dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as u32 as i32;
            let src_dword = ((src_value >> (i * 32)) & 0xFFFFFFFF) as u32 as i32;
            if dst_dword > src_dword {
                result |= 0xFFFFFFFFu128 << (i * 32);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pabsb(&mut self, inst: &Instruction) -> Result<()> {
        // PABSB: Packed Absolute Value, byte lanes (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PABSB source".to_string(),
                ));
            }
        };

        let result = packed_abs(src_value, 8);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pabsw(&mut self, inst: &Instruction) -> Result<()> {
        // PABSW: Packed Absolute Value, word lanes (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PABSW source".to_string(),
                ));
            }
        };

        let result = packed_abs(src_value, 16);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pabsd(&mut self, inst: &Instruction) -> Result<()> {
        // PABSD: Packed Absolute Value, doubleword lanes (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PABSD source".to_string(),
                ));
            }
        };

        let result = packed_abs(src_value, 32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psignb(&mut self, inst: &Instruction) -> Result<()> {
        // PSIGNB: Packed Sign, byte lanes (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PSIGNB source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_sign(dst_value, src_value, 8);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psignw(&mut self, inst: &Instruction) -> Result<()> {
        // PSIGNW: Packed Sign, word lanes (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PSIGNW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_sign(dst_value, src_value, 16);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_psignd(&mut self, inst: &Instruction) -> Result<()> {
        // PSIGND: Packed Sign, doubleword lanes (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PSIGND source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_sign(dst_value, src_value, 32);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_phaddw(&mut self, inst: &Instruction) -> Result<()> {
        // PHADDW: Packed Horizontal Add, word lanes, wrapping (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PHADDW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_horizontal(dst_value, src_value, 16, true, false);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_phaddd(&mut self, inst: &Instruction) -> Result<()> {
        // PHADDD: Packed Horizontal Add, doubleword lanes, wrapping (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PHADDD source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_horizontal(dst_value, src_value, 32, true, false);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_phaddsw(&mut self, inst: &Instruction) -> Result<()> {
        // PHADDSW: Packed Horizontal Add, word lanes, signed saturation (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PHADDSW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_horizontal(dst_value, src_value, 16, true, true);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_phsubw(&mut self, inst: &Instruction) -> Result<()> {
        // PHSUBW: Packed Horizontal Subtract, word lanes, wrapping (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PHSUBW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_horizontal(dst_value, src_value, 16, false, false);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_phsubd(&mut self, inst: &Instruction) -> Result<()> {
        // PHSUBD: Packed Horizontal Subtract, doubleword lanes, wrapping (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PHSUBD source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_horizontal(dst_value, src_value, 32, false, false);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_phsubsw(&mut self, inst: &Instruction) -> Result<()> {
        // PHSUBSW: Packed Horizontal Subtract, word lanes, signed saturation (SSSE3)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PHSUBSW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_horizontal(dst_value, src_value, 16, false, true);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmaddubsw(&mut self, inst: &Instruction) -> Result<()> {
        // PMADDUBSW (SSSE3). The destination is source 1 and so supplies the
        // *unsigned* bytes — see `packed_madd_ubsw`, where that asymmetry lives.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = self.sse_source_128(inst, "PMADDUBSW")?;
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = packed_madd_ubsw(dst_value, src_value);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmulhrsw(&mut self, inst: &Instruction) -> Result<()> {
        // PMULHRSW: Packed Multiply High with Round and Scale (SSSE3).
        // Eight output word lanes, all operands signed i16. For lane i:
        //   temp = (dst as i32) * (src as i32)
        //   out  = (((temp >> 14) + 1) >> 1) as i16   (arithmetic shifts)
        // Keep the high bits of the product, round, then scale.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMULHRSW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let mut result = 0u128;
        for i in 0..8 {
            let dst_word = ((dst_value >> (i * 16)) & 0xFFFF) as u16 as i16 as i32;
            let src_word = ((src_value >> (i * 16)) & 0xFFFF) as u16 as i16 as i32;
            let temp = dst_word * src_word;
            let rounded = (((temp >> 14) + 1) >> 1) as i16;
            result |= (rounded as u16 as u128) << (i * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_palignr(&mut self, inst: &Instruction) -> Result<()> {
        // PALIGNR: Packed Align Right (SSSE3). Concatenate dst:src into a
        // 32-byte value with DST as the HIGH 16 bytes and SRC as the LOW 16
        // bytes, shift the whole thing right by imm8 bytes, and take the low 16
        // bytes as the result. Bytes shifted in from above the concatenation
        // are zero, so imm8 >= 32 yields 0, and 16 <= imm8 < 32 shifts dst down
        // with zero fill. Computed byte-by-byte to sidestep u128 shift-by-128+.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PALIGNR source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;
        let imm8 = inst.immediate8() as usize;

        // bytes[0..16] = src (low half), bytes[16..32] = dst (high half).
        let mut bytes = [0u8; 32];
        for k in 0..16 {
            bytes[k] = ((src_value >> (k * 8)) & 0xFF) as u8;
            bytes[k + 16] = ((dst_value >> (k * 8)) & 0xFF) as u8;
        }

        let mut result = 0u128;
        for k in 0..16 {
            let idx = k + imm8;
            if idx < 32 {
                result |= (bytes[idx] as u128) << (k * 8);
            }
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_vpcmpeqw(&mut self, inst: &Instruction) -> Result<()> {
        // VPCMPEQW - Compare packed words for equality (AVX)
        // VEX.256: VPCMPEQW ymm1, ymm2, ymm3/m256
        // VEX.128: VPCMPEQW xmm1, xmm2, xmm3/m128

        let is_256bit = inst.op_register(0).is_ymm();

        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPCMPEQW requires exactly 3 operands".to_string(),
            ));
        }

        if is_256bit {
            // 256-bit YMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VPCMPEQW source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Compare both 128-bit halves
            let mut result = [0u128; 2];
            for half in 0..2 {
                let src1_half = src1_data[half];
                let src2_half = src2_data[half];

                // Compare each 16-bit word in this half
                for i in 0..8 {
                    let src1_word = ((src1_half >> (i * 16)) & 0xFFFF) as u16;
                    let src2_word = ((src2_half >> (i * 16)) & 0xFFFF) as u16;
                    if src1_word == src2_word {
                        result[half] |= 0xFFFFu128 << (i * 16);
                    }
                }
            }

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // 128-bit XMM operation
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VPCMPEQW source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Compare each 16-bit word
            let mut result = 0u128;
            for i in 0..8 {
                let src1_word = ((src1_data >> (i * 16)) & 0xFFFF) as u16;
                let src2_word = ((src2_data >> (i * 16)) & 0xFFFF) as u16;
                if src1_word == src2_word {
                    result |= 0xFFFFu128 << (i * 16);
                }
            }

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vpcmpeqb(&mut self, inst: &Instruction) -> Result<()> {
        // iced uses one mnemonic for both encodings. The VEX form
        // (VPCMPEQB xmm/ymm1, xmm/ymm2, xmm/ymm3/m) writes an all-ones/all-zero
        // vector — the common one, in memchr/strlen-style byte scans — while the
        // EVEX form (VPCMPEQB k1 {k2}, ...) writes a mask register. Route on the
        // destination's register class; the mask form is handled below.
        if inst.op_register(0).is_xmm() || inst.op_register(0).is_ymm() {
            return self.execute_vex_binop(inst, "VPCMPEQB", |a, b| {
                let mut r = 0u128;
                for i in 0..16 {
                    if (a >> (i * 8)) & 0xFF == (b >> (i * 8)) & 0xFF {
                        r |= 0xFFu128 << (i * 8);
                    }
                }
                r
            });
        }

        // EVEX mask form: VPCMPEQB k1 {k2}, {z}mm2, {z}mm3/m.
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPCMPEQB requires exactly 3 operands".to_string(),
            ));
        }

        // Destination is a mask register
        let dst_reg = self.convert_register(inst.op_register(0))?;

        // Source 1 is a vector register (XMM/YMM/ZMM)
        let src1_reg = self.convert_register(inst.op_register(1))?;

        // Determine operation size based on source register
        let is_ymm = inst.op_register(1).is_ymm();

        if is_ymm {
            // 256-bit YMM operation (32 bytes)
            let src1_data = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VPCMPEQB source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Compare each of the 32 bytes and create mask
            let mut mask = 0u64;
            for i in 0..32 {
                let part_idx = i / 16; // Which 128-bit part (0 or 1)
                let byte_idx = i % 16; // Which byte within that part

                let src1_byte = ((src1_data[part_idx] >> (byte_idx * 8)) & 0xFF) as u8;
                let src2_byte = ((src2_data[part_idx] >> (byte_idx * 8)) & 0xFF) as u8;

                if src1_byte == src2_byte {
                    mask |= 1u64 << i;
                }
            }

            // Write result to mask register
            self.engine.cpu.try_write_reg(dst_reg, mask)?;
        } else {
            // 128-bit XMM operation (16 bytes)
            let src1_data = self.engine.cpu.try_read_xmm(src1_reg)?;

            let src2_data = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_xmm(src2_reg)?
                }
                OpKind::Memory => {
                    let addr = self.calculate_memory_address(inst, 2)?;
                    self.read_memory_128(addr)?
                }
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VPCMPEQB source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Compare each of the 16 bytes and create mask
            let mut mask = 0u64;
            for i in 0..16 {
                let src1_byte = ((src1_data >> (i * 8)) & 0xFF) as u8;
                let src2_byte = ((src2_data >> (i * 8)) & 0xFF) as u8;

                if src1_byte == src2_byte {
                    mask |= 1u64 << i;
                }
            }

            // Write result to mask register
            self.engine.cpu.try_write_reg(dst_reg, mask)?;
        }

        Ok(())
    }

    pub(crate) fn execute_pmulld(&mut self, inst: &Instruction) -> Result<()> {
        // PMULLD: Multiply packed signed doublewords, keep the low 32 bits of
        // each 64-bit product (SSE4.1).
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMULLD source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let mut result = 0u128;
        for i in 0..4 {
            let shift = i * 32;
            let dst_dword = ((dst_value >> shift) & 0xFFFFFFFF) as u32 as i32;
            let src_dword = ((src_value >> shift) & 0xFFFFFFFF) as u32 as i32;
            let product = dst_dword.wrapping_mul(src_dword);
            result |= (product as u32 as u128) << shift;
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmuldq(&mut self, inst: &Instruction) -> Result<()> {
        // PMULDQ: Signed 32x32->64 multiply of the EVEN doublewords (SSE4.1).
        // dword 0 of dst/src feeds result qword 0; dword 2 feeds result qword
        // 1. Dwords 1 and 3 are ignored entirely.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMULDQ source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let dst_dword0 = (dst_value & 0xFFFFFFFF) as u32 as i32 as i64;
        let src_dword0 = (src_value & 0xFFFFFFFF) as u32 as i32 as i64;
        let product_low = dst_dword0.wrapping_mul(src_dword0);

        let dst_dword2 = ((dst_value >> 64) & 0xFFFFFFFF) as u32 as i32 as i64;
        let src_dword2 = ((src_value >> 64) & 0xFFFFFFFF) as u32 as i32 as i64;
        let product_high = dst_dword2.wrapping_mul(src_dword2);

        let result = (product_low as u64 as u128) | ((product_high as u64 as u128) << 64);

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_packusdw(&mut self, inst: &Instruction) -> Result<()> {
        // PACKUSDW: Pack signed doublewords into UNSIGNED words with
        // saturation to [0, 65535] (SSE4.1). dst's 4 dwords become result
        // words 0..4, src's 4 dwords become result words 4..8.
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PACKUSDW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let mut result = 0u128;
        for i in 0..4 {
            let dword = ((dst_value >> (i * 32)) & 0xFFFFFFFF) as u32 as i32;
            let word = dword.clamp(0, u16::MAX as i32) as u16;
            result |= (word as u128) << (i * 16);
        }
        for i in 0..4 {
            let dword = ((src_value >> (i * 32)) & 0xFFFFFFFF) as u32 as i32;
            let word = dword.clamp(0, u16::MAX as i32) as u16;
            result |= (word as u128) << ((4 + i) * 16);
        }

        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pminsb(&mut self, inst: &Instruction) -> Result<()> {
        // PMINSB: Packed Minimum, signed byte lanes (SSE4.1)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMINSB source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_minmax(dst_value, src_value, 8, true, false);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmaxsb(&mut self, inst: &Instruction) -> Result<()> {
        // PMAXSB: Packed Maximum, signed byte lanes (SSE4.1)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMAXSB source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_minmax(dst_value, src_value, 8, true, true);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pminsd(&mut self, inst: &Instruction) -> Result<()> {
        // PMINSD: Packed Minimum, signed doubleword lanes (SSE4.1)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMINSD source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_minmax(dst_value, src_value, 32, true, false);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmaxsd(&mut self, inst: &Instruction) -> Result<()> {
        // PMAXSD: Packed Maximum, signed doubleword lanes (SSE4.1)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMAXSD source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_minmax(dst_value, src_value, 32, true, true);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pminuw(&mut self, inst: &Instruction) -> Result<()> {
        // PMINUW: Packed Minimum, unsigned word lanes (SSE4.1)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMINUW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_minmax(dst_value, src_value, 16, false, false);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmaxuw(&mut self, inst: &Instruction) -> Result<()> {
        // PMAXUW: Packed Maximum, unsigned word lanes (SSE4.1)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMAXUW source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_minmax(dst_value, src_value, 16, false, true);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    pub(crate) fn execute_pmaxud(&mut self, inst: &Instruction) -> Result<()> {
        // PMAXUD: Packed Maximum, unsigned doubleword lanes (SSE4.1)
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src_value = match inst.op_kind(1) {
            OpKind::Register => {
                let src_reg = self.convert_register(inst.op_register(1))?;
                self.engine.cpu.try_read_xmm(src_reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                self.read_memory_128(addr)?
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(
                    "Invalid PMAXUD source".to_string(),
                ));
            }
        };
        let dst_value = self.engine.cpu.try_read_xmm(dst_reg)?;

        let result = packed_minmax(dst_value, src_value, 32, false, true);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)?;
        Ok(())
    }

    /// `PTEST`/`VPTEST` (SSE4.1 / AVX): a bitwise test over the **whole**
    /// operand that sets flags and writes no register.
    ///
    /// Both operands are sources — operand 0 is the read-only destination
    /// `dst`, operand 1 the source `src`. Per Intel SDM:
    ///
    /// ```text
    ///   ZF = ((dst AND src) == 0)
    ///   CF = ((NOT dst AND src) == 0)   -- src has no bits outside dst
    ///   OF = AF = PF = SF = 0
    /// ```
    ///
    /// "Whole operand" is what the 256-bit form adds: `VPTEST ymm1, ymm2` tests
    /// all 256 bits, so both halves have to enter each test. An implementation
    /// that looked only at the low half reports `ZF = 1` for a pair whose only
    /// common bits are above bit 127 — and since ZF is what the surrounding
    /// branch reads, that is a wrong branch rather than a wrong number.
    pub(crate) fn execute_ptest(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vector_test(inst, u128::MAX)
    }

    /// PTEST uses every bit; VTESTPS/PD consider only the sign of each lane.
    /// The register/memory reads and flag publication order are otherwise identical.
    pub(crate) fn execute_vector_test(
        &mut self,
        inst: &Instruction,
        tested_bits: u128,
    ) -> Result<()> {
        let is_256 = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;

        let (dst, src) = if is_256 {
            let src = match inst.op_kind(1) {
                OpKind::Register => {
                    let src_reg = self.convert_register(inst.op_register(1))?;
                    self.engine.cpu.try_read_ymm(src_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 1)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "Invalid PTEST source".to_string(),
                    ));
                }
            };
            (self.engine.cpu.try_read_ymm(dst_reg)?, src)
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
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(
                        "Invalid PTEST source".to_string(),
                    ));
                }
            };
            ([self.engine.cpu.try_read_xmm(dst_reg)?, 0], [src, 0])
        };

        let zf = ((dst[0] & src[0]) | (dst[1] & src[1])) & tested_bits == 0;
        let cf = ((!dst[0] & src[0]) | (!dst[1] & src[1])) & tested_bits == 0;

        // OF/AF/PF/SF are cleared unconditionally; ZF and CF take the test result.
        self.engine
            .cpu
            .rflags
            .remove(Flags::OF | Flags::AF | Flags::PF | Flags::SF | Flags::ZF | Flags::CF);
        self.engine.cpu.rflags.set(Flags::ZF, zf);
        self.engine.cpu.rflags.set(Flags::CF, cf);
        Ok(())
    }

    /// PCLMULQDQ xmm1, xmm2/m128, imm8 (legacy SSE encoding).
    ///
    /// One 128-bit lane, and the destination is also the first source. Written
    /// through [`crate::cpu::CpuState::try_write_xmm_legacy`], which
    /// **preserves** bits 255:128 of the underlying YMM register — the legacy
    /// half of the distinction the VEX form below inverts, and measured on this
    /// host rather than inferred: a destination seeded with a non-zero upper
    /// lane still held it after the legacy encoding ran, and held zero after
    /// the VEX one.
    pub(crate) fn execute_pclmulqdq(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src2 = self.sse_source_128(inst, "PCLMULQDQ")?;
        let src1 = self.engine.cpu.try_read_xmm(dst_reg)?;
        let result = clmul_lane(src1, src2, inst.immediate8());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    /// VPCLMULQDQ xmm1, xmm2, xmm3/m128, imm8 and its 256-bit form.
    ///
    /// [`Self::execute_vex_binop_imm`] is the whole of the difference from the
    /// legacy encoding: three named operands instead of two, the same `imm8`
    /// applied to each 128-bit lane independently at 256 bits, and a write
    /// that **zeroes** bits 255:128 at VEX.128 where the legacy form preserves
    /// them.
    ///
    /// Unmasked EVEX.128/256 forms reach here too, by the policy in
    /// `src/engine/evex.rs`; the masked, broadcast and ZMM forms are refused
    /// before dispatch, so there is deliberately no EVEX-specific code.
    pub(crate) fn execute_vpclmulqdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop_imm(inst, "VPCLMULQDQ", |a, b, imm8, _lane| {
            clmul_lane(a, b, imm8)
        })
    }
}

#[cfg(test)]
mod packed_shift_tests {
    use super::logical_shift;

    #[test]
    fn every_single_bit_stays_in_its_element_or_disappears() {
        fn width<const W: u32>() {
            for bit in 0..128 {
                let lane_bit = bit % W;
                for n in 0..=W {
                    let one = 1u128 << bit;
                    let left = if lane_bit + n < W {
                        1u128 << (bit + n)
                    } else {
                        0
                    };
                    let right = if lane_bit >= n { 1u128 << (bit - n) } else { 0 };
                    assert_eq!(logical_shift::<W, true>(one, u64::from(n)), left);
                    assert_eq!(logical_shift::<W, false>(one, u64::from(n)), right);
                }
            }
        }
        width::<16>();
        width::<32>();
        width::<64>();
    }
}

#[cfg(test)]
mod arithmetic_shift_tests {
    use super::arithmetic_shift_right;

    #[test]
    fn every_signed_word_at_every_effective_count() {
        for base in (0..=u16::MAX).step_by(8) {
            // Cover every word exactly once; adjacent lanes have opposite
            // high bits rather than sharing a sign throughout the register.
            let words: [u16; 8] =
                std::array::from_fn(|i| (base + i as u16) ^ (if i % 2 == 1 { 0x8000 } else { 0 }));
            let pack = |lanes: [u16; 8]| {
                lanes
                    .into_iter()
                    .enumerate()
                    .fold(0u128, |a, (i, x)| a | (u128::from(x) << (i * 16)))
            };
            let input = pack(words);
            for count in (0u64..=16).chain([256, u64::MAX]) {
                let expected = words.map(|n| ((n as i16) >> count.min(15)) as u16);
                assert_eq!(arithmetic_shift_right::<16>(input, count), pack(expected));
            }
        }
    }
}
