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
//! forms) had no SSE counterpart in this codebase when these handlers were
//! written, so `sat_add_sub` was new math rather than a reuse. P1.7b closed
//! that the other way round: the legacy `PADDS*`/`PSUBUS*` forms now dispatch
//! too, and `sat_add_sub` moved to `packed_integer.rs` with the rest of this
//! file's borrowed per-lane math, so the two widths share one body.
//!
//! # Lane movement: shuffle, unpack, pack, align, blend
//!
//! The same per-128-bit-half shape covers the SHUFFLE/UNPACK/PACK/ALIGN/
//! BLEND family too — VPSHUFB/D/HW/LW, VPUNPCKL/H{BW,WD,DQ,QDQ}, the four
//! saturating PACK* forms, VPALIGNR and VPBLENDW all repeat one 128-bit
//! lane's worth of index/select math identically in each half, reusing
//! [`ExecutionContext::execute_vex_binop`]/[`ExecutionContext::execute_vex_unop`]
//! or their imm8-carrying counterparts
//! [`ExecutionContext::execute_vex_binop_imm`]/[`ExecutionContext::execute_vex_unop_imm`]
//! added below. VPBLENDD is the one exception: its imm8 selects across the
//! *whole* 256-bit result rather than repeating a per-half mask, so it is
//! handled by its own [`ExecutionContext::execute_vpblendd`] instead of
//! going through the imm8 helper. Every closure here reproduces an existing
//! SSE handler's math (`packed_shuffle.rs`, `packed_integer.rs`,
//! `packed_conversion.rs`, `packed_misc.rs`'s `blend_lanes`), extracted or
//! generalised over lane width just like this file's arithmetic closures.

use super::packed_conversion::packed_madd_wd;
use super::packed_integer::{
    arithmetic_shift_right, logical_shift, mpsadbw_lane, packed_abs, packed_horizontal,
    packed_madd_ubsw, packed_minmax, packed_sign, sat_add_sub,
};
use crate::HookManager;
use crate::cpu::Register;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, OpKind, Register as IcedRegister};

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

/// Packed equality compare at `lane_bits`-wide lanes: each lane becomes
/// all-ones when `a`'s lane equals `b`'s, all-zero otherwise. No reusable
/// helper exists for this beyond the SSE PCMPEQW/PCMPEQB this crate already
/// has VEX forms of (see `packed_integer.rs`) — VPCMPEQD/VPCMPEQQ have no SSE
/// counterpart factored out the same way `packed_abs`/`packed_minmax`/
/// `packed_sign` are, so this reproduces the inlined `execute_pcmpeqd`/
/// `execute_pcmpeqq` math instead, generically over lane width.
fn cmpeq_lanes(a: u128, b: u128, lane_bits: u32) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let mut result = 0u128;
    let mut shift = 0;
    while shift < 128 {
        let av = (a >> shift) & lane_mask;
        let bv = (b >> shift) & lane_mask;
        if av == bv {
            result |= lane_mask << shift;
        }
        shift += lane_bits;
    }
    result
}

/// Packed SIGNED greater-than compare at `lane_bits`-wide lanes: each lane
/// becomes all-ones when `a`'s lane is signed-greater than `b`'s, all-zero
/// otherwise. Reproduces `execute_pcmpgtb`/`w`/`d` and SSE4.2's
/// `execute_pcmpgtq` generically, the same way [`cmpeq_lanes`] does for
/// PCMPEQ*.
fn cmpgt_lanes(a: u128, b: u128, lane_bits: u32) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let sign_bit = 1u128 << (lane_bits - 1);
    let bias = 1i128 << lane_bits;
    let mut result = 0u128;
    let mut shift = 0;
    while shift < 128 {
        let araw = (a >> shift) & lane_mask;
        let braw = (b >> shift) & lane_mask;
        let av = if araw & sign_bit != 0 {
            araw as i128 - bias
        } else {
            araw as i128
        };
        let bv = if braw & sign_bit != 0 {
            braw as i128 - bias
        } else {
            braw as i128
        };
        if av > bv {
            result |= lane_mask << shift;
        }
        shift += lane_bits;
    }
    result
}

/// VPSLLVD: variable per-element shift left logical, dword lanes — element
/// `i` of `a` shifted by element `i` of `b` (unsigned count). A per-element
/// count >= 32 gives that element 0, same rule as the scalar-count forms but
/// applied independently per lane instead of once for the whole register.
fn varshift_left_d(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..4 {
        let shift = i * 32;
        let av = ((a >> shift) & 0xFFFF_FFFF) as u32;
        let count = ((b >> shift) & 0xFFFF_FFFF) as u32;
        let shifted = if count >= 32 { 0 } else { av << count };
        result |= (shifted as u128) << shift;
    }
    result
}

/// VPSLLVQ: [`varshift_left_d`]'s qword-lane counterpart — element `i` of `a`
/// shifted by element `i` of `b`, both 64 bits wide, count >= 64 gives 0.
fn varshift_left_q(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..2 {
        let shift = i * 64;
        let av = ((a >> shift) & 0xFFFF_FFFF_FFFF_FFFF) as u64;
        let count = ((b >> shift) & 0xFFFF_FFFF_FFFF_FFFF) as u64;
        let shifted = if count >= 64 { 0 } else { av << count };
        result |= (shifted as u128) << shift;
    }
    result
}

/// VPSRLVD: [`varshift_left_d`]'s logical-right-shift mirror.
fn varshift_right_d(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..4 {
        let shift = i * 32;
        let av = ((a >> shift) & 0xFFFF_FFFF) as u32;
        let count = ((b >> shift) & 0xFFFF_FFFF) as u32;
        let shifted = if count >= 32 { 0 } else { av >> count };
        result |= (shifted as u128) << shift;
    }
    result
}

/// VPSRLVQ: [`varshift_left_q`]'s logical-right-shift mirror.
fn varshift_right_q(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..2 {
        let shift = i * 64;
        let av = ((a >> shift) & 0xFFFF_FFFF_FFFF_FFFF) as u64;
        let count = ((b >> shift) & 0xFFFF_FFFF_FFFF_FFFF) as u64;
        let shifted = if count >= 64 { 0 } else { av >> count };
        result |= (shifted as u128) << shift;
    }
    result
}

/// VPSRAVD: variable per-element shift right ARITHMETIC, dword lanes. Unlike
/// VPSRLVD/VPSLLVD's "count >= width gives 0", a per-element count is clamped
/// to 31 (element width minus one) rather than zeroed — an arithmetic shift
/// by 31 fills the dword with its own sign bit, the same clamp [`sar_lanes`]
/// applies for the scalar-count VPSRAD/PSRAD. AVX2 has no qword form of this
/// (VPSRAVQ is EVEX/AVX-512-only), so there is no `varshift_arith_right_q`.
fn varshift_arith_right_d(a: u128, b: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..4 {
        let shift = i * 32;
        let av = ((a >> shift) & 0xFFFF_FFFF) as u32 as i32;
        let count = ((b >> shift) & 0xFFFF_FFFF) as u32;
        let shift_amt = count.min(31);
        let shifted = (av >> shift_amt) as u32;
        result |= (shifted as u128) << shift;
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

/// VPSHUFB: for each destination byte `i` in a 128-bit half, let `c` be
/// `control`'s byte `i`; if `c`'s high bit (0x80) is set, the result byte is
/// zero, otherwise it is `data`'s byte at index `c & 0x0F`. Reproduces
/// `packed_shuffle.rs`'s `execute_pshufb` math, taking data and control as
/// separate arguments rather than dst/src since the VEX form is
/// non-destructive (`dst = op0`, `data = src1 = op1`, `control = src2 =
/// op2`). Because this is only ever called on one 128-bit half at a time —
/// [`ExecutionContext::execute_vex_binop`] applies it independently to each
/// half — `c & 0x0F` can only select a byte from *this* half: the SDM's rule
/// that VPSHUFB never crosses the 128-bit lane boundary falls out of the
/// per-half closure shape rather than needing an explicit check here.
fn shuffle_bytes(data: u128, control: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..16 {
        let c = ((control >> (i * 8)) & 0xFF) as u8;
        if c & 0x80 != 0 {
            continue;
        }
        let idx = (c & 0x0F) as u32;
        let selected = (data >> (idx * 8)) & 0xFF;
        result |= selected << (i * 8);
    }
    result
}

/// VPERMIL register controls use bits 1:0 for singles, but bit 1 (not
/// bit 0) for doubles. Each selector addresses only its own 128-bit half.
fn permute_indexed_half<const BITS: u32>(data: u128, control: u128) -> u128 {
    let mut out = 0;
    for i in 0..128 / BITS {
        let field = (control >> (i * BITS)) as u32;
        let index = if BITS == 32 {
            field & 3
        } else {
            (field >> 1) & 1
        };
        let value = (data >> (index * BITS)) & ((1u128 << BITS) - 1);
        out |= value << (i * BITS);
    }
    out
}

/// VPSHUFD: reorder `src`'s four dwords per `imm8`'s four 2-bit selectors
/// (bits `[1:0]` -> result dword 0, `[3:2]` -> dword 1, `[5:4]` -> dword 2,
/// `[7:6]` -> dword 3). Reproduces `packed_shuffle.rs`'s `execute_pshufd`
/// math.
fn shuffle_dwords(src: u128, imm8: u8) -> u128 {
    let dwords = [
        (src & 0xFFFF_FFFF) as u32,
        ((src >> 32) & 0xFFFF_FFFF) as u32,
        ((src >> 64) & 0xFFFF_FFFF) as u32,
        ((src >> 96) & 0xFFFF_FFFF) as u32,
    ];
    let sel = |shift: u32| dwords[((imm8 >> shift) & 0x03) as usize] as u128;
    sel(0) | (sel(2) << 32) | (sel(4) << 64) | (sel(6) << 96)
}

/// VPSHUFLW: reorder `src`'s low four words per `imm8`, same 2-bit-selector
/// layout as [`shuffle_dwords`]; the high 64 bits pass through unchanged.
/// Reproduces `packed_shuffle.rs`'s `execute_pshuflw` math.
fn shuffle_words_low(src: u128, imm8: u8) -> u128 {
    let words = [
        (src & 0xFFFF) as u16,
        ((src >> 16) & 0xFFFF) as u16,
        ((src >> 32) & 0xFFFF) as u16,
        ((src >> 48) & 0xFFFF) as u16,
    ];
    let sel = |shift: u32| words[((imm8 >> shift) & 0x03) as usize] as u128;
    let low = sel(0) | (sel(2) << 16) | (sel(4) << 32) | (sel(6) << 48);
    let high = src & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000u128;
    low | high
}

/// VPSHUFHW: reorder `src`'s high four words per `imm8`, same 2-bit-selector
/// layout as [`shuffle_dwords`]; the low 64 bits pass through unchanged.
/// Reproduces `packed_shuffle.rs`'s `execute_pshufhw` math.
fn shuffle_words_high(src: u128, imm8: u8) -> u128 {
    let words = [
        ((src >> 64) & 0xFFFF) as u16,
        ((src >> 80) & 0xFFFF) as u16,
        ((src >> 96) & 0xFFFF) as u16,
        ((src >> 112) & 0xFFFF) as u16,
    ];
    let sel = |shift: u32| words[((imm8 >> shift) & 0x03) as usize] as u128;
    let high = (sel(0) << 64) | (sel(2) << 80) | (sel(4) << 96) | (sel(6) << 112);
    let low = src & 0xFFFF_FFFF_FFFF_FFFFu128;
    low | high
}

/// VPUNPCKL{BW,WD,DQ,QDQ}: interleave the LOW half of `a`'s and `b`'s lanes
/// at `lane_bits`-wide lanes (8, 16, 32 or 64), `a`'s lane going to the even
/// result position and `b`'s to the odd one — generic over lane width the
/// same way `packed_integer.rs`'s arithmetic helpers are, reproducing
/// `packed_shuffle.rs`'s `execute_punpcklbw`/`wd`/`dq` and
/// `execute_punpcklqdq` math (`a` plays dst's role, `b` plays src's).
fn unpack_lo(a: u128, b: u128, lane_bits: u32) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let lanes = 64 / lane_bits;
    let mut result = 0u128;
    for i in 0..lanes {
        let av = (a >> (i * lane_bits)) & lane_mask;
        let bv = (b >> (i * lane_bits)) & lane_mask;
        result |= av << (i * lane_bits * 2);
        result |= bv << (i * lane_bits * 2 + lane_bits);
    }
    result
}

/// VPUNPCKH{BW,WD,DQ,QDQ}: [`unpack_lo`]'s mirror over the HIGH half of each
/// operand's lanes. Reproduces `execute_punpckhbw`/`wd`/`dq`/`qdq`.
fn unpack_hi(a: u128, b: u128, lane_bits: u32) -> u128 {
    let lane_mask = (1u128 << lane_bits) - 1;
    let lanes = 64 / lane_bits;
    let mut result = 0u128;
    for i in 0..lanes {
        let av = (a >> (64 + i * lane_bits)) & lane_mask;
        let bv = (b >> (64 + i * lane_bits)) & lane_mask;
        result |= av << (i * lane_bits * 2);
        result |= bv << (i * lane_bits * 2 + lane_bits);
    }
    result
}

/// The saturating narrow a single [`pack_saturate`] source lane goes through:
/// a word (`src_bits == 16`) clamped into a signed or unsigned byte, or a
/// dword (`src_bits == 32`) clamped into a signed or unsigned word. `signed`
/// selects PACKSS* (clamped into the destination's signed range) vs PACKUS*
/// (clamped into `[0, max]`, so a negative source goes to zero rather than
/// wrapping). Matches `packed_conversion.rs`'s inlined PACKSSWB/PACKSSDW and
/// PACKUSWB clamps and `packed_integer.rs`'s PACKUSDW `clamp`.
fn clamp_pack_lane(raw: u128, src_bits: u32, signed: bool) -> u128 {
    match (src_bits, signed) {
        (16, true) => {
            let v = raw as u16 as i16;
            v.clamp(i8::MIN as i16, i8::MAX as i16) as i8 as u8 as u128
        }
        (16, false) => {
            let v = raw as u16 as i16;
            v.clamp(0, u8::MAX as i16) as u8 as u128
        }
        (32, true) => {
            let v = raw as u32 as i32;
            v.clamp(i16::MIN as i32, i16::MAX as i32) as i16 as u16 as u128
        }
        (32, false) => {
            let v = raw as u32 as i32;
            v.clamp(0, u16::MAX as i32) as u16 as u128
        }
        _ => unreachable!("pack saturate is only defined at word or dword source lanes"),
    }
}

/// VPACKSSWB/VPACKSSDW/VPACKUSWB/VPACKUSDW: saturate `a`'s `src_bits`-wide
/// lanes into the result's low half and `b`'s into the high half, each
/// narrowed to half its source width via [`clamp_pack_lane`]. `a` plays
/// dst's role and `b` plays src's, matching every PACK* handler this
/// reproduces (`packed_conversion.rs`'s `execute_packsswb`/`packssdw`/
/// `packuswb`, `packed_integer.rs`'s `execute_packusdw`).
fn pack_saturate(a: u128, b: u128, src_bits: u32, signed: bool) -> u128 {
    let src_mask = (1u128 << src_bits) - 1;
    let lanes = 128 / src_bits;
    let dst_bits = src_bits / 2;
    let dst_mask = (1u128 << dst_bits) - 1;
    let mut result = 0u128;
    for i in 0..lanes {
        let raw = (a >> (i * src_bits)) & src_mask;
        result |= (clamp_pack_lane(raw, src_bits, signed) & dst_mask) << (i * dst_bits);
    }
    for i in 0..lanes {
        let raw = (b >> (i * src_bits)) & src_mask;
        result |= (clamp_pack_lane(raw, src_bits, signed) & dst_mask) << ((lanes + i) * dst_bits);
    }
    result
}

/// VPALIGNR: concatenate `a:b` (`a` — src1 — as the HIGH 16 bytes, `b` — src2
/// — as the LOW 16 bytes) into a 32-byte value, shift it right by `imm8`
/// bytes, and take the low 16 bytes. Bytes shifted in from above the
/// concatenation are zero, so `imm8 >= 32` yields 0. Reproduces
/// `packed_integer.rs`'s `execute_palignr` math (there, dst plays `a`'s role
/// and src plays `b`'s) — computed byte-by-byte to sidestep a `u128`
/// shift-by-128-or-more.
fn align_lanes(a: u128, b: u128, imm8: u8) -> u128 {
    let imm = imm8 as usize;
    let mut bytes = [0u8; 32];
    for k in 0..16 {
        bytes[k] = ((b >> (k * 8)) & 0xFF) as u8;
        bytes[k + 16] = ((a >> (k * 8)) & 0xFF) as u8;
    }
    let mut result = 0u128;
    for k in 0..16 {
        let idx = k + imm;
        if idx < 32 {
            result |= (bytes[idx] as u128) << (k * 8);
        }
    }
    result
}

/// VPBLENDW: select each of 8 word lanes from `b` (src2) when `mask`'s
/// matching bit is 1, from `a` (src1) when it is 0 — the VEX non-destructive
/// counterpart of `packed_misc.rs`'s `blend_lanes(dst, src, 16, ...)` used by
/// `execute_pblendw` (there dst plays `a`'s role, src plays `b`'s and the
/// mask is `imm8` directly rather than a predicate closure).
fn blend_words(a: u128, b: u128, mask: u8) -> u128 {
    let mut result = 0u128;
    for i in 0..8 {
        let lane = if (mask >> i) & 1 != 0 {
            (b >> (i * 16)) & 0xFFFF
        } else {
            (a >> (i * 16)) & 0xFFFF
        };
        result |= lane << (i * 16);
    }
    result
}

/// VPBLENDD's per-half dword select: lane `i` (0..4) comes from `b` (src2)
/// when `mask4`'s bit `i` is 1, from `a` (src1) when it is 0. Named
/// separately from [`blend_words`] because VPBLENDD's *caller* — unlike
/// every other instruction in this file — cannot just hand the same imm8 to
/// both halves; see [`ExecutionContext::execute_vpblendd`]'s doc comment.
fn blend_dwords(a: u128, b: u128, mask4: u8) -> u128 {
    let mut result = 0u128;
    for i in 0..4 {
        let lane = if (mask4 >> i) & 1 != 0 {
            (b >> (i * 32)) & 0xFFFF_FFFF
        } else {
            (a >> (i * 32)) & 0xFFFF_FFFF
        };
        result |= lane << (i * 32);
    }
    result
}

// ===========================================================================
// CROSS-LANE helpers. Unlike everything above, these genuinely move data
// across the 128-bit lane boundary, so they operate on the full 256-bit value
// (`[u128; 2]`, low half then high half) rather than on one 128-bit half at a
// time. None of them fit `execute_vex_binop`/`_unop`'s per-half closure shape.
// ===========================================================================

/// Read dword `i` (0..8) of a 256-bit value laid out as `[low128, high128]`:
/// dwords 0..4 live in the low half, 4..8 in the high half.
fn get_dword(v: &[u128; 2], i: usize) -> u32 {
    ((v[i / 4] >> ((i % 4) * 32)) & 0xFFFF_FFFF) as u32
}

/// Read qword `i` (0..4) of a 256-bit value laid out as `[low128, high128]`.
fn get_qword(v: &[u128; 2], i: usize) -> u64 {
    ((v[i / 2] >> ((i % 2) * 64)) & 0xFFFF_FFFF_FFFF_FFFF) as u64
}

/// VPERMD / VPERMPS: `for i in 0..8 { dst.dword[i] = data.dword[idx.dword[i] &
/// 7] }`. The `& 7` lets any of the eight source dwords land in any result
/// dword, so this crosses the 128-bit lane boundary — the whole point of the
/// full-256-bit `[u128; 2]` shape. VPERMPS is bit-for-bit identical (its
/// "floats" are just these same dwords), so both share this.
fn permute_dwords(idx: &[u128; 2], data: &[u128; 2]) -> [u128; 2] {
    let mut out = [0u128; 2];
    for i in 0..8 {
        let sel = (get_dword(idx, i) & 7) as usize;
        out[i / 4] |= (get_dword(data, sel) as u128) << ((i % 4) * 32);
    }
    out
}

/// VPERMQ / VPERMPD: `for i in 0..4 { dst.qword[i] = src.qword[(imm8 >> (2*i))
/// & 3] }`. Each 2-bit field of `imm8` picks any of the four source qwords for
/// a result qword, crossing the lane boundary. VPERMPD is the bit-identical
/// double-precision spelling of the same permute.
fn permute_qwords(src: &[u128; 2], imm8: u8) -> [u128; 2] {
    let mut out = [0u128; 2];
    for i in 0..4 {
        let sel = ((imm8 >> (2 * i)) & 3) as usize;
        out[i / 2] |= (get_qword(src, sel) as u128) << ((i % 2) * 64);
    }
    out
}

/// `VPERMQ` / `VPERMPD` in their **variable** form: `for i in 0..4 { dst.qword[i]
/// = data.qword[idx.qword[i] & 3] }`.
///
/// AVX2 gave `VPERMQ`/`VPERMPD` only the `imm8` form above. AVX-512VL added a
/// second encoding — `VPERMQ ymm1{k1}{z}, ymm2, ymm3/m256` — whose control is a
/// *register* of per-element indices, exactly like `VPERMD`'s, and whose data
/// operand is therefore the third operand rather than the second. Same
/// mnemonic, different operand roles, which is what made the imm8 handler read
/// the index vector as data and an absent immediate as zero: every result qword
/// came out as source qword 0. The differential oracle's EVEX roster is what
/// caught it — `evex_forms.rs`, `EVEX_Vpermq_ymm_k1z_ymm_ymmm256b64`.
///
/// Only bits `[1:0]` of each index qword are read at 256 bits, as the SDM's
/// pseudocode specifies for `VL = 256`.
fn permute_qwords_variable(idx: &[u128; 2], data: &[u128; 2]) -> [u128; 2] {
    let mut out = [0u128; 2];
    for i in 0..4 {
        let sel = (get_qword(idx, i) & 3) as usize;
        out[i / 2] |= (get_qword(data, sel) as u128) << ((i % 2) * 64);
    }
    out
}

/// VPERM2I128: each output 128-bit lane is chosen by a 4-bit `imm8` field —
/// lane0 by `imm8[3:0]`, lane1 by `imm8[7:4]`. Within a field `s`, bits
/// `s[1:0]` pick the source 128-bit lane among {src1.low, src1.high, src2.low,
/// src2.high} = (0,1,2,3), and bit `s[3]` set zeroes that whole output lane
/// instead (bit `s[2]` is ignored). `a` is src1 (op1), `b` is src2 (op2).
fn perm2i128(a: &[u128; 2], b: &[u128; 2], imm8: u8) -> [u128; 2] {
    let pick = |sel: u8| -> u128 {
        if sel & 0x8 != 0 {
            0
        } else {
            match sel & 0x3 {
                0 => a[0],
                1 => a[1],
                2 => b[0],
                _ => b[1],
            }
        }
    };
    [pick(imm8 & 0xF), pick((imm8 >> 4) & 0xF)]
}

/// Replicate the low `elem_bits`-wide element of `value` across a whole 128-bit
/// lane — the per-lane content every broadcast writes. `elem_bits == 128` is
/// the VBROADCASTI128 degenerate case: the element already fills the lane.
fn splat_lane(value: u128, elem_bits: u32) -> u128 {
    if elem_bits >= 128 {
        return value;
    }
    let mask = (1u128 << elem_bits) - 1;
    let v = value & mask;
    let mut lane = 0u128;
    let mut shift = 0;
    while shift < 128 {
        lane |= v << shift;
        shift += elem_bits;
    }
    lane
}

/// VPBLENDVB's per-128-bit-half byte select: for each of 16 bytes, `mask`'s
/// byte high bit (0x80) set takes `b` (src2), clear takes `a` (src1). Unlike
/// the SSE PBLENDVB whose mask is the implicit XMM0, the VEX form's mask is an
/// explicit operand (op3), read by the caller and handed in here per half.
fn blend_bytes(a: u128, b: u128, mask: u128) -> u128 {
    let mut result = 0u128;
    for i in 0..16 {
        let shift = i * 8;
        let byte = if (mask >> shift) & 0x80 != 0 {
            (b >> shift) & 0xFF
        } else {
            (a >> shift) & 0xFF
        };
        result |= byte << shift;
    }
    result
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

    /// The VEX 3-operand-plus-imm8 plumbing for VPSHUFB's imm8-carrying
    /// siblings (VPALIGNR, VPBLENDW, VPBLENDD, VMPSADBW): `dst = op0`,
    /// `src1 = op1`, `src2 = op2/m128/m256`, `imm8 = op3` — the immediate is
    /// always the LAST operand. Same per-half application and width-correct
    /// write as [`execute_vex_binop`].
    ///
    /// `op` receives `(src1_half, src2_half, imm8, lane)`, where `lane` is 0
    /// for the low 128 bits and 1 for the high. **That fourth argument is not
    /// decoration.** Most of this family repeats the same imm8 in each 128-bit
    /// lane and ignores it, but two instructions split the immediate across
    /// the lanes instead: VPBLENDD's bits `[3:0]` select the low half's dwords
    /// and `[7:4]` the high half's, and VMPSADBW's bits `[2:0]` select the low
    /// lane's blocks and `[5:3]` the high lane's. Handing both halves the
    /// whole imm8 is right for VPALIGNR and silently wrong for those two, so
    /// the distinction is a parameter rather than a second copy of this
    /// plumbing. At VEX.128 only lane 0 exists, so only the low bits are ever
    /// consulted — which is what the SDM's VEX.128 forms say.
    pub(crate) fn execute_vex_binop_imm(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        op: impl Fn(u128, u128, u8, u32) -> u128,
    ) -> Result<()> {
        if inst.op_count() != 4 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 4 operands"
            )));
        }

        let is_256bit = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;
        let imm8 = inst.immediate8();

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

            let result = [op(src1[0], src2[0], imm8, 0), op(src1[1], src2[1], imm8, 1)];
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

            let result = op(src1, src2, imm8, 0);
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    /// The VEX 2-operand-plus-imm8 plumbing for VPSHUFD/VPSHUFHW/VPSHUFLW:
    /// `dst = op0`, `src = op1/m128/m256`, `imm8 = op2`. Same per-half
    /// application and width-correct write as [`execute_vex_unop`], with the
    /// same `imm8` applied to both halves (VPSHUFD/HW/LW use one imm8 for
    /// the whole 256-bit result, unlike VPBLENDD).
    pub(crate) fn execute_vex_unop_imm(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        op: impl Fn(u128, u8) -> u128,
    ) -> Result<()> {
        self.execute_vex_unop_imm_by_half(inst, mnemonic, |src, imm, _| op(src, imm))
    }

    /// Like the unary immediate form, but expose the half index when a single
    /// immediate controls different elements in the two halves (VPERMILPD).
    fn execute_vex_unop_imm_by_half(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        op: impl Fn(u128, u8, usize) -> u128,
    ) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 3 operands"
            )));
        }
        let wide = inst.op_register(0).is_ymm();
        let dst = self.convert_register(inst.op_register(0))?;
        let src = self.read_vector_source(inst, 1, mnemonic, wide)?;
        let imm = inst.immediate8();
        let low = op(src[0], imm, 0);
        if wide {
            self.engine
                .cpu
                .try_write_ymm(dst, [low, op(src[1], imm, 1)])
        } else {
            self.engine.cpu.try_write_xmm(dst, low)
        }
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

    // -- Logical --------------------------------------------------------------

    pub(crate) fn execute_vpand(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPAND", |a, b| a & b)
    }
    pub(crate) fn execute_vpandn(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPANDN", |a, b| (!a) & b)
    }
    pub(crate) fn execute_vpor(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPOR", |a, b| a | b)
    }

    // -- Compare ----------------------------------------------------------------

    pub(crate) fn execute_vpcmpeqd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPCMPEQD", |a, b| cmpeq_lanes(a, b, 32))
    }
    pub(crate) fn execute_vpcmpeqq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPCMPEQQ", |a, b| cmpeq_lanes(a, b, 64))
    }
    pub(crate) fn execute_vpcmpgtb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPCMPGTB", |a, b| cmpgt_lanes(a, b, 8))
    }
    pub(crate) fn execute_vpcmpgtw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPCMPGTW", |a, b| cmpgt_lanes(a, b, 16))
    }
    pub(crate) fn execute_vpcmpgtd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPCMPGTD", |a, b| cmpgt_lanes(a, b, 32))
    }
    pub(crate) fn execute_vpcmpgtq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPCMPGTQ", |a, b| cmpgt_lanes(a, b, 64))
    }

    // -- Shift by a scalar count -----------------------------------------------

    /// The scalar shift count for a VEX packed shift's operand 2: an imm8, or
    /// the low 64 bits of an XMM register — never a full YMM, even at
    /// VEX.256: the SDM's register-count encoding is always
    /// `.../m128`/`xmm3`, e.g. `VPSLLW ymm1, ymm2, xmm3/m128`, so both 128-bit
    /// halves shift by the *same* count taken from an XMM-width source. Same
    /// "whole count" rule as `packed_misc.rs`'s `packed_shift_count` (see its
    /// doc comment), reimplemented here rather than shared because that one
    /// reads operand 1 of a 2-operand SSE instruction and this one reads
    /// operand 2 of a 3-operand VEX one.
    fn read_vex_shift_count(&mut self, inst: &Instruction, mnemonic: &str) -> Result<u64> {
        match inst.op_kind(2) {
            OpKind::Immediate8 => Ok(inst.immediate8() as u64),
            OpKind::Register => {
                let reg = self.convert_register(inst.op_register(2))?;
                Ok(self.engine.cpu.try_read_xmm(reg)? as u64)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 2)?;
                Ok(self.read_memory_128(addr)? as u64)
            }
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {mnemonic} count operand type: {kind:?}"
            ))),
        }
    }

    /// Read one full-width vector source operand — register **or memory** — at
    /// `operand_idx`, in the width `is_256bit` names. At 128 bits the high half
    /// of the returned pair is zero and callers must ignore it.
    ///
    /// This exists because the source slot of a shift-by-immediate is not
    /// always a register. The legacy and VEX encodings of `VPSRLW xmm, xmm,
    /// imm8` put their *destination* in `r/m` and the source in `vvvv`, so a
    /// memory source is unencodable and reading it with `op_register` is
    /// harmless. The **EVEX** encodings move the destination to `vvvv` and
    /// spell the source `xmm2/m128` — twenty encodings across xmm and ymm — and
    /// for those `inst.op_register(1)` is `Register::None`, which
    /// `convert_register` refuses. That refusal was every EVEX shift-by-imm8
    /// with a memory source returning `UnsupportedInstruction`, recorded as
    /// forty `Runs -> Refuses` lines in `tests/isa_surface.rs`'s SHAPE section
    /// before it was fixed here.
    fn read_vector_source(
        &mut self,
        inst: &Instruction,
        operand_idx: u32,
        mnemonic: &str,
        is_256bit: bool,
    ) -> Result<[u128; 2]> {
        match inst.op_kind(operand_idx) {
            OpKind::Register => {
                let reg = self.convert_register(inst.op_register(operand_idx))?;
                if is_256bit {
                    self.engine.cpu.try_read_ymm(reg)
                } else {
                    Ok([self.engine.cpu.try_read_xmm(reg)?, 0])
                }
            }
            OpKind::Memory => {
                if is_256bit {
                    self.read_ymm_memory(inst, operand_idx)
                } else {
                    let addr = self.calculate_memory_address(inst, operand_idx)?;
                    Ok([self.read_memory_128(addr)?, 0])
                }
            }
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {mnemonic} source operand type: {kind:?}"
            ))),
        }
    }

    /// The VEX plumbing for a scalar-count packed shift: `dst = op0`,
    /// `src1 = op1/m128/m256`, and a *scalar* count at `op2` (imm8 or xmm/m128)
    /// rather than [`execute_vex_binop`]'s full-width `src2` — the same count
    /// applies to both 128-bit halves at VEX.256, per
    /// [`read_vex_shift_count`]'s doc comment. The source is read through
    /// [`read_vector_source`](Self::read_vector_source) because the EVEX
    /// shift-by-immediate encodings allow it to be memory.
    fn execute_vex_shift(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        op: impl Fn(u128, u64) -> u128,
    ) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 3 operands"
            )));
        }

        let is_256bit = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1 = self.read_vector_source(inst, 1, mnemonic, is_256bit)?;
        let count = self.read_vex_shift_count(inst, mnemonic)?;

        if is_256bit {
            let result = [op(src1[0], count), op(src1[1], count)];
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            let result = op(src1[0], count);
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vpsllw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_shift(inst, "VPSLLW", logical_shift::<16, true>)
    }
    pub(crate) fn execute_vpslld(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_shift(inst, "VPSLLD", logical_shift::<32, true>)
    }
    pub(crate) fn execute_vpsllq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_shift(inst, "VPSLLQ", logical_shift::<64, true>)
    }
    pub(crate) fn execute_vpsrlw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_shift(inst, "VPSRLW", logical_shift::<16, false>)
    }
    pub(crate) fn execute_vpsrld(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_shift(inst, "VPSRLD", logical_shift::<32, false>)
    }
    pub(crate) fn execute_vpsrlq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_shift(inst, "VPSRLQ", logical_shift::<64, false>)
    }
    pub(crate) fn execute_vpsraw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_shift(inst, "VPSRAW", arithmetic_shift_right::<16>)
    }
    pub(crate) fn execute_vpsrad(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_shift(inst, "VPSRAD", arithmetic_shift_right::<32>)
    }

    // -- Byte shift of each 128-bit lane, by imm8 bytes ------------------------

    /// The VEX plumbing for VPSLLDQ/VPSRLDQ: `dst = op0`, `src = op1/m128/m256`
    /// (see [`read_vector_source`](Self::read_vector_source) for why the source
    /// can be memory), a byte count at imm8 `op2`.
    ///
    /// Unlike the scalar element shifts above, this one
    /// is not a per-element operation at all — it shifts the entire 128-bit
    /// lane by whole bytes, zero-filling — and at VEX.256 that shift is
    /// applied to *each* 128-bit half independently (never sliding a byte
    /// across the lane boundary), matching this file's module-level note that
    /// no AVX2 packed-integer instruction here crosses that boundary. A count
    /// of 16 or more zeroes the lane outright, same saturation as the SSE
    /// `execute_psrldq`.
    fn execute_vex_byte_shift(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        left: bool,
    ) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 3 operands"
            )));
        }

        let is_256bit = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        // The count is validated before the source is read so that an operand
        // form this handler refuses is refused without a memory access — and so
        // without firing a read hook — first.
        let shift_bytes = match inst.op_kind(2) {
            OpKind::Immediate8 => inst.immediate8() as u32,
            kind => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported {mnemonic} count operand type: {kind:?}"
                )));
            }
        };
        let src1 = self.read_vector_source(inst, 1, mnemonic, is_256bit)?;

        let op = |half: u128| -> u128 {
            if shift_bytes >= 16 {
                0
            } else if left {
                half << (shift_bytes * 8)
            } else {
                half >> (shift_bytes * 8)
            }
        };

        if is_256bit {
            let result = [op(src1[0]), op(src1[1])];
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            self.engine.cpu.try_write_xmm(dst_reg, op(src1[0]))?;
        }

        Ok(())
    }

    pub(crate) fn execute_vpslldq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_byte_shift(inst, "VPSLLDQ", true)
    }
    pub(crate) fn execute_vpsrldq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_byte_shift(inst, "VPSRLDQ", false)
    }

    // -- Variable per-element shift (AVX2) --------------------------------------

    pub(crate) fn execute_vpsllvd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSLLVD", varshift_left_d)
    }
    pub(crate) fn execute_vpsllvq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSLLVQ", varshift_left_q)
    }
    pub(crate) fn execute_vpsrlvd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSRLVD", varshift_right_d)
    }
    pub(crate) fn execute_vpsrlvq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSRLVQ", varshift_right_q)
    }
    pub(crate) fn execute_vpsravd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSRAVD", varshift_arith_right_d)
    }

    // -- Shuffle / permute within each 128-bit lane --------------------------

    pub(crate) fn execute_vpshufb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPSHUFB", shuffle_bytes)
    }
    pub(crate) fn execute_vpermilps(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_kind(2) == OpKind::Immediate8 {
            self.execute_vex_unop_imm(inst, "VPERMILPS", shuffle_dwords)
        } else {
            self.execute_vex_binop(inst, "VPERMILPS", permute_indexed_half::<32>)
        }
    }

    pub(crate) fn execute_vpermilpd(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_kind(2) == OpKind::Immediate8 {
            self.execute_vex_unop_imm_by_half(inst, "VPERMILPD", |src, imm, half| {
                let bits = imm >> (2 * half);
                let lo = (src >> (64 * (bits & 1))) as u64;
                let hi = (src >> (64 * ((bits >> 1) & 1))) as u64;
                u128::from(lo) | (u128::from(hi) << 64)
            })
        } else {
            self.execute_vex_binop(inst, "VPERMILPD", permute_indexed_half::<64>)
        }
    }

    pub(crate) fn execute_vpshufd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop_imm(inst, "VPSHUFD", shuffle_dwords)
    }
    pub(crate) fn execute_vpshufhw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop_imm(inst, "VPSHUFHW", shuffle_words_high)
    }
    pub(crate) fn execute_vpshuflw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop_imm(inst, "VPSHUFLW", shuffle_words_low)
    }

    // -- Unpack/interleave ----------------------------------------------------

    pub(crate) fn execute_vpunpcklbw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPUNPCKLBW", |a, b| unpack_lo(a, b, 8))
    }
    pub(crate) fn execute_vpunpckhbw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPUNPCKHBW", |a, b| unpack_hi(a, b, 8))
    }
    pub(crate) fn execute_vpunpcklwd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPUNPCKLWD", |a, b| unpack_lo(a, b, 16))
    }
    pub(crate) fn execute_vpunpckhwd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPUNPCKHWD", |a, b| unpack_hi(a, b, 16))
    }
    pub(crate) fn execute_vpunpckldq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPUNPCKLDQ", |a, b| unpack_lo(a, b, 32))
    }
    pub(crate) fn execute_vpunpckhdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPUNPCKHDQ", |a, b| unpack_hi(a, b, 32))
    }
    pub(crate) fn execute_vpunpcklqdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPUNPCKLQDQ", |a, b| unpack_lo(a, b, 64))
    }
    pub(crate) fn execute_vpunpckhqdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPUNPCKHQDQ", |a, b| unpack_hi(a, b, 64))
    }

    // -- Pack with saturation ---------------------------------------------------

    pub(crate) fn execute_vpacksswb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPACKSSWB", |a, b| pack_saturate(a, b, 16, true))
    }
    pub(crate) fn execute_vpackssdw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPACKSSDW", |a, b| pack_saturate(a, b, 32, true))
    }
    pub(crate) fn execute_vpackuswb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPACKUSWB", |a, b| pack_saturate(a, b, 16, false))
    }
    pub(crate) fn execute_vpackusdw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPACKUSDW", |a, b| pack_saturate(a, b, 32, false))
    }

    // -- Horizontal add/subtract, and the multiply-adds --------------------------
    //
    // The horizontals pair each lane with its *neighbour inside one operand*
    // rather than with the lane opposite it, and at 256 bits **that pairing does
    // not cross the 128-bit lane boundary**: `VPHADDW ymm0, ymm1, ymm2` gives
    // `[y1.lo pairs, y2.lo pairs, y1.hi pairs, y2.hi pairs]`, not the eight
    // low-half sums followed by the eight high-half ones. That is the classic
    // AVX2 horizontal surprise, and it is exactly what `execute_vex_binop`'s
    // per-half application produces — so these are one line each, and the fact
    // that they are is the statement. `packed_horizontal` carries the pairing,
    // direction and saturation rules, measured against the hardware for the SSE
    // forms in wave 3C.4 and reused here rather than re-derived.

    pub(crate) fn execute_vphaddw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPHADDW", |a, b| {
            packed_horizontal(a, b, 16, true, false)
        })
    }
    pub(crate) fn execute_vphaddd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPHADDD", |a, b| {
            packed_horizontal(a, b, 32, true, false)
        })
    }
    /// Only the *word* forms saturate; the dword forms have no saturating
    /// sibling at all, which is why `packed_horizontal`'s `saturate` is only
    /// ever true at 16-bit lanes.
    pub(crate) fn execute_vphaddsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPHADDSW", |a, b| {
            packed_horizontal(a, b, 16, true, true)
        })
    }
    pub(crate) fn execute_vphsubw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPHSUBW", |a, b| {
            packed_horizontal(a, b, 16, false, false)
        })
    }
    pub(crate) fn execute_vphsubd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPHSUBD", |a, b| {
            packed_horizontal(a, b, 32, false, false)
        })
    }
    pub(crate) fn execute_vphsubsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPHSUBSW", |a, b| {
            packed_horizontal(a, b, 16, false, true)
        })
    }

    pub(crate) fn execute_vpmaddwd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMADDWD", packed_madd_wd)
    }
    /// VPMADDUBSW takes its *unsigned* bytes from source 1 and its signed ones
    /// from source 2 — which under VEX is op1 and op2 respectively, not the
    /// destination and its operand.
    pub(crate) fn execute_vpmaddubsw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VPMADDUBSW", packed_madd_ubsw)
    }

    // -- Align / blend ----------------------------------------------------------

    // VPALIGNR and VPBLENDW repeat the whole imm8 in each 128-bit lane, so they
    // ignore the lane index; VPBLENDD and VMPSADBW below are the two that do not.
    pub(crate) fn execute_vpalignr(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop_imm(inst, "VPALIGNR", |a, b, imm8, _lane| {
            align_lanes(a, b, imm8)
        })
    }
    pub(crate) fn execute_vpblendw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop_imm(inst, "VPBLENDW", |a, b, imm8, _lane| {
            blend_words(a, b, imm8)
        })
    }

    /// VPBLENDD: its imm8 is **not** applied identically to both 128-bit
    /// halves at VEX.256 — the SDM defines it as a single `FOR j = 0 to 7`
    /// loop over the whole destination, so bits `[3:0]` select the low half's
    /// four dwords and bits `[7:4]` select the high half's. That is what the
    /// lane index [`execute_vex_binop_imm`] hands the closure exists for.
    pub(crate) fn execute_vpblendd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop_imm(inst, "VPBLENDD", |a, b, imm8, lane| {
            blend_dwords(a, b, (imm8 >> (4 * lane)) & 0x0F)
        })
    }

    /// VMPSADBW: the same split, three bits per lane instead of four —
    /// `imm8[2:0]` selects the low lane's blocks and `imm8[5:3]` the high
    /// lane's. See [`mpsadbw_lane`], which takes the already-shifted selector
    /// so that the shift is written here, once, rather than inside the math.
    pub(crate) fn execute_vmpsadbw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop_imm(inst, "VMPSADBW", |a, b, imm8, lane| {
            mpsadbw_lane(a, b, imm8 >> (3 * lane))
        })
    }

    // -- Cross-lane permutes (256-bit only) ----------------------------------

    /// Read a full 256-bit source: a YMM register or an m256 operand. Used by
    /// the cross-lane handlers, which — unlike the per-half family — need the
    /// whole `[u128; 2]` at once.
    pub(super) fn read_ymm_source(
        &mut self,
        inst: &Instruction,
        operand_idx: u32,
        mnemonic: &str,
    ) -> Result<[u128; 2]> {
        match inst.op_kind(operand_idx) {
            OpKind::Register => {
                let reg = self.convert_register(inst.op_register(operand_idx))?;
                self.engine.cpu.try_read_ymm(reg)
            }
            OpKind::Memory => self.read_ymm_memory(inst, operand_idx),
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {mnemonic} source operand type: {kind:?}"
            ))),
        }
    }

    /// VPERMD / VPERMPS (ymm1, ymm2, ymm3/m256): indices in src1 (op1), data in
    /// src2 (op2/m256). 256-bit only. See [`permute_dwords`].
    pub(crate) fn execute_vpermd(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPERMD requires exactly 3 operands".to_string(),
            ));
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let idx_reg = self.convert_register(inst.op_register(1))?;
        let idx = self.engine.cpu.try_read_ymm(idx_reg)?;
        let data = self.read_ymm_source(inst, 2, "VPERMD")?;
        self.engine
            .cpu
            .try_write_ymm(dst_reg, permute_dwords(&idx, &data))
    }

    /// VPERMQ / VPERMPD, both of their control forms. 256-bit only.
    ///
    /// * `(ymm1, ymm2/m256, imm8)` — AVX2's form: permute the four source qwords
    ///   by `imm8`. See [`permute_qwords`].
    /// * `(ymm1, ymm2, ymm3/m256)` — AVX-512VL's form: the *indices* are a
    ///   register (operand 1) and the *data* is operand 2, exactly as in
    ///   `VPERMD`. See [`permute_qwords_variable`].
    ///
    /// Both are three operands and both are one mnemonic, so the discriminator
    /// has to be the third operand's kind — an immediate or not. Reading it off
    /// `op_count` alone is what the first version did, and it silently gave the
    /// variable form `imm8 = 0` (splatting source qword 0 four times) while
    /// reading the index vector as the data.
    pub(crate) fn execute_vpermq(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPERMQ requires exactly 3 operands".to_string(),
            ));
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        if inst.op_kind(2) == OpKind::Immediate8 {
            let src = self.read_ymm_source(inst, 1, "VPERMQ")?;
            let imm8 = inst.immediate8();
            return self
                .engine
                .cpu
                .try_write_ymm(dst_reg, permute_qwords(&src, imm8));
        }
        let idx_reg = self.convert_register(inst.op_register(1))?;
        let idx = self.engine.cpu.try_read_ymm(idx_reg)?;
        let data = self.read_ymm_source(inst, 2, "VPERMQ")?;
        self.engine
            .cpu
            .try_write_ymm(dst_reg, permute_qwords_variable(&idx, &data))
    }

    /// VPERM2I128 (ymm1, ymm2, ymm3/m256, imm8): assemble the two output lanes
    /// from the four input 128-bit lanes per `imm8`. 256-bit only. See
    /// [`perm2i128`].
    pub(crate) fn execute_vperm2i128(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_count() != 4 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPERM2I128 requires exactly 4 operands".to_string(),
            ));
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;
        let src1 = self.engine.cpu.try_read_ymm(src1_reg)?;
        let src2 = self.read_ymm_source(inst, 2, "VPERM2I128")?;
        let imm8 = inst.immediate8();
        self.engine
            .cpu
            .try_write_ymm(dst_reg, perm2i128(&src1, &src2, imm8))
    }

    // -- Insert / extract 128-bit lane ---------------------------------------

    /// Read a 128-bit operand: an XMM register or an m128 operand.
    pub(super) fn read_xmm_source(
        &mut self,
        inst: &Instruction,
        operand_idx: u32,
        mnemonic: &str,
    ) -> Result<u128> {
        match inst.op_kind(operand_idx) {
            OpKind::Register => {
                let reg = self.convert_register(inst.op_register(operand_idx))?;
                self.engine.cpu.try_read_xmm(reg)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, operand_idx)?;
                self.read_memory_128(addr)
            }
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported {mnemonic} source operand type: {kind:?}"
            ))),
        }
    }

    /// VINSERTI128 (ymm1, ymm2, xmm3/m128, imm8): dst = src1 (op1); then dst's
    /// 128-bit lane `imm8 & 1` is replaced by src2 (op2, xmm/m128). The integer
    /// twin of VINSERTF128.
    pub(crate) fn execute_vinserti128(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_count() != 4 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VINSERTI128 requires exactly 4 operands".to_string(),
            ));
        }
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;
        let mut result = self.engine.cpu.try_read_ymm(src1_reg)?;
        let insert = self.read_xmm_source(inst, 2, "VINSERTI128")?;
        result[(inst.immediate8() & 1) as usize] = insert;
        self.engine.cpu.try_write_ymm(dst_reg, result)
    }

    /// VEXTRACTI128 (xmm1/m128, ymm2, imm8): the 128-bit lane `imm8 & 1` of src
    /// (op1) goes to the destination — an XMM register (VEX-zeroing its upper
    /// half via `try_write_xmm`) or an m128 memory location.
    pub(crate) fn execute_vextracti128(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VEXTRACTI128 requires exactly 3 operands".to_string(),
            ));
        }
        let src_reg = self.convert_register(inst.op_register(1))?;
        let src = self.engine.cpu.try_read_ymm(src_reg)?;
        let lane = src[(inst.immediate8() & 1) as usize];
        match inst.op_kind(0) {
            OpKind::Register => {
                let dst_reg = self.convert_register(inst.op_register(0))?;
                self.engine.cpu.try_write_xmm(dst_reg, lane)
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_128(addr, lane)
            }
            kind => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported VEXTRACTI128 destination operand type: {kind:?}"
            ))),
        }
    }

    // -- Broadcasts ----------------------------------------------------------

    /// The shared broadcast plumbing: read the low `elem_bits`-wide element of
    /// the source (op1: an XMM register's low element, or an `m{elem_bits}`
    /// memory element), replicate it across each 128-bit lane, and write it to
    /// the destination — both lanes at YMM width, one (VEX-zeroing the upper
    /// half) at XMM width. `elem_bits == 128` is VBROADCASTI128, whose source is
    /// an m128 and whose destination is always a YMM.
    fn execute_vbroadcast(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        elem_bits: u32,
    ) -> Result<()> {
        if inst.op_count() != 2 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 2 operands"
            )));
        }

        let value = match inst.op_kind(1) {
            OpKind::Register => {
                let reg = self.convert_register(inst.op_register(1))?;
                if reg.is_xmm() {
                    self.engine.cpu.try_read_xmm(reg)?
                } else {
                    // `VPBROADCASTB/W/D/Q xmm1{k1}{z}, reg` — AVX-512's
                    // general-purpose-register source, which has no VEX
                    // encoding at all: VEX VPBROADCASTB takes `xmm/m8`. The
                    // handler read every register source as an XMM and so
                    // refused these eight encodings with
                    // `InvalidRegister("ECX is not in the XMM register file")`
                    // — a dispatch that reached a handler and produced an
                    // error, which is why `isa_surface.expected` still called
                    // it `Executes` and why only a differential case could see
                    // it. Found by `differential/evex_forms.rs`.
                    //
                    // `splat_lane` narrows to `elem_bits`, so the low 8, 16, 32
                    // or 64 bits of the register are what gets replicated, as
                    // the SDM specifies.
                    self.engine.cpu.try_read_reg(reg)? as u128
                }
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 1)?;
                match elem_bits {
                    8 => {
                        let mut buf = [0u8; 1];
                        self.mem_read_with_hooks(addr, &mut buf)?;
                        buf[0] as u128
                    }
                    16 => {
                        let mut buf = [0u8; 2];
                        self.mem_read_with_hooks(addr, &mut buf)?;
                        u16::from_le_bytes(buf) as u128
                    }
                    32 => self.read_memory_32(addr)? as u128,
                    64 => self.read_memory_64(addr)? as u128,
                    _ => self.read_memory_128(addr)?,
                }
            }
            kind => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported {mnemonic} source operand type: {kind:?}"
                )));
            }
        };

        let lane = splat_lane(value, elem_bits);
        if inst.op_register(0).is_ymm() {
            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, [lane, lane])
        } else {
            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, lane)
        }
    }

    pub(crate) fn execute_vpbroadcastb(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vbroadcast(inst, "VPBROADCASTB", 8)
    }
    pub(crate) fn execute_vpbroadcastw(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vbroadcast(inst, "VPBROADCASTW", 16)
    }
    pub(crate) fn execute_vpbroadcastd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vbroadcast(inst, "VPBROADCASTD", 32)
    }
    pub(crate) fn execute_vpbroadcastq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vbroadcast(inst, "VPBROADCASTQ", 64)
    }
    pub(crate) fn execute_vbroadcastss(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vbroadcast(inst, "VBROADCASTSS", 32)
    }
    pub(crate) fn execute_vbroadcastsd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vbroadcast(inst, "VBROADCASTSD", 64)
    }
    pub(crate) fn execute_vbroadcasti128(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vbroadcast(inst, "VBROADCASTI128", 128)
    }

    /// `VBROADCASTF128 ymm1, m128` (AVX) — the float-domain spelling of
    /// `VBROADCASTI128` (AVX2), and bit for bit the same operation: the
    /// 128-bit memory operand fills both lanes. They differ by the
    /// float/integer domain tag that decides a bypass-forwarding penalty on
    /// real silicon, which is a timing property of a pipeline this emulator
    /// does not simulate.
    pub(crate) fn execute_vbroadcastf128(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vbroadcast(inst, "VBROADCASTF128", 128)
    }

    // -- Variable byte blend -------------------------------------------------

    /// VPBLENDVB (dst=op0, src1=op1, src2=op2/m, mask=op3): per byte, the mask
    /// byte's high bit selects src2, else src1. 128-bit and 256-bit. The mask
    /// is an EXPLICIT 4th operand (a register via the VEX is4 field), NOT the
    /// implicit XMM0 of the SSE PBLENDVB. See [`blend_bytes`].
    pub(crate) fn execute_vpblendvb(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_count() != 4 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VPBLENDVB requires exactly 4 operands".to_string(),
            ));
        }

        let is_256bit = inst.op_register(0).is_ymm();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src1_reg = self.convert_register(inst.op_register(1))?;
        let mask_reg = self.convert_register(inst.op_register(3))?;

        if is_256bit {
            let src1 = self.engine.cpu.try_read_ymm(src1_reg)?;
            let src2 = self.read_ymm_source(inst, 2, "VPBLENDVB")?;
            let mask = self.engine.cpu.try_read_ymm(mask_reg)?;
            let result = [
                blend_bytes(src1[0], src2[0], mask[0]),
                blend_bytes(src1[1], src2[1], mask[1]),
            ];
            self.engine.cpu.try_write_ymm(dst_reg, result)
        } else {
            let src1 = self.engine.cpu.try_read_xmm(src1_reg)?;
            let src2 = self.read_xmm_source(inst, 2, "VPBLENDVB")?;
            let mask = self.engine.cpu.try_read_xmm(mask_reg)?;
            self.engine
                .cpu
                .try_write_xmm(dst_reg, blend_bytes(src1, src2, mask))
        }
    }

    // -- Masked load/store & gather (VSIB) -----------------------------------

    /// Read a whole vector register (XMM or YMM) into a flat little-endian byte
    /// buffer. The low 128 bits occupy `[0..16]`, the high 128 (YMM only) live
    /// in `[16..32]`; an XMM read leaves `[16..32]` zero. Used by the masked
    /// load/store and gather handlers, which walk their operands element by
    /// element rather than as a `u128`/`[u128; 2]` and so want raw bytes.
    fn read_vec_bytes(&mut self, reg: Register, is_ymm: bool) -> Result<[u8; 32]> {
        let mut bytes = [0u8; 32];
        if is_ymm {
            let v = self.engine.cpu.try_read_ymm(reg)?;
            bytes[0..16].copy_from_slice(&v[0].to_le_bytes());
            bytes[16..32].copy_from_slice(&v[1].to_le_bytes());
        } else {
            let v = self.engine.cpu.try_read_xmm(reg)?;
            bytes[0..16].copy_from_slice(&v.to_le_bytes());
        }
        Ok(bytes)
    }

    /// Write a flat little-endian byte buffer back to a vector register. A YMM
    /// write stores all 256 bits; an XMM write stores the low 128 and — via
    /// `try_write_xmm` — architecturally zeroes YMM bits 255:128, which is
    /// exactly the zero-extension the gather forms whose destination is an XMM
    /// (e.g. VPGATHERQD's) require.
    fn write_vec_bytes(&mut self, reg: Register, is_ymm: bool, bytes: [u8; 32]) -> Result<()> {
        let lo = u128::from_le_bytes(bytes[0..16].try_into().unwrap());
        if is_ymm {
            let hi = u128::from_le_bytes(bytes[16..32].try_into().unwrap());
            self.engine.cpu.try_write_ymm(reg, [lo, hi])
        } else {
            self.engine.cpu.try_write_xmm(reg, lo)
        }
    }

    /// VMASKMOV{PS,PD} / VPMASKMOV{D,Q}: a masked move between a vector
    /// register and memory whose per-element MASK is a vector operand — each
    /// element's HIGH bit gates whether that element participates. Both the
    /// integer (VPMASKMOV) and float (VMASKMOV) forms are bit-identical, so
    /// they share this; `elem_bits` is 32 (D / PS) or 64 (Q / PD).
    ///
    /// The load and store directions are the *same* mnemonic, distinguished by
    /// whether operand 0 is memory:
    ///   * Load  `VMASKMOV dst, mask, m`: dst=op0 (reg), mask=op1, mem=op2. A
    ///     masked-in element is loaded from memory; a masked-out element's
    ///     destination lane is set to 0.
    ///   * Store `VMASKMOV m, mask, src`: mem=op0, mask=op1, src=op2 (reg). A
    ///     masked-in element is written to memory; a masked-out element leaves
    ///     memory unchanged.
    ///
    /// Fault safety: only masked-in elements touch memory, each at its own
    /// offset wrapped to the address size before the segment base is added. A
    /// masked-out element is never read, written or checked, so it never
    /// faults even if its address is unmapped (the SDM's guarantee, and what
    /// the host does in `masked_stores_at_a_guard_page`), and a masked store
    /// leaves the surrounding bytes exactly as they were.
    ///
    /// A store is one store: if any selected element faults, none is written,
    /// and the fault names the first refused byte of the first selected
    /// element that has one. That oracle row set measured both on this host.
    fn execute_vmaskmov(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        elem_bits: u32,
    ) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 3 operands"
            )));
        }
        let elem_bytes = (elem_bits / 8) as usize;
        let is_store = inst.op_kind(0) == OpKind::Memory;

        if is_store {
            let mask_reg = self.convert_register(inst.op_register(1))?;
            let src_reg = self.convert_register(inst.op_register(2))?;
            let is_ymm = inst.op_register(2).is_ymm();
            let num_elem = if is_ymm { 256 } else { 128 } / elem_bits as usize;

            let mask_bytes = self.read_vec_bytes(mask_reg, is_ymm)?;
            let src_bytes = self.read_vec_bytes(src_reg, is_ymm)?;
            let base = self.element_operand(inst, 0)?;

            // One store, not one per element: see `masked_store`.
            let pieces: Vec<(u64, &[u8])> = (0..num_elem)
                .map(|i| i * elem_bytes)
                .filter(|&off| mask_bytes[off + elem_bytes - 1] & 0x80 != 0)
                .map(|off| (base.at(off), &src_bytes[off..off + elem_bytes]))
                .collect();
            let checked: Vec<(u64, usize)> =
                pieces.iter().map(|&(at, _)| (at, elem_bytes)).collect();
            self.masked_store(&pieces, &checked)
        } else {
            let dst_reg = self.convert_register(inst.op_register(0))?;
            let mask_reg = self.convert_register(inst.op_register(1))?;
            let is_ymm = inst.op_register(0).is_ymm();
            let num_elem = if is_ymm { 256 } else { 128 } / elem_bits as usize;

            let mask_bytes = self.read_vec_bytes(mask_reg, is_ymm)?;
            let base = self.element_operand(inst, 2)?;

            let mut dst_bytes = [0u8; 32];
            for i in 0..num_elem {
                let off = i * elem_bytes;
                if mask_bytes[off + elem_bytes - 1] & 0x80 != 0 {
                    let value = self.read_memory_sized(base.at(off), elem_bytes)?;
                    let vb = value.to_le_bytes();
                    dst_bytes[off..off + elem_bytes].copy_from_slice(&vb[..elem_bytes]);
                }
                // Masked-out load element stays 0 (dst_bytes' initial value).
            }
            self.write_vec_bytes(dst_reg, is_ymm, dst_bytes)
        }
    }

    pub(crate) fn execute_vpmaskmovd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vmaskmov(inst, "VPMASKMOVD", 32)
    }
    pub(crate) fn execute_vpmaskmovq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vmaskmov(inst, "VPMASKMOVQ", 64)
    }
    pub(crate) fn execute_vmaskmovps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vmaskmov(inst, "VMASKMOVPS", 32)
    }
    pub(crate) fn execute_vmaskmovpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vmaskmov(inst, "VMASKMOVPD", 64)
    }

    // Partial VEX.128 progress updates the low destination only. The
    // normal write, including upper-half zeroing, happens on completion.
    fn write_gather_partial_destination(
        &mut self,
        reg: Register,
        is_ymm: bool,
        bytes: [u8; 32],
    ) -> Result<()> {
        if is_ymm {
            self.write_vec_bytes(reg, true, bytes)
        } else {
            let lo = u128::from_le_bytes(bytes[..16].try_into().unwrap());
            self.engine.cpu.try_write_xmm_legacy(reg, lo)
        }
    }

    /// VPGATHER{DD,QD,DQ,QQ} / VGATHER{DPS,QPS,DPD,QPD}: gather from a VSIB
    /// memory operand — `base + sign_extend(vector_index[i]) * scale + disp` —
    /// under a per-element vector MASK. Integer and float forms are
    /// bit-identical, so they share this; `idx_bits` is the index-element size
    /// (32 for D…, 64 for Q…) and `elem_bits` the destination-element size (32
    /// for …D/…PS, 64 for …Q/…PD).
    ///
    /// Operands: `VPGATHER dst, vm, mask` — dst=op0, the VSIB memory=op1,
    /// mask=op2. iced hands the VSIB parts back as `memory_base()` (a GPR or
    /// None), `memory_index()` (the *vector* index register, XMM or YMM),
    /// `memory_index_scale()` (1/2/4/8) and `memory_displacement64()`.
    ///
    /// Element count: the destination and mask share a width; the number of
    /// active elements is `min(dst_bits/elem_bits, idx_bits/idx_bits)` — the
    /// smaller of what the destination can hold and what the index vector can
    /// supply. This is what makes the mixed-size DQ/QD forms use only the low
    /// half of the wider operand (e.g. VPGATHERQD-128 gathers 2, VPGATHERDQ-256
    /// gathers 4). Destination elements at or above that count are zeroed
    /// (e.g. VPGATHERQD-128's upper 64 bits).
    ///
    /// Per element `i` in `0..n`: if `mask[i]`'s high bit is set, load the
    /// element from its computed address into `dst[i]`; otherwise leave `dst[i]`
    /// unchanged. Only masked-in elements are read, so a masked-out element
    /// never faults. On completion the ENTIRE mask register is set to 0 (per
    /// the SDM), regardless of which elements were gathered.
    fn execute_vgather(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        idx_bits: u32,
        elem_bits: u32,
    ) -> Result<()> {
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} requires exactly 3 operands"
            )));
        }
        if inst.op_kind(1) != OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} operand 1 must be a VSIB memory operand"
            )));
        }

        let dst_iced = inst.op_register(0);
        let mask_iced = inst.op_register(2);
        let idx_iced = inst.memory_index();
        if idx_iced == IcedRegister::None {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic} has no VSIB vector index register"
            )));
        }

        let dst_reg = self.convert_register(dst_iced)?;
        let mask_reg = self.convert_register(mask_iced)?;
        let idx_reg = self.convert_register(idx_iced)?;

        let dst_is_ymm = dst_iced.is_ymm();
        // The mask register is always the same width as the destination.
        let idx_is_ymm = idx_iced.is_ymm();
        let dst_bits = if dst_is_ymm { 256 } else { 128 };
        let vidx_bits = if idx_is_ymm { 256 } else { 128 };

        let elem_bytes = (elem_bits / 8) as usize;
        let idx_bytes = (idx_bits / 8) as usize;
        let dst_elems = (dst_bits / elem_bits) as usize;
        let idx_elems = (vidx_bits / idx_bits) as usize;
        let n = dst_elems.min(idx_elems);

        let mut dst_bytes = self.read_vec_bytes(dst_reg, dst_is_ymm)?;
        let mut mask_bytes = self.read_vec_bytes(mask_reg, dst_is_ymm)?;
        let index_bytes = self.read_vec_bytes(idx_reg, idx_is_ymm)?;

        // base + disp: the non-index part of the VSIB address. The vector index
        // is applied per element below, so it is deliberately excluded here.
        let mut base_disp = inst.memory_displacement64();
        let base = inst.memory_base();
        if base != IcedRegister::None && base != IcedRegister::RIP {
            let base_reg = self.convert_register(base)?;
            base_disp = base_disp.wrapping_add(self.engine.cpu.try_read_reg(base_reg)?);
        }
        let scale = inst.memory_index_scale() as i64;
        // The same address-size attribute the scalar path wraps at, from the
        // same function: a VSIB operand's *base* is a GPR whose class carries
        // the address size exactly as it does anywhere else, and the vector
        // index carries none. This used to be a local copy that read
        // `inst.code_size()`, with a doc comment saying it "mirrors
        // `effective_address`" — which it did, including the defect 4B.2 closed.
        let addr_bits = crate::engine::address_size_bits(inst, self.engine.mode);
        let seg_base = if inst.has_segment_prefix() {
            self.get_segment_base(inst.segment_prefix())?
        } else {
            0
        };

        // The SDM sign-extends each active mask sign bit. The unused
        // destination and mask tail may be cleared even on a fault.
        for lane in mask_bytes[..n * elem_bytes].chunks_exact_mut(elem_bytes) {
            let active = lane[elem_bytes - 1] & 0x80 != 0;
            lane.fill(if active { 0xff } else { 0 });
        }
        mask_bytes[n * elem_bytes..].fill(0);
        dst_bytes[n * elem_bytes..].fill(0);
        self.write_vec_bytes(mask_reg, dst_is_ymm, mask_bytes)?;
        self.write_gather_partial_destination(dst_reg, dst_is_ymm, dst_bytes)?;

        // Low-to-high reads meet the architectural ordering requirement.
        // Publish each completed element before the next read can fault
        // or call a repair hook. This is progress, not retirement of an
        // instruction or a new host-resource checkpoint.
        for i in 0..n {
            let moff = i * elem_bytes;
            // The mask element's high bit is the top bit of its last byte.
            let masked_in = mask_bytes[moff + elem_bytes - 1] & 0x80 != 0;
            if masked_in {
                let ioff = i * idx_bytes;
                let index_val: i64 = if idx_bits == 32 {
                    i32::from_le_bytes(index_bytes[ioff..ioff + 4].try_into().unwrap()) as i64
                } else {
                    i64::from_le_bytes(index_bytes[ioff..ioff + 8].try_into().unwrap())
                };
                let mut addr = base_disp.wrapping_add(index_val.wrapping_mul(scale) as u64);
                if addr_bits < 64 {
                    addr &= (1u64 << addr_bits) - 1;
                }
                addr = addr.wrapping_add(seg_base);

                let value = match self.read_memory_sized(addr, elem_bytes) {
                    Ok(value) => value,
                    Err(error) => {
                        // Restore the default continuation to this
                        // instruction; a data hook's redirect still wins.
                        if self.engine.cpu.rip == self.next_ip(inst.ip(), inst.len()) {
                            self.engine.cpu.rip = inst.ip();
                        }
                        return Err(error);
                    }
                };
                let vb = value.to_le_bytes();
                dst_bytes[moff..moff + elem_bytes].copy_from_slice(&vb[..elem_bytes]);
                mask_bytes[moff..moff + elem_bytes].fill(0);
                self.write_gather_partial_destination(dst_reg, dst_is_ymm, dst_bytes)?;
                self.write_vec_bytes(mask_reg, dst_is_ymm, mask_bytes)?;
            }
            // A masked-out element leaves dst[i] unchanged.
        }
        // Each active lane cleared its mask; inactive bits and the tail
        // were cleared at entry. Complete the VEX destination write now;
        // the scalar execution path retires once.
        self.write_vec_bytes(dst_reg, dst_is_ymm, dst_bytes)
    }

    pub(crate) fn execute_vpgatherdd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vgather(inst, "VPGATHERDD", 32, 32)
    }
    pub(crate) fn execute_vpgatherqd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vgather(inst, "VPGATHERQD", 64, 32)
    }
    pub(crate) fn execute_vpgatherdq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vgather(inst, "VPGATHERDQ", 32, 64)
    }
    pub(crate) fn execute_vpgatherqq(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vgather(inst, "VPGATHERQQ", 64, 64)
    }
    pub(crate) fn execute_vgatherdps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vgather(inst, "VGATHERDPS", 32, 32)
    }
    pub(crate) fn execute_vgatherqps(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vgather(inst, "VGATHERQPS", 64, 32)
    }
    pub(crate) fn execute_vgatherdpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vgather(inst, "VGATHERDPD", 32, 64)
    }
    pub(crate) fn execute_vgatherqpd(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vgather(inst, "VGATHERQPD", 64, 64)
    }
}
