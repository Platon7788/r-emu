//! AES-NI: the six fixed-function AES primitives, legacy and VEX alike.
//!
//! Two CPUID bits promise this family and they promise different things.
//! `CPUID.(01H):ECX` bit 25 covers the legacy encodings and — because
//! `CPUID.(01H):ECX.AVX` is also set — their VEX.128 forms; `CPUID.(07H,0):ECX`
//! bit 9 covers the VEX.256 forms, which are a separate part of the hardware
//! and a separate claim. Both are set, and both were justified by execution on
//! this host before a line of this file was written: `CPUID.(01H):ECX` bit 25
//! and `CPUID.(07H,0):ECX` bit 9 both read 1 here, and a real
//! `vaesenc ymm0, ymm1, ymm2` was assembled and run with **unequal 128-bit
//! lanes**, which answered with unequal lanes whose low half matched the legacy
//! `AESENC` of the same inputs. See the leaf comments in `system.rs`.
//!
//! # The transformations are the easy part
//!
//! `SubBytes`, `ShiftRows`, `MixColumns` and their inverses are table-driven
//! and either right or obviously wrong — a mistyped S-box entry diverges from
//! the hardware on the first draw that touches it. **Every real trap in this
//! family is in the round structure or the operand order**, and each produces a
//! well-formed sixteen-byte answer that looks exactly like a cipher round:
//!
//! * **`AESENCLAST` omits `MixColumns`; `AESENC` includes it**, and that is the
//!   *only* difference between them. Likewise `AESDECLAST` against `AESDEC`.
//!   Here that is the `mix` argument of [`encrypt_round`] and [`decrypt_round`]
//!   and nothing else, so the mistake is one boolean — which is why
//!   `tests/differential/aes.rs` runs the pair on identical inputs in one batch
//!   rather than in separate cases nobody compares.
//! * **The round key is XORed *after* `InvMixColumns`, not before it.** This is
//!   where the decrypt round stops being the mirror of the encrypt round.
//!   FIPS-197's decryption round adds the key *before* the column mix;
//!   `AESDEC` implements the equivalent-inverse-cipher round, in which the key
//!   comes last. Both orders produce a plausible sixteen bytes and they are
//!   never equal on a non-zero key.
//! * **`AESIMC` is not a round.** It applies `InvMixColumns` alone, to a key
//!   schedule rather than to state — no substitution, no shift, no key.
//! * **`AESKEYGENASSIST`'s `imm8` is the round constant** and it is XORed into
//!   two of the four result dwords. A roster that runs only `imm8 = 0` runs the
//!   instruction with the one constant that changes nothing.
//! * **The 256-bit forms are per-128-bit-lane**, each lane taking its round key
//!   from that lane, with nothing crossing the boundary. That falls out of
//!   [`crate::engine::ExecutionContext::execute_vex_binop`] applying the
//!   closure to each half; what makes it *tested* is a draw whose two lanes
//!   differ, which `gen_state` produces on essentially every iteration.
//! * **The VEX forms zero bits 255:128 of the destination; the legacy forms
//!   preserve them.** The legacy handlers below write through
//!   `try_write_xmm_legacy` and the VEX ones through the `try_write_xmm` /
//!   `try_write_ymm` inside the shared VEX plumbing. Every oracle case is
//!   `.wide()`, so the destination's upper lane is *drawn* rather than left at
//!   zero — on all but a vanishing fraction of draws it is non-zero and the two
//!   rules are decided by the comparison rather than assumed. The deterministic
//!   statement of the same thing, with a seeded upper lane that cannot come out
//!   zero, is `tests/aes_test.rs`.
//!
//! And one measured non-trap, recorded because a reviewer will otherwise look
//! for it: **`SubBytes` and `ShiftRows` commute**, in both directions. One is a
//! permutation of the sixteen byte positions and the other applies the same map
//! to every byte independently, so composing them either way is the same
//! function — confirmed against this host, which answered identically for
//! `ShiftRows`-then-`SubBytes` and `SubBytes`-then-`ShiftRows` on every draw.
//! Swapping those two is therefore not a mistake an oracle can catch, because
//! it is not a mistake. The orders that *are* observable are the ones named
//! above.
//!
//! Every model here was checked against this host's silicon before it was
//! written into the engine, and `tests/differential/aes.rs` is what holds it
//! there.

use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::Result;
use crate::memory::MemoryTrait;
use iced_x86::Instruction;

/// The AES S-box (FIPS-197 Figure 7), indexed by the byte it substitutes.
#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// The inverse S-box, **derived** from [`SBOX`] at compile time rather than
/// typed out a second time.
///
/// A second 256-entry literal is 256 more chances to transpose two digits, and
/// the mistake would be invisible in review — the two tables have no visible
/// relationship. Inverting the one that is checked against FIPS-197 makes the
/// inverse correct by construction: it is a permutation, so this fills every
/// slot exactly once.
const INV_SBOX: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        table[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    table
};

/// A 128-bit register as the sixteen state bytes, **in memory order**: index 0
/// is bits 7:0.
///
/// The AES state is column-major over these: byte `r + 4*c` is row `r` of
/// column `c`, which is the mapping FIPS-197 uses for a block loaded from
/// memory and the one the byte-index arithmetic in [`shift_rows`] and
/// [`mix_columns`] assumes throughout.
fn to_bytes(v: u128) -> [u8; 16] {
    v.to_le_bytes()
}

/// The inverse of [`to_bytes`].
fn from_bytes(b: [u8; 16]) -> u128 {
    u128::from_le_bytes(b)
}

/// Multiply by `x` in GF(2^8) modulo the AES polynomial `0x11B`.
fn xtime(b: u8) -> u8 {
    (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

/// `SubBytes`: the S-box applied to each of the sixteen bytes independently.
fn sub_bytes(s: [u8; 16]) -> [u8; 16] {
    s.map(|b| SBOX[b as usize])
}

/// `InvSubBytes`: the same, through [`INV_SBOX`].
fn inv_sub_bytes(s: [u8; 16]) -> [u8; 16] {
    s.map(|b| INV_SBOX[b as usize])
}

/// `ShiftRows`: row `r` of the state rotates left by `r` columns, so the output
/// byte at row `r`, column `c` comes from column `(c + r) mod 4`. Row 0 does
/// not move.
fn shift_rows(s: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            out[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
        }
    }
    out
}

/// `InvShiftRows`: the same rotation in the other direction, `(c + 4 - r) mod
/// 4`.
fn inv_shift_rows(s: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            out[r + 4 * c] = s[r + 4 * ((c + 4 - r) % 4)];
        }
    }
    out
}

/// `MixColumns`: each four-byte column is multiplied by the fixed polynomial
/// `{03}x³ + {01}x² + {01}x + {02}` in GF(2^8). Columns do not interact.
fn mix_column(col: [u8; 4]) -> [u8; 4] {
    // Little-endian packing makes rotate_right(8) select the next byte,
    // independently of host endianness. Each lane needs 2*(x[i]^x[i+1]).
    let x = u32::from_le_bytes(col);
    let pairs = x ^ x.rotate_right(8);
    let parity = pairs ^ pairs.rotate_right(16);
    (x ^ parity ^ double_lanes(pairs)).to_le_bytes()
}

// The byte mask keeps shifts inside their lanes. Each retained high bit
// contributes 0x1b to its own lane; multiplying the 0/1 bytes cannot carry.
fn double_lanes(x: u32) -> u32 {
    ((x & 0x7f7f_7f7f) << 1) ^ (((x >> 7) & 0x0101_0101) * 0x1b)
}

fn mix_columns(mut s: [u8; 16]) -> [u8; 16] {
    for col in s.as_chunks_mut::<4>().0 {
        *col = mix_column(*col);
    }
    s
}

/// Inverse mixing is forward mixing after adding 4*(a^c) to the even
/// bytes and 4*(b^d) to the odd bytes (multiplication in the AES field).
fn inv_mix_columns(mut s: [u8; 16]) -> [u8; 16] {
    for col in s.as_chunks_mut::<4>().0 {
        let [a, b, c, d] = *col;
        let even = xtime(xtime(a ^ c));
        let odd = xtime(xtime(b ^ d));
        *col = mix_column([a ^ even, b ^ odd, c ^ even, d ^ odd]);
    }
    s
}

/// One AES encryption round on one 128-bit lane: `ShiftRows`, `SubBytes`,
/// optionally `MixColumns`, then XOR the round key.
///
/// `mix` is the entire difference between `AESENC` (`true`) and `AESENCLAST`
/// (`false`). Nothing else about the two instructions differs, in this
/// implementation or in the hardware.
fn encrypt_round(state: u128, round_key: u128, mix: bool) -> u128 {
    let mut s = shift_rows(to_bytes(state));
    s = sub_bytes(s);
    if mix {
        s = mix_columns(s);
    }
    from_bytes(s) ^ round_key
}

/// One AES decryption round on one 128-bit lane: `InvShiftRows`,
/// `InvSubBytes`, optionally `InvMixColumns`, then XOR the round key.
///
/// **The key comes last, after the column mix.** That is the equivalent
/// inverse cipher, and it is where this stops being the mirror of
/// [`encrypt_round`]: FIPS-197's straight decryption round adds the key
/// *before* `InvMixColumns`, and doing that here produces sixteen entirely
/// plausible bytes that are wrong on every non-zero key.
///
/// `mix` is the entire difference between `AESDEC` (`true`) and `AESDECLAST`
/// (`false`).
fn decrypt_round(state: u128, round_key: u128, mix: bool) -> u128 {
    let mut s = inv_shift_rows(to_bytes(state));
    s = inv_sub_bytes(s);
    if mix {
        s = inv_mix_columns(s);
    }
    from_bytes(s) ^ round_key
}

/// `SubWord`: the S-box applied to each byte of a 32-bit word.
fn sub_word(w: u32) -> u32 {
    u32::from_le_bytes(sub_word_bytes(w.to_le_bytes()))
}

fn sub_word_bytes(b: [u8; 4]) -> [u8; 4] {
    b.map(|x| SBOX[x as usize])
}

/// `AESKEYGENASSIST`'s result for one 128-bit source.
///
/// Only two of the source's four dwords are read — `X1` (bits 63:32) and `X3`
/// (bits 127:96) — and each produces two result dwords: the substituted word,
/// and the substituted word rotated one byte with the round constant XORed in.
///
/// **`rcon` is the `imm8`, and it reaches only the two rotated dwords.** At
/// `imm8 = 0` the XOR is the identity, so a roster that runs only zero cannot
/// tell this argument from a discarded one — which is why the oracle's roster
/// runs `0x01`, `0x1B`, `0x36`, `0x80` and `0xFF` beside it, the last two being
/// the values with the high bits set.
///
/// The rotation is `rotate_right(8)` on the little-endian word, which is
/// FIPS-197's `RotWord` — `[a0, a1, a2, a3]` becomes `[a1, a2, a3, a0]` in
/// byte order. Confirmed against this host rather than inferred: the other
/// direction disagrees on every source whose two middle bytes differ.
fn keygen_assist(src: u128, rcon: u8) -> u128 {
    let x1 = (src >> 32) as u32;
    let x3 = (src >> 96) as u32;
    let rcon = u32::from(rcon);
    let dwords = [
        sub_word(x1),
        sub_word(x1).rotate_right(8) ^ rcon,
        sub_word(x3),
        sub_word(x3).rotate_right(8) ^ rcon,
    ];
    (u128::from(dwords[0]))
        | (u128::from(dwords[1]) << 32)
        | (u128::from(dwords[2]) << 64)
        | (u128::from(dwords[3]) << 96)
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// The legacy two-operand plumbing shared by the four round instructions:
    /// the destination is also the first source (the state), and the second
    /// operand — a register or an `m128` — is the round key.
    ///
    /// `convert_register` and the `try_*` accessors throughout, because the
    /// register names come from decoded input: a wrong register class has to be
    /// an error, never a panic.
    fn aes_legacy_round(
        &mut self,
        inst: &Instruction,
        mnemonic: &str,
        op: impl Fn(u128, u128) -> u128,
    ) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let round_key = self.sse_source_128(inst, mnemonic)?;
        let state = self.engine.cpu.try_read_xmm(dst_reg)?;
        self.engine
            .cpu
            .try_write_xmm_legacy(dst_reg, op(state, round_key))
    }

    /// `AESENC xmm1, xmm2/m128` — one full encryption round.
    pub(crate) fn execute_aesenc(&mut self, inst: &Instruction) -> Result<()> {
        self.aes_legacy_round(inst, "AESENC", |state, key| encrypt_round(state, key, true))
    }

    /// `AESENCLAST xmm1, xmm2/m128` — the final round, which **omits
    /// `MixColumns`**. That single `false` is the whole difference from
    /// `AESENC`, and it is what `tests/differential/aes.rs`'s
    /// `legacy_rounds_and_their_last_round_siblings` runs the two side by side
    /// on identical inputs to pin.
    pub(crate) fn execute_aesenclast(&mut self, inst: &Instruction) -> Result<()> {
        self.aes_legacy_round(inst, "AESENCLAST", |state, key| {
            encrypt_round(state, key, false)
        })
    }

    /// `AESDEC xmm1, xmm2/m128` — one full decryption round.
    pub(crate) fn execute_aesdec(&mut self, inst: &Instruction) -> Result<()> {
        self.aes_legacy_round(inst, "AESDEC", |state, key| decrypt_round(state, key, true))
    }

    /// `AESDECLAST xmm1, xmm2/m128` — the final decryption round, without
    /// `InvMixColumns`.
    pub(crate) fn execute_aesdeclast(&mut self, inst: &Instruction) -> Result<()> {
        self.aes_legacy_round(inst, "AESDECLAST", |state, key| {
            decrypt_round(state, key, false)
        })
    }

    /// `AESIMC xmm1, xmm2/m128` — `InvMixColumns` alone.
    ///
    /// The one member of this family that is **not a round**: no substitution,
    /// no row shift, no round key, and its operand is a key schedule rather
    /// than cipher state. The destination is not a source either, so unlike
    /// the four above it reads nothing out of the register it writes.
    pub(crate) fn execute_aesimc(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_128(inst, "AESIMC")?;
        let result = from_bytes(inv_mix_columns(to_bytes(src)));
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    /// `AESKEYGENASSIST xmm1, xmm2/m128, imm8` — the key-expansion helper,
    /// whose `imm8` is the round constant. See [`keygen_assist`].
    pub(crate) fn execute_aeskeygenassist(&mut self, inst: &Instruction) -> Result<()> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src = self.sse_source_128(inst, "AESKEYGENASSIST")?;
        let result = keygen_assist(src, inst.immediate8());
        self.engine.cpu.try_write_xmm_legacy(dst_reg, result)
    }

    /// `VAESENC xmm1, xmm2, xmm3/m128` and `VAESENC ymm1, ymm2, ymm3/m256`.
    ///
    /// [`Self::execute_vex_binop`] is the whole of the difference from the
    /// legacy encoding: three named operands rather than two, the round applied
    /// to **each 128-bit lane with that lane's own round key** and nothing
    /// crossing the boundary, and a write that zeroes bits 255:128 at VEX.128
    /// where the legacy form preserves them.
    ///
    /// Unmasked EVEX.128/256 forms reach here too, by the standing policy in
    /// `src/engine/evex.rs`; the masked, broadcast and ZMM forms are refused
    /// before dispatch, so there is deliberately no EVEX-specific code.
    pub(crate) fn execute_vaesenc(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VAESENC", |state, key| {
            encrypt_round(state, key, true)
        })
    }

    /// `VAESENCLAST` — [`Self::execute_vaesenc`] without `MixColumns`.
    pub(crate) fn execute_vaesenclast(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VAESENCLAST", |state, key| {
            encrypt_round(state, key, false)
        })
    }

    /// `VAESDEC` — the decryption round, per 128-bit lane.
    pub(crate) fn execute_vaesdec(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VAESDEC", |state, key| {
            decrypt_round(state, key, true)
        })
    }

    /// `VAESDECLAST` — [`Self::execute_vaesdec`] without `InvMixColumns`.
    pub(crate) fn execute_vaesdeclast(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_binop(inst, "VAESDECLAST", |state, key| {
            decrypt_round(state, key, false)
        })
    }

    /// `VAESIMC xmm1, xmm2/m128`.
    ///
    /// **VEX.128 only** — there is no 256-bit `VAESIMC`, and no EVEX form
    /// either, because a key schedule is not lane-parallel work. So this is the
    /// one VEX handler here that can only ever take the `xmm` path of
    /// [`Self::execute_vex_unop`], and its whole observable difference from
    /// `AESIMC` is the upper-lane zeroing.
    pub(crate) fn execute_vaesimc(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop(inst, "VAESIMC", |src| {
            from_bytes(inv_mix_columns(to_bytes(src)))
        })
    }

    /// `VAESKEYGENASSIST xmm1, xmm2/m128, imm8` — VEX.128 only, for the same
    /// reason as `VAESIMC`.
    pub(crate) fn execute_vaeskeygenassist(&mut self, inst: &Instruction) -> Result<()> {
        self.execute_vex_unop_imm(inst, "VAESKEYGENASSIST", keygen_assist)
    }
}

#[cfg(test)]
mod column_tests {
    use super::{inv_mix_columns, mix_columns};

    // Independent polynomial multiplication: first carryless multiply, then
    // reduce mod x^8 + x^4 + x^3 + x + 1. Do not use the production xtime.
    fn multiply(a: u8, b: u8) -> u8 {
        let mut product = 0_u16;
        for bit in 0..8 {
            if b & (1 << bit) != 0 {
                product ^= u16::from(a) << bit;
            }
        }
        for bit in (8..=14).rev() {
            if product & (1 << bit) != 0 {
                product ^= 0x11b << (bit - 8);
            }
        }
        product as u8
    }

    #[test]
    fn aes_column_matrices_match_each_input_bit() {
        // Both transforms are linear over GF(2). The 128 one-bit inputs
        // check the entire map, including byte order and isolation of columns.
        for i in 0..16 {
            for bit in 0..8 {
                let mut input = [0u8; 16];
                input[i] = 1 << bit;
                for (first_row, actual) in [
                    ([2, 3, 1, 1], mix_columns(input)),
                    ([14, 11, 13, 9], inv_mix_columns(input)),
                ] {
                    let mut expected = [0; 16];
                    for row in 0..4 {
                        let coefficient = first_row[(i % 4 + 4 - row) % 4];
                        expected[i / 4 * 4 + row] = multiply(input[i], coefficient);
                    }
                    assert_eq!(actual, expected, "byte {i}, bit {bit}, row {first_row:?}");
                }
            }
        }
    }
}
