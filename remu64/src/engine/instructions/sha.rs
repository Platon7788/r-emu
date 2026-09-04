//! SHA-NI: the seven fixed-function SHA-1 and SHA-256 round primitives.
//!
//! `CPUID.(07H,0):EBX` bit 29 promises all seven, so they land together with
//! that bit — see the leaf-7 comment in `system.rs` for the rule.
//!
//! # What is easy to get plausibly wrong here, and what pins it
//!
//! There is no arithmetic to reason about: every one of these is a hard-wired
//! permutation of dwords through rotates, XORs and wrapping adds. The mistakes
//! are all about **which operand supplies what**, and every one of them
//! produces a well-formed 128-bit answer that looks like a hash round.
//!
//! * The dword *order* is the reverse of the register's byte order. The SDM
//!   writes SHA-1's state as `A = SRC[127:96]`, `B = SRC[95:64]`, and so on, so
//!   the **most significant** dword is the first element of the round state.
//!   [`dwords`] returns `[dw0, dw1, dw2, dw3]` in ascending bit order, and
//!   every handler below indexes `[3]` for the first state word — an
//!   implementation that read them ascending is symmetric enough to look right
//!   and wrong on every input.
//! * `SHA1RNDS4`'s `imm8` selects one of four round functions **and** one of
//!   four constants, from `imm8[1:0]`, with bits 7:2 ignored. Confirmed on this
//!   host: `0xFC`, `0xFD`, `0xFE` and `0xFF` answered bit for bit as `0`, `1`,
//!   `2` and `3` did, and `0x04` as `0` did.
//! * `SHA256RNDS2` takes a third source that is **implicit `XMM0`** and appears
//!   in no operand — the two round constants already added to the message
//!   words. It is read here by name rather than off the encoding, because there
//!   is nothing in the encoding to read.
//!
//! All seven are legacy-SSE encodings, so every write goes through
//! `try_write_xmm_legacy`: bits 255:128 of the destination's YMM register are
//! preserved, not zeroed. `tests/differential/legacy_sse_wide.rs` carries the
//! family's representative for that.
//!
//! The models below were checked against this host's silicon before any of this
//! was written — see `tests/differential/packed.rs`, which is what holds them
//! there.

use crate::engine::ExecutionContext;
use crate::error::Result;
use crate::memory::MemoryTrait;
use crate::{HookManager, Register};
use iced_x86::Instruction;

/// A 128-bit register as its four dwords, **ascending**: `[0]` is bits 31:0.
///
/// The SDM's pseudocode names the same lanes descending (`SRC1[127:96]` first),
/// so every caller below indexes this backwards from the manual's reading
/// order. Keeping the conversion ascending and the indexing explicit is what
/// makes the mismatch visible at each use rather than hidden in the helper.
fn dwords(v: u128) -> [u32; 4] {
    [
        v as u32,
        (v >> 32) as u32,
        (v >> 64) as u32,
        (v >> 96) as u32,
    ]
}

/// The inverse of [`dwords`].
fn pack(d: [u32; 4]) -> u128 {
    (d[0] as u128) | ((d[1] as u128) << 32) | ((d[2] as u128) << 64) | ((d[3] as u128) << 96)
}

/// SHA-1's `f0` / SHA-256's `Ch`: the choice function.
fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

/// SHA-1's `f2` / SHA-256's `Maj`: the majority function.
fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

/// SHA-1's `f1` and `f3`: plain parity. Both selectors use it; they differ only
/// in the constant `K`.
fn parity(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

/// SHA-256's `Σ0`, applied to the `A` working variable.
fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

/// SHA-256's `Σ1`, applied to the `E` working variable.
fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

/// SHA-256's `σ0`, the message-schedule mixer `SHA256MSG1` applies.
///
/// The last term is a **shift**, not a rotate. A `rotate_right(3)` here is one
/// character away and produces a plausible schedule.
fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

/// SHA-256's `σ1`, the mixer `SHA256MSG2` applies. Same shift-not-rotate note.
fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// The operand shape all seven share: destination register (also SRC1),
    /// and SRC2 from a register or an `m128` load.
    fn sha_operands(&mut self, inst: &Instruction, what: &str) -> Result<(Register, u128, u128)> {
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src2 = self.sse_source_128(inst, what)?;
        let src1 = self.engine.cpu.try_read_xmm(dst_reg)?;
        Ok((dst_reg, src1, src2))
    }

    /// `SHA1MSG1 xmm1, xmm2/m128` — the first half of a SHA-1 message-schedule
    /// step: `W[i-14] XOR W[i-16]`, four at a time, with the two words the
    /// window needs from beyond SRC1 taken from SRC2's top half.
    pub(crate) fn execute_sha1msg1(&mut self, inst: &Instruction) -> Result<()> {
        let (dst_reg, src1, src2) = self.sha_operands(inst, "SHA1MSG1")?;
        let a = dwords(src1);
        let b = dwords(src2);
        // W0..W3 are SRC1 descending; W4 and W5 are SRC2's top two dwords.
        let (w0, w1, w2, w3) = (a[3], a[2], a[1], a[0]);
        let (w4, w5) = (b[3], b[2]);
        let out = pack([w5 ^ w3, w4 ^ w2, w3 ^ w1, w2 ^ w0]);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, out)
    }

    /// `SHA1MSG2 xmm1, xmm2/m128` — the second half: rotate-left-1 of the
    /// partially-mixed words, with the fourth result fed by the **first** one
    /// computed here rather than by an input word. That dependency is the whole
    /// reason this is a separate instruction from `SHA1MSG1`, and an
    /// implementation that used `SRC1[31:0] XOR W15` for the last word instead
    /// of `SRC1[31:0] XOR W16` is wrong only in that one lane.
    pub(crate) fn execute_sha1msg2(&mut self, inst: &Instruction) -> Result<()> {
        let (dst_reg, src1, src2) = self.sha_operands(inst, "SHA1MSG2")?;
        let a = dwords(src1);
        let b = dwords(src2);
        let (w13, w14, w15) = (b[2], b[1], b[0]);
        let w16 = (a[3] ^ w13).rotate_left(1);
        let w17 = (a[2] ^ w14).rotate_left(1);
        let w18 = (a[1] ^ w15).rotate_left(1);
        let w19 = (a[0] ^ w16).rotate_left(1);
        let out = pack([w19, w18, w17, w16]);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, out)
    }

    /// `SHA1NEXTE xmm1, xmm2/m128` — fold the rotated `E` term of the next
    /// round group into SRC2's top dword and pass the other three through
    /// untouched. Three of the four output dwords come straight from SRC2, so a
    /// handler that copied SRC1 through instead is wrong in three lanes and a
    /// handler that added into the wrong lane is wrong in two.
    pub(crate) fn execute_sha1nexte(&mut self, inst: &Instruction) -> Result<()> {
        let (dst_reg, src1, src2) = self.sha_operands(inst, "SHA1NEXTE")?;
        let a = dwords(src1);
        let b = dwords(src2);
        let tmp = a[3].rotate_left(30);
        let out = pack([b[0], b[1], b[2], b[3].wrapping_add(tmp)]);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, out)
    }

    /// `SHA1RNDS4 xmm1, xmm2/m128, imm8` — four SHA-1 rounds.
    ///
    /// `imm8[1:0]` picks the round function and its constant together; bits 7:2
    /// are ignored, which this host confirmed directly. The first round adds no
    /// `E`: SRC2's top dword is `W0+E` already, which is what `SHA1NEXTE`
    /// produced.
    pub(crate) fn execute_sha1rnds4(&mut self, inst: &Instruction) -> Result<()> {
        let (dst_reg, src1, src2) = self.sha_operands(inst, "SHA1RNDS4")?;
        let s = dwords(src1);
        let w = dwords(src2);

        let (f, k): (fn(u32, u32, u32) -> u32, u32) = match inst.immediate8() & 0b11 {
            0 => (ch, 0x5A82_7999),
            1 => (parity, 0x6ED9_EBA1),
            2 => (maj, 0x8F1B_BCDC),
            _ => (parity, 0xCA62_C1D6),
        };

        let (mut a, mut b, mut c, mut d) = (s[3], s[2], s[1], s[0]);
        let mut e: u32 = 0;
        for (round, w_i) in [w[3], w[2], w[1], w[0]].into_iter().enumerate() {
            let next_a = f(b, c, d)
                .wrapping_add(a.rotate_left(5))
                .wrapping_add(w_i)
                .wrapping_add(k)
                .wrapping_add(if round == 0 { 0 } else { e });
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next_a;
        }

        let out = pack([d, c, b, a]);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, out)
    }

    /// `SHA256MSG1 xmm1, xmm2/m128` — `W[i-16] + σ0(W[i-15])`, four at a time.
    /// Only SRC2's **lowest** dword is read: it supplies the one word the
    /// window needs past SRC1's top.
    pub(crate) fn execute_sha256msg1(&mut self, inst: &Instruction) -> Result<()> {
        let (dst_reg, src1, src2) = self.sha_operands(inst, "SHA256MSG1")?;
        let a = dwords(src1);
        let w4 = dwords(src2)[0];
        let out = pack([
            a[0].wrapping_add(small_sigma0(a[1])),
            a[1].wrapping_add(small_sigma0(a[2])),
            a[2].wrapping_add(small_sigma0(a[3])),
            a[3].wrapping_add(small_sigma0(w4)),
        ]);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, out)
    }

    /// `SHA256MSG2 xmm1, xmm2/m128` — the `σ1` half, and like `SHA1MSG2` its
    /// upper two results depend on the lower two computed *here*, not on
    /// inputs. Only SRC2's top two dwords are read.
    pub(crate) fn execute_sha256msg2(&mut self, inst: &Instruction) -> Result<()> {
        let (dst_reg, src1, src2) = self.sha_operands(inst, "SHA256MSG2")?;
        let a = dwords(src1);
        let b = dwords(src2);
        let (w14, w15) = (b[2], b[3]);
        let w16 = a[0].wrapping_add(small_sigma1(w14));
        let w17 = a[1].wrapping_add(small_sigma1(w15));
        let w18 = a[2].wrapping_add(small_sigma1(w16));
        let w19 = a[3].wrapping_add(small_sigma1(w17));
        let out = pack([w16, w17, w18, w19]);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, out)
    }

    /// `SHA256RNDS2 xmm1, xmm2/m128, <XMM0>` — two SHA-256 rounds.
    ///
    /// **The third source is implicit `XMM0`** and is encoded nowhere, so it is
    /// read here by name. It holds the two `W+K` terms in its *low* two dwords,
    /// low one first — the opposite of the descending order the working
    /// variables use, which is the second half of the trap.
    ///
    /// The working variables are split across the two explicit operands in an
    /// order that is not the obvious one: SRC2 carries `A`, `B`, `E`, `F` and
    /// SRC1 carries `C`, `D`, `G`, `H`, and the result carries `A`, `B`, `E`,
    /// `F` — so a handler that swapped SRC1 and SRC2 is wrong without being
    /// obviously malformed.
    pub(crate) fn execute_sha256rnds2(&mut self, inst: &Instruction) -> Result<()> {
        let (dst_reg, src1, src2) = self.sha_operands(inst, "SHA256RNDS2")?;
        let s1 = dwords(src1);
        let s2 = dwords(src2);
        let wk = dwords(self.engine.cpu.try_read_xmm(Register::XMM0)?);

        let (mut a, mut b) = (s2[3], s2[2]);
        let (mut c, mut d) = (s1[3], s1[2]);
        let (mut e, mut f) = (s2[1], s2[0]);
        let (mut g, mut h) = (s1[1], s1[0]);

        for wk_i in [wk[0], wk[1]] {
            let t = ch(e, f, g)
                .wrapping_add(big_sigma1(e))
                .wrapping_add(wk_i)
                .wrapping_add(h);
            let next_a = t.wrapping_add(maj(a, b, c)).wrapping_add(big_sigma0(a));
            let next_e = t.wrapping_add(d);
            h = g;
            g = f;
            f = e;
            e = next_e;
            d = c;
            c = b;
            b = a;
            a = next_a;
        }

        let out = pack([f, e, b, a]);
        self.engine.cpu.try_write_xmm_legacy(dst_reg, out)
    }
}
