use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::f80::{self, Class, F80};
use crate::memory::MemoryTrait;
use crate::{EngineMode, HookManager, Register};
use iced_x86::{Code, Instruction};

/// Invalid-operation and denormal-operand flags in the x87 status word (Intel
/// SDM Vol. 1, §8.1.3).
///
/// These are the only two this engine sets. The overflow, underflow,
/// zero-divide and precision flags, and the stack-fault flag with its C1
/// direction bit, are not modelled: they belong to arithmetic and to store
/// rounding, neither of which the engine implements — see `x87.rs` in the
/// differential suite for what that leaves untested and why.
const FPU_SW_INVALID: u16 = 0x0001;
const FPU_SW_DENORMAL: u16 = 0x0002;

/// The condition-code bits a comparison writes. C0/C2/C3 carry the result and
/// C1 is cleared, since it reports a stack fault's direction rather than
/// anything a compare computed.
const FPU_SW_C0: u16 = 1 << 8;
const FPU_SW_C1: u16 = 1 << 9;
const FPU_SW_C2: u16 = 1 << 10;
const FPU_SW_C3: u16 = 1 << 14;

/// The bytes of the 512-byte legacy save image that hold the **x87 state
/// component** — component 0 of an XSAVE area: FCW, FSW, the abridged tag
/// byte, the reserved byte and FOP/FIP/FDP at 0-23, then the eight ST slots at
/// 32-159.
///
/// The gap between the two (24-31, MXCSR and MXCSR_MASK) and everything from
/// 160 (the XMM slots) belong to the **SSE state component**, component 1.
/// `FXSAVE` writes the whole image and so never has to name the split; the
/// XSAVE family — `XSAVE`, `XSAVEC` and `XRSTOR`, in both their widths — takes
/// a component mask in EDX:EAX and must, which is why these are constants
/// rather than literals inside one handler.
pub(crate) const X87_LEGACY_CONTROL_AREA: std::ops::Range<usize> = 0..24;
/// The eight ST slots — see [`X87_LEGACY_CONTROL_AREA`].
pub(crate) const X87_LEGACY_REGISTER_AREA: std::ops::Range<usize> = 32..160;

/// MXCSR_MASK, at offset 28 of the legacy save image: the bits of MXCSR this
/// processor implements, and therefore the bits `LDMXCSR` will accept without
/// raising `#GP`.
///
/// **This value was measured, not read out of a manual.** The SDM says the
/// field is processor-dependent, so the only honest way to fill it is to ask a
/// CPU — `tests/mxcsr_mask_test.rs` executes a real `FXSAVE64` on the host and
/// reads these four bytes back. It reported `0x0000_FFFF`: the sixteen defined
/// bits (six exception flags, DAZ, six exception masks, RC and FTZ) present,
/// and the reserved upper half zero.
///
/// It lives here, next to the rest of the legacy-image layout, because it is
/// one field of one layout and it is written from two places — `FXSAVE` and
/// the XSAVE family's component-1 save. Those two used to hold two different
/// constants, `0xFFFF_FFFF` and `0x0000_FFFF`, for the same four bytes at the
/// same offset; the first was wrong, and the reason it could be wrong for as
/// long as it was is that nothing tied the two together. The same lesson as
/// the x87 half of this image, which had two implementations until they
/// disagreed.
///
/// It is also the mask the engine applies when *loading* MXCSR — from
/// `LDMXCSR`, `FXRSTOR` or `XRSTOR` — which is what makes the reported value
/// true rather than decorative: a bit this constant says is unimplemented is a
/// bit no guest can set.
pub(crate) const MXCSR_MASK: u32 = 0x0000_FFFF;

/// The sixteen XMM registers in the order `FXSAVE`/`FXRSTOR` lay them out —
/// the same order, and the same 16-byte stride from offset 160, that the SSE
/// component of an XSAVE area uses.
pub(crate) const XMM_REGISTERS: [Register; 16] = [
    Register::XMM0,
    Register::XMM1,
    Register::XMM2,
    Register::XMM3,
    Register::XMM4,
    Register::XMM5,
    Register::XMM6,
    Register::XMM7,
    Register::XMM8,
    Register::XMM9,
    Register::XMM10,
    Register::XMM11,
    Register::XMM12,
    Register::XMM13,
    Register::XMM14,
    Register::XMM15,
];

/// Where the four fields this engine models sit in an FPU environment image,
/// and how long that image is.
///
/// **The two sizes are not one layout with a length attached.** The 28-byte
/// image is the 32-bit protected-mode one: each of the three 16-bit state words
/// occupies a 32-bit slot whose upper half is reserved, and the instruction
/// pointer is a 32-bit offset at +12. The 14-byte image is the 16-bit one:
/// the same three words packed with no padding at all, and a 16-bit pointer at
/// +6. Every field but the control word therefore lands somewhere different,
/// which is why this is a table rather than a `wide` flag threaded through four
/// handlers — `FNSTENV`, `FLDENV`, `FNSAVE` and `FRSTOR` all read it, and a
/// disagreement between any two of them would be invisible in a round trip that
/// used the same wrong offsets in both directions.
///
/// Checked against the host, not only against the manual: `fnstenv` after three
/// pushes writes `7F 03 FF FF | 00 28 FF FF | FF 03 FF FF | <FIP32>` at 28
/// bytes and `7F 03 | 00 28 | FF 03 | <FIP16>` at 14, and `fldenv` of an image
/// carrying `0xDEADBEEF` at +12 (28-byte) or `0xBEEF` at +6 (14-byte) reports
/// exactly those back through `FNSTENV`.
#[derive(Clone, Copy)]
struct EnvironmentLayout {
    /// Total length of the environment image. The control word is at 0 in both.
    len: usize,
    /// Offset of the status word, TOP included in bits 11-13.
    status: usize,
    /// Offset of the tag word.
    tag: usize,
    /// Offset and width of the FPU instruction-pointer *offset* field. The
    /// selector beside it is not modelled: this host writes zero there — the
    /// FCS/FDS deprecation modern parts implement — and so does this engine.
    instruction_pointer: usize,
    /// See [`Self::instruction_pointer`].
    pointer_width: usize,
}

/// The 16-bit environment image, which the operand-size prefix selects.
const ENVIRONMENT_16: EnvironmentLayout = EnvironmentLayout {
    len: 14,
    status: 2,
    tag: 4,
    instruction_pointer: 6,
    pointer_width: 2,
};

/// The 32-bit environment image. See [`ENVIRONMENT_16`].
const ENVIRONMENT_32: EnvironmentLayout = EnvironmentLayout {
    len: 28,
    status: 4,
    tag: 8,
    instruction_pointer: 12,
    pointer_width: 4,
};

/// The larger of the two environment images, so one buffer serves both.
const ENVIRONMENT_MAX: usize = 28;

/// The eight `ST` slots an `FNSAVE`/`FRSTOR` image carries after its
/// environment: 10 bytes each, in `ST(0)`..`ST(7)` order, in the **legacy
/// 80-bit format** — not `FXSAVE`'s 16-byte-stride MMX-aliased slots.
///
/// That is why `store_x87_legacy_state` is not reused here despite describing
/// "the same" eight registers: the stride is 10 rather than 16, the environment
/// in front of it is a different layout at a different length, and there is no
/// abridged tag byte. What the two genuinely have in common is the *encoding*
/// of a register, and since the register file became `F80` that is
/// `F80::to_bytes` — a byte copy shared by both, rather than a conversion
/// either could have got subtly wrong on its own.
const SAVE_REGISTER_BYTES: usize = 80;

/// The larger of the two save images: [`ENVIRONMENT_32`] plus the eight slots.
const SAVE_MAX: usize = ENVIRONMENT_MAX + SAVE_REGISTER_BYTES;

/// The 80-bit packed-decimal *indefinite*, which `FBSTP` stores in place of a
/// value it cannot represent (Intel SDM Vol. 1, 4.7): sign byte `0xFF` and the
/// top digit byte `0xFF`, with `0xC0` beneath it.
///
/// Measured rather than transcribed — this host writes
/// `00 00 00 00 00 00 00 C0 FF FF` for `+1e18`, for `-1e18`, for either
/// infinity and for a NaN, and raises `IE` with it in each case.
const BCD_INDEFINITE: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0xFF];

/// One past the largest magnitude eighteen packed decimal digits can hold.
///
/// An *integer* bound, and it has to be: `999_999_999_999_999_999` is eighteen
/// digits and an 80-bit register holds it exactly, where the `f64` this used to
/// be rounded it up to `1e18` and had to be written as an exclusive `< 1e18`
/// with a note about the largest representable value below it. The register no
/// longer rounds, so the test no longer needs the apology.
const BCD_LIMIT: u64 = 1_000_000_000_000_000_000;

/// The C3/C2/C0 encoding `FCOM` writes for `a` against `b` (Intel SDM Vol. 2,
/// FCOM): greater is all clear, less is C0, equal is C3, and unordered is all
/// three — which is what makes `sahf` after `fnstsw ax` land the result on
/// CF/ZF/PF in the arrangement the integer conditions already read.
fn compare_condition_codes(a: F80, b: F80) -> u16 {
    match a.partial_cmp_ieee(b) {
        Some(std::cmp::Ordering::Greater) => 0,
        Some(std::cmp::Ordering::Less) => FPU_SW_C0,
        Some(std::cmp::Ordering::Equal) => FPU_SW_C3,
        None => FPU_SW_C0 | FPU_SW_C2 | FPU_SW_C3,
    }
}

/// The six arithmetic operations x87 provides, in the encoded operand order.
///
/// The reversed forms are not separate operations, only a swap: `FSUBR` is
/// `FSUB` with its operands the other way round, and likewise `FDIVR`. Keeping
/// that as a flag rather than as six more match arms is what stops the
/// notorious `FSUB`/`FSUBR` confusion from having somewhere to hide.
#[derive(Clone, Copy)]
enum FpuOp {
    Add,
    Sub,
    Mul,
    Div,
}

/// What the trigonometric reductions found in ST(0). See
/// `ExecutionContext::trig_operand`, which argues the three cases out from the
/// hardware rather than from the SDM's pseudocode, because the two disagree.
enum TrigOperand {
    /// A finite magnitude below 2^63: compute on this value, narrowed to the
    /// `f64` the `std` math functions take.
    InRange(f64),
    /// A NaN, or an infinity — which is an invalid operand and becomes the
    /// QNaN indefinite. The instruction still writes, and where it pushes it
    /// pushes **this value** rather than the sine or the constant 1.0 it would
    /// otherwise have pushed.
    Special(F80),
    /// Finite, and at or above 2^63. Nothing is written, nothing is pushed, and
    /// C2 is set.
    OutOfRange,
}

/// One x87 arithmetic result, under the x87 NaN rules.
///
/// These are *not* the SSE rules `sse_binary` implements. SSE takes source 1
/// when both operands are NaNs (Intel SDM Vol. 1 Table 4-7); x87 takes the one
/// with the **larger significand** (Table 8-10). The difference is not academic
/// — the two disagree on any pair of NaNs whose payloads are not ordered the
/// way the operands are.
///
/// The larger-significand rule also subsumes the manual's separate "a quiet NaN
/// beats a signalling one" row for free, because quieting *is* the
/// significand's top bit: every QNaN outranks every SNaN on significand alone.
///
/// What the manual does *not* say is which operand wins when the significands
/// are *equal*, which is not an exotic case at all: it is what a NaN and its
/// negation look like, and `x` and `-x` are everywhere. Measured against the
/// hardware, the positive one wins — in both operand orders, for all six
/// operations, for quiet and signalling pairs alike. Equal significands and
/// equal signs means the two operands are the same bit pattern, so preferring
/// `first` there is the same answer either way.
///
/// The mechanism behind that is not something the manual states and this does
/// not guess at one; it is what the silicon does, over the tie cases the
/// generator can reach — which are exactly the sign-inverted pairs, since two
/// NaNs agreeing on significand and sign are indistinguishable.
fn x87_binary(first: F80, second: F80, op: impl FnOnce(F80, F80) -> F80) -> F80 {
    // **An unsupported operand outranks NaN propagation, and the order is
    // measured rather than reasoned.** A pseudo-NaN, pseudo-infinity or unnormal
    // has no value to compute with and no payload to propagate; the hardware
    // meets it with the QNaN indefinite even when the *other* operand is a
    // perfectly good NaN whose payload the propagation rule would otherwise have
    // chosen. `eighty_bit_memory_operands` found it at draw 43, adding the
    // unnormal `0x0001_0000_0000_0000_0000` to the all-ones NaN: the hardware
    // answers the indefinite and an implementation that checked NaNs first
    // answers the NaN.
    //
    // None of this was reachable while the stack was an `f64` — no double widens
    // into an encoding whose integer bit disagrees with its exponent — so the
    // whole branch arrived with the 80-bit register file.
    if first.is_unsupported() || second.is_unsupported() {
        return F80::INDEFINITE;
    }
    match (first.is_nan(), second.is_nan()) {
        (true, true) => match second.significand.cmp(&first.significand) {
            std::cmp::Ordering::Greater => second.quieted(),
            std::cmp::Ordering::Less => first.quieted(),
            std::cmp::Ordering::Equal if !first.is_sign_negative() => first.quieted(),
            std::cmp::Ordering::Equal => second.quieted(),
        },
        (true, false) => first.quieted(),
        (false, true) => second.quieted(),
        // Neither source is a NaN, so a NaN result can only be an invalid
        // operation — `inf - inf`, `0 * inf`, `0 / 0`, `inf / inf` — whose
        // answer is the QNaN indefinite rather than whatever the arithmetic
        // happened to return.
        (false, false) => {
            let result = op(first, second);
            if result.is_nan() {
                F80::INDEFINITE
            } else {
                result
            }
        }
    }
}

/// The IEEE-754 remainder of `a` by `b`: `a - b * n`, where `n` is `a / b`
/// rounded to the *nearest* integer with ties to even. This is what `FPREM1`
/// computes, and it is what `FPREM` does not — `FPREM`'s `n` truncates toward
/// zero, which is plain `fmod`.
///
/// Built on `fmod` rather than on `a - b * (a / b).round_ties_even()` for the
/// reasons `execute_fprem` sets out: `fmod` is exact, and the subtraction form
/// is not. `fmod` already discards every multiple of `b` but the last, so all
/// that remains is to decide whether that last one should have been taken too,
/// and both engines agree on the answer only if the tie is decided the way the
/// standard says: toward the even quotient.
///
/// # The two comparisons, and why they are exact
///
/// "Is `|r|` more than half of `|b|`" is asked as `|r| > |b| - |r|` rather than
/// as `2|r| > |b|`, because doubling can overflow for a divisor near
/// `f64::MAX` while the subtraction cannot. It is exact where it has to be: by
/// Sterbenz's lemma `|b| - |r|` is exact whenever `|r| >= |b| / 2`, which is
/// precisely the region the comparison decides. Below that region the true
/// difference exceeds `|r|` by more than any rounding could close, so the
/// answer is right there too.
///
/// The tie needs the quotient's parity, and gets it from `|a| / |b|`, which in
/// a tie is an exact half-integer: a tie means `a = (n ± ½)·|b|`, and for that
/// to be representable at all `|n|` must stay under 2^52, so the quotient is
/// small enough to be exact and `- 0.5` lands on the integer `n` with no
/// rounding.
fn ieee_remainder(a: f64, b: f64) -> f64 {
    let magnitude = b.abs();
    let remainder = a % magnitude;
    let size = remainder.abs();
    let complement = magnitude - size;

    let take_one_more = match size.partial_cmp(&complement) {
        Some(std::cmp::Ordering::Greater) => true,
        Some(std::cmp::Ordering::Equal) => {
            let half_integer = (a / magnitude).abs();
            ((half_integer - 0.5) as u64) & 1 != 0
        }
        // Less, or an unordered comparison against a NaN or an infinity, both
        // of which `%` has already answered for.
        _ => false,
    };

    if take_one_more {
        remainder - magnitude.copysign(remainder)
    } else {
        remainder
    }
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// `FLD m80fp`: the register format, verbatim.
    ///
    /// No conversion, no rounding and no quieting — the SDM's exception table
    /// for `FLD` excludes the double extended-precision source from the
    /// invalid-operation row that the `m32fp` and `m64fp` forms are subject to,
    /// because there is nothing to convert. An unsupported encoding therefore
    /// loads without complaint and is met by whichever instruction next tries to
    /// compute with it.
    fn read_f80(&mut self, inst: &Instruction) -> Result<F80> {
        let addr = self.calculate_memory_address(inst, 0)?;
        let mut bytes = [0u8; 10];
        self.mem_read_with_hooks(addr, &mut bytes)?;
        Ok(F80::from_bytes(bytes))
    }

    /// `FSTP m80fp`: the inverse byte copy. Together with [`Self::read_f80`]
    /// this is an exact round trip, which is what retired the oracle exemption
    /// the two 80-bit memory forms used to hold.
    fn write_f80(&mut self, inst: &Instruction, value: F80) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;
        self.mem_write_with_hooks(addr, &value.to_bytes())
    }

    /// The significand width and rounding direction the control word asks for.
    ///
    /// Read together because every arithmetic operation needs both and because
    /// reading only one is the shape of the bug this whole module was rewritten
    /// to remove: `FCW[9:8]` chooses 24, 53 or 64 significand bits and
    /// `FCW[11:10]` chooses the direction, and an implementation that honors the
    /// direction while pinning the width to 53 is one ulp adrift on 2.18% of
    /// divisions at the control word the FPU powers up in.
    fn x87_rounding(&self) -> (u32, super::RoundingMode) {
        let control_word = self.engine.cpu.fpu.control_word;
        (
            f80::precision_from_control_word(control_word),
            super::RoundingMode::from_x87_control_word(control_word),
        )
    }

    /// Index of the `ST(i)` operand of a register-form x87 instruction.
    fn sti_index(inst: &Instruction) -> u8 {
        inst.op_register(0).number() as u8
    }

    /// Apply the exception rules a memory operand is subject to, and return the
    /// value the FPU actually sees along with whether the source was denormal.
    ///
    /// A signalling NaN raises the invalid-operation exception and — masked,
    /// which is the only way this engine runs — is *converted to a quiet NaN*
    /// before use, so a load followed by a store does not give back the bits it
    /// was handed.
    ///
    /// The denormal-operand exception is *reported* rather than raised here,
    /// because whether it gets recorded depends on the instruction. The x87
    /// exception classes have a precedence (Intel SDM Vol. 1, 8.5): invalid
    /// operation is detected first, and an instruction that signals it does not
    /// also signal denormal. FLD can never hit that — a denormal is not a NaN —
    /// but a compare or an arithmetic operation with one NaN operand and one
    /// denormal operand does, and the hardware sets IE alone there.
    ///
    /// `exponent_bits` and `significand_bits` describe the *source* format, not
    /// the stack's: a single-precision denormal is a perfectly ordinary double
    /// once widened, so the classification has to happen before the conversion.
    fn note_load_exceptions(
        &mut self,
        bits: u64,
        exponent_bits: u32,
        significand_bits: u32,
    ) -> (u64, bool) {
        let significand = bits & ((1u64 << significand_bits) - 1);
        let exponent = (bits >> significand_bits) & ((1u64 << exponent_bits) - 1);
        let quiet_bit = 1u64 << (significand_bits - 1);

        if exponent == (1 << exponent_bits) - 1 && significand != 0 && significand & quiet_bit == 0
        {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
            return (bits | quiet_bit, false);
        }
        (bits, exponent == 0 && significand != 0)
    }

    pub(crate) fn execute_fld(&mut self, inst: &Instruction) -> Result<()> {
        let value = match inst.code() {
            Code::Fld_m32fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                let bits = self.read_memory_sized(addr, 4)? as u32 as u64;
                let (bits, denormal) = self.note_load_exceptions(bits, 8, 23);
                self.record_denormal(denormal);
                F80::from_f32_bits(bits as u32)
            }
            Code::Fld_m64fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                let bits = self.read_memory_sized(addr, 8)?;
                let (bits, denormal) = self.note_load_exceptions(bits, 11, 52);
                self.record_denormal(denormal);
                F80::from_f64(f64::from_bits(bits))
            }
            Code::Fld_m80fp => self.read_f80(inst)?,
            // FLD ST(i) resolves its source against the *current* TOP, before
            // the push moves it.
            Code::Fld_sti => self.engine.cpu.fpu.read_st(Self::sti_index(inst)),
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FLD encoding: {:?}",
                    code
                )));
            }
        };
        self.engine.cpu.fpu.push(value);
        Ok(())
    }

    /// FLD1 / FLDZ / FLDPI / FLDL2E / FLDL2T / FLDLG2 / FLDLN2: push a constant.
    ///
    /// The five irrational ones are 80-bit constants in the hardware's own ROM,
    /// so they are given here as the bit patterns the register holds rather than
    /// as `f64`s widened — which is what an `f64` stack could not do, and what
    /// makes `FLDPI; FSTP m80fp` give back the eleven low significand bits the
    /// architecture says it should.
    pub(crate) fn execute_fld_const(&mut self, value: F80) -> Result<()> {
        self.engine.cpu.fpu.push(value);
        Ok(())
    }

    /// FST / FSTP: store ST(0), popping afterwards for the P forms.
    ///
    /// `FSTPNCE` (`DD D8+i`, undocumented) is `FSTP ST(i)` with the "no check
    /// for exceptions" the name expands to, and it shares this handler. That
    /// sharing is a claim about the check rather than about the store: this
    /// engine masks all six exceptions at `FNINIT` and models no mechanism for
    /// delivering an unmasked one — the same exclusion `execute_fwait`
    /// documents — so there is no check here for `FSTPNCE` to be skipping, and
    /// the two are the same instruction under that assumption. Measured on the
    /// host, `fstpnce st(1)` moves ST(0)'s value into ST(1) and pops, leaving
    /// exactly the TOP and tag word `fstp st(1)` leaves.
    pub(crate) fn execute_fst(&mut self, inst: &Instruction) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);

        let pops = match inst.code() {
            Code::Fst_m32fp | Code::Fst_m64fp | Code::Fst_sti => false,
            Code::Fstp_m32fp
            | Code::Fstp_m64fp
            | Code::Fstp_m80fp
            | Code::Fstp_sti
            | Code::Fstp_sti_DFD0
            | Code::Fstp_sti_DFD8
            | Code::Fstpnce_sti => true,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FST/FSTP encoding: {:?}",
                    code
                )));
            }
        };

        // **The store is a second rounding, and it is the one that mattered.** The
        // register is 64 significand bits wide whatever `m32fp` or `m64fp` can
        // hold, so narrowing here rounds a value that was already rounded once
        // when it was computed. Doing it under the control word's direction, on
        // the register's own bits, is what reproduces the hardware; computing in
        // an `f64` and copying the bits out reproduced only the second half.
        let (_, mode) = self.x87_rounding();
        // **A narrowing store signals invalid operation for two operands the
        // 80-bit store does not**: a signalling NaN, which it quiets on the way
        // out, and an unsupported encoding, which has no narrower counterpart at
        // all and goes out as the destination format's indefinite. `FSTP m80fp`
        // does neither — at that width there is nothing to convert, so the bytes
        // pass through and no exception is defined for them.
        //
        // Both operands became reachable when the stack stopped being an `f64`:
        // `FLD m64fp` quiets a signalling NaN on the way in, so before
        // `FLD m80fp` existed there was no way to get one onto the stack.
        if matches!(
            inst.code(),
            Code::Fst_m32fp | Code::Fstp_m32fp | Code::Fst_m64fp | Code::Fstp_m64fp
        ) && (value.is_signalling() || value.is_unsupported())
        {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }
        match inst.code() {
            Code::Fst_m32fp | Code::Fstp_m32fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, value.to_ieee_bits(8, 23, mode), 4)?;
            }
            Code::Fst_m64fp | Code::Fstp_m64fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, value.to_ieee_bits(11, 52, mode), 8)?;
            }
            Code::Fstp_m80fp => self.write_f80(inst, value)?,
            // The destination is resolved before the pop, exactly as for FLD.
            _ => {
                let index = Self::sti_index(inst);
                self.engine.cpu.fpu.write_st(index, value);
            }
        }

        if pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    /// FILD: push a signed integer from memory onto the FPU stack.
    ///
    /// Exact at every width, the 64-bit one included: a 64-bit significand holds
    /// every `i64`. It did **not** used to be — an `f64` holds 53 bits, so
    /// `FILD m64int` of anything past `2^53` rounded on the way in, which was
    /// the same root cause as the `m80fp` round trip and is closed by the same
    /// change.
    pub(crate) fn execute_fild(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;
        let value = match inst.code() {
            Code::Fild_m16int => {
                F80::from_i64(self.read_memory_sized(addr, 2)? as u16 as i16 as i64)
            }
            Code::Fild_m32int => {
                F80::from_i64(self.read_memory_sized(addr, 4)? as u32 as i32 as i64)
            }
            Code::Fild_m64int => F80::from_i64(self.read_memory_sized(addr, 8)? as i64),
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FILD encoding: {:?}",
                    code
                )));
            }
        };
        self.engine.cpu.fpu.push(value);
        Ok(())
    }

    /// FIST / FISTP: round ST(0) to an integer and store it, popping for the
    /// P forms.
    ///
    /// The out-of-range answer is `float_to_int_checked`'s, shared with the SSE
    /// conversions: the integer indefinite rather than a saturated value when
    /// the result does not fit. At 16 bits that indefinite is `0x8000`, which
    /// is why the width has to reach the conversion rather than being applied
    /// to a 32-bit answer afterwards.
    ///
    /// Rounding follows the x87 control-word RC field (bits 10-11), the x87
    /// analogue of the MXCSR RC the SSE conversions honor. That mode is the
    /// only thing this passes to
    /// [`store_st0_as_integer`](Self::store_st0_as_integer), which `FISTTP`
    /// shares — so the conversion, the invalid-operation flag and the store
    /// have one encoding between the three instructions rather than two.
    pub(crate) fn execute_fist(&mut self, inst: &Instruction) -> Result<()> {
        let (width, pops) = match inst.code() {
            Code::Fist_m16int => (2usize, false),
            Code::Fist_m32int => (4, false),
            Code::Fistp_m16int => (2, true),
            Code::Fistp_m32int => (4, true),
            Code::Fistp_m64int => (8, true),
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FIST/FISTP encoding: {:?}",
                    code
                )));
            }
        };

        let mode = super::RoundingMode::from_x87_control_word(self.engine.cpu.fpu.control_word);
        self.store_st0_as_integer(inst, width, mode)?;

        if pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    /// Convert ST(0) to a `width`-byte integer under `mode` and store it,
    /// raising invalid operation if it did not fit. Shared by `FIST`, `FISTP`
    /// and `FISTTP`, which differ only in the rounding mode they pass and in
    /// whether they pop afterwards.
    ///
    /// **The overflow test belongs to the conversion, not to its result.**
    /// [`float_to_int_checked`](super::float_to_int_checked) reports whether
    /// the value was representable, because the integer indefinite this family
    /// stores on overflow is also a legal in-range answer — `0x8000` at
    /// `m16int` is both — so no inspection of the stored bits can tell the two
    /// apart. Asking instead whether truncation changed the value, which is
    /// what this did until the oracle started reading `FNSTSW` after an integer
    /// store, mistakes a fractional source for an out-of-range one: `-32768.5`
    /// rounds in range to `-32768` and the host signals nothing, while this
    /// engine raised IE. The precision exception the host *does* raise there is
    /// not modelled — see [`FPU_SW_INVALID`]'s note.
    fn store_st0_as_integer(
        &mut self,
        inst: &Instruction,
        width: usize,
        mode: super::RoundingMode,
    ) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);
        let (stored, invalid) = value.to_int_checked((width * 8) as u32, mode);
        // The indefinite value is the masked response to that invalid
        // operation — the same pairing FLD makes for a signalling NaN.
        if invalid {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }

        let addr = self.calculate_memory_address(inst, 0)?;
        self.write_memory_sized(addr, stored as u64, width)
    }

    /// FISTTP: truncate ST(0) toward zero, store the integer, and pop.
    ///
    /// **The rounding-control field is not consulted, and that is the whole
    /// reason the instruction exists.** SSE3 added it so a C compiler could
    /// emit `(int)x` without the `FNSTCW` / `FLDCW` / `FISTP` / `FLDCW` round
    /// trip that setting RC to truncate and putting it back had cost since the
    /// 8087. So this shares `FIST`'s conversion but pins the mode to
    /// [`RoundingMode::Zero`](super::RoundingMode::Zero) rather than reading
    /// `from_x87_control_word` — the one line that separates the two handlers,
    /// and the one an implementation copied from `FIST` gets wrong invisibly
    /// under the default round-to-nearest, where a great many values round and
    /// truncate to the same integer.
    ///
    /// The pop is unconditional: there is no non-popping form, unlike
    /// `FIST`/`FISTP`.
    ///
    /// Out of range is `float_to_int_checked`'s answer, the integer indefinite,
    /// not a saturated value — see [`execute_fist`](Self::execute_fist), whose note
    /// on why the width has to reach the conversion applies here unchanged.
    ///
    /// The precision exception (PE) an inexact store raises is not modelled,
    /// and truncation makes it the common case rather than the rare one: every
    /// source with a fraction sets it on the hardware and nothing here. In
    /// company with the rest of the status word's arithmetic flags — see
    /// [`FPU_SW_INVALID`]'s note — and measured, it is one of the two bits
    /// `integer_stores_through_the_status_word` has to mask out.
    pub(crate) fn execute_fisttp(&mut self, inst: &Instruction) -> Result<()> {
        let width = match inst.code() {
            Code::Fisttp_m16int => 2usize,
            Code::Fisttp_m32int => 4,
            Code::Fisttp_m64int => 8,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FISTTP encoding: {:?}",
                    code
                )));
            }
        };

        self.store_st0_as_integer(inst, width, super::RoundingMode::Zero)?;

        self.engine.cpu.fpu.pop();
        Ok(())
    }

    /// The signed integer an `m16int` / `m32int` operand denotes, as the `f64`
    /// the stack works in.
    ///
    /// Both widths convert exactly, so nothing is lost here — unlike `FILD
    /// m64int`, which has no counterpart in this family: the integer-operand
    /// arithmetic and comparison are defined at word and doubleword only.
    ///
    /// The width comes from `memory_size()` rather than from the `Code`,
    /// because every caller has already matched the `Code` and rejected
    /// everything that is not one of these encodings; a size other than 2 or 4
    /// cannot reach here.
    fn int_source(&mut self, inst: &Instruction) -> Result<F80> {
        let addr = self.calculate_memory_address(inst, 0)?;
        Ok(F80::from_i64(match inst.memory_size().size() {
            2 => self.read_memory_sized(addr, 2)? as u16 as i16 as i64,
            _ => self.read_memory_sized(addr, 4)? as u32 as i32 as i64,
        }))
    }

    /// FIADD / FIMUL / FISUB / FISUBR / FIDIV / FIDIVR: combine ST(0) with a
    /// signed integer from memory, writing ST(0).
    ///
    /// These are the float forms with an integer source, and they share
    /// [`x87_binary`] with them so the NaN rules cannot drift apart: an integer
    /// operand is never a NaN, so the only NaN in play is ST(0)'s, and the
    /// larger-significand tie-break degenerates to "propagate ST(0), quieted".
    /// What is left that can produce a NaN is an invalid operation on two
    /// non-NaN operands — `inf - inf`, `0 * inf`, `0 / 0`, `inf / inf` — and
    /// its masked answer is the QNaN indefinite rather than whatever the host's
    /// arithmetic happened to return.
    ///
    /// The reversed forms swap the operands and nothing else, exactly as
    /// `FSUBR` and `FDIVR` do; keeping that a flag rather than two more
    /// arithmetic paths is what stops `FISUB`/`FISUBR` from having anywhere to
    /// hide.
    ///
    /// No denormal-operand exception is reported: neither source can be one.
    /// The integer is exact by construction, and ST(0) is a register, which in
    /// the hardware's 80-bit format holds every `f64` — subnormals included —
    /// as an ordinary normal. That is the same argument `FpuState::tag_for`
    /// makes, and the one `fpu_source` already makes for register operands.
    ///
    /// The zero-divide exception `FIDIV`/`FIDIVR` raise on a nonzero numerator
    /// over zero is not modelled, in company with the rest of the status word's
    /// arithmetic flags — see [`FPU_SW_INVALID`]'s note.
    ///
    /// **What the oracle does and does not hold here.** `FIDIVR` used to have a
    /// handler of its own in `system.rs` that computed `int / ST(0)` with bare
    /// Rust arithmetic and wrote no status word; this replaces it. Measured,
    /// the two agree on every *value*: swapping `x87_binary` out for the bare
    /// form leaves `integer_arithmetic` green over 240,000 comparisons, because
    /// `DIVSD`'s masked invalid response is the same QNaN indefinite and its
    /// NaN quieting matches x87's whenever at most one operand is a NaN — which
    /// an integer source guarantees. The difference is the IE flag, and the
    /// differential suite may not read the status word after arithmetic at all
    /// (PE is set by most inexact results and is not modelled). So sharing
    /// `x87_binary` is a one-encoding-of-the-rule choice rather than something
    /// a divergence forced, and it is recorded as such rather than as a fix.
    pub(crate) fn execute_fpu_int_arith(&mut self, inst: &Instruction) -> Result<()> {
        use Code::*;
        let (op, reversed) = match inst.code() {
            Fiadd_m16int | Fiadd_m32int => (FpuOp::Add, false),
            Fimul_m16int | Fimul_m32int => (FpuOp::Mul, false),
            Fisub_m16int | Fisub_m32int => (FpuOp::Sub, false),
            Fisubr_m16int | Fisubr_m32int => (FpuOp::Sub, true),
            Fidiv_m16int | Fidiv_m32int => (FpuOp::Div, false),
            Fidivr_m16int | Fidivr_m32int => (FpuOp::Div, true),
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported x87 integer arithmetic encoding: {:?}",
                    code
                )));
            }
        };

        let source = self.int_source(inst)?;
        let dst = self.engine.cpu.fpu.read_st(0);
        let (a, b) = if reversed {
            (source, dst)
        } else {
            (dst, source)
        };
        let (precision, mode) = self.x87_rounding();
        let result = x87_binary(a, b, |x, y| match op {
            FpuOp::Add => f80::add(x, y, precision, mode),
            FpuOp::Sub => f80::sub(x, y, precision, mode),
            FpuOp::Mul => f80::mul(x, y, precision, mode),
            FpuOp::Div => f80::div(x, y, precision, mode),
        });

        if dst.is_signalling() || dst.is_unsupported() || (!dst.is_nan() && result.is_nan()) {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }

        self.engine.cpu.fpu.write_st(0, result);
        Ok(())
    }

    /// FICOM / FICOMP: compare ST(0) against a signed integer from memory and
    /// report through the status word's condition codes, popping for the P
    /// form.
    ///
    /// The unordered answer — C3, C2 and C0 all set — is the one that hides. It
    /// needs a NaN, and no integer operand can be one, so it can only arrive
    /// through ST(0); a roster of finite stack values answers "less" or
    /// "greater" every time and cannot tell an implementation that collapsed
    /// the unordered case into one of those from a correct one.
    /// [`compare_condition_codes`] is shared with `FCOM`, so there is one
    /// encoding of that table rather than two, and `integer_compares` in the
    /// differential suite is what feeds it NaNs.
    ///
    /// Like `FCOM` and unlike `FUCOM`, *any* NaN is an invalid operation here:
    /// the integer comparison has no unordered form.
    ///
    /// Stack underflow — `FICOM` with ST(0) empty, whose answer is C3, C2 and
    /// C0 all set with the stack-fault flag — is not modelled, in company with
    /// every other stack fault in this engine, exactly as
    /// [`execute_ftst`](Self::execute_ftst) records for itself.
    pub(crate) fn execute_ficom(&mut self, inst: &Instruction) -> Result<()> {
        let pops = match inst.code() {
            Code::Ficom_m16int | Code::Ficom_m32int => false,
            Code::Ficomp_m16int | Code::Ficomp_m32int => true,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FICOM encoding: {:?}",
                    code
                )));
            }
        };

        let source = self.int_source(inst)?;
        let top = self.engine.cpu.fpu.read_st(0);
        let codes = compare_condition_codes(top, source);

        self.write_condition_codes(codes);
        if top.is_nan() || top.is_unsupported() {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }

        if pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    /// FTST: compare ST(0) against `+0.0`, reporting through the same condition
    /// codes `FCOM` writes and signalling invalid operation on any NaN.
    ///
    /// `-0.0` compares *equal* to `+0.0`, which is IEEE-754's rule and the
    /// hardware's; an implementation that looked at the sign bit would answer
    /// "less" for it.
    ///
    /// Stack underflow — `FTST` with ST(0) empty, whose answer is C3, C2 and C0
    /// all set with the stack-fault flag — is not modelled, in company with
    /// every other stack fault in this engine.
    pub(crate) fn execute_ftst(&mut self) -> Result<()> {
        let top = self.engine.cpu.fpu.read_st(0);
        let codes = compare_condition_codes(top, F80::ZERO);
        self.write_condition_codes(codes);
        if top.is_nan() {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }
        Ok(())
    }

    /// FXAM: classify ST(0) into the status word's condition codes.
    ///
    /// C3/C2/C0 carry the class (Intel SDM Vol. 2, FXAM) and C1 carries the
    /// **sign** independently of it — including the sign of a zero, which is
    /// the only thing separating `-0.0` from `+0.0` here.
    ///
    /// ```text
    ///   C3 C2 C0                      C3 C2 C0
    ///    0  0  0   unsupported         0  0  1   NaN
    ///    0  1  0   normal finite       0  1  1   infinity
    ///    1  0  0   zero                1  0  1   empty
    ///    1  1  0   denormal            1  1  1   (unused)
    /// ```
    ///
    /// Two of those rows this engine could not produce at all while the stack
    /// was an `f64`, and both are reachable now:
    ///
    /// * **Unsupported** describes an 80-bit encoding with no `f64` counterpart
    ///   at all — a pseudo-NaN, pseudo-infinity or unnormal, which is to say a
    ///   register whose explicit integer bit disagrees with its exponent. No
    ///   `f64` widens into one; `FLD m80fp`, `FRSTOR` and `FXRSTOR` load them
    ///   verbatim. (A **pseudo**-denormal is not one of these — see
    ///   [`F80::class`](crate::f80::F80::class) — and reports the denormal row.)
    /// * **Denormal** is subtler, and it is still the row a careless
    ///   implementation gets wrong by writing `value.is_subnormal()`. The class
    ///   describes the *register*, and extended precision's exponent range is so
    ///   much wider than double's that every finite nonzero `f64` — subnormals
    ///   emphatically included — is an ordinary **normal** number once it is on
    ///   the stack. `FLD m64fp` of `5e-324` followed by `FXAM` reports normal on
    ///   the hardware, not denormal, and that has not changed: the row belongs
    ///   to a register whose *own* exponent field is zero, below `2^-16382`.
    ///   Same argument `FpuState::tag_for` makes for the tag word; the
    ///   differential suite's draws include the smallest and largest `f64`
    ///   denormals, so an `is_subnormal()` implementation dies on the first one.
    ///
    /// Reaching **empty** needs a register the stack has not pushed to, which
    /// no ordinary sequence produces; `FFREE` is how the oracle gets there. The
    /// class comes from the tag word while the sign still comes from the bits
    /// the freed register kept — which is what `FFREE`'s "the tag moves, the
    /// bits underneath do not" buys.
    ///
    /// `FXAM` raises no exception at all, not even for a signalling NaN, which
    /// it reports as NaN without quieting it.
    pub(crate) fn execute_fxam(&mut self) -> Result<()> {
        let fpu = &mut self.engine.cpu.fpu;
        let value = fpu.read_st(0);
        let class = if fpu.tag_of(0) == crate::cpu::FPU_TAG_EMPTY {
            FPU_SW_C3 | FPU_SW_C0
        } else {
            match value.class() {
                Class::Nan => FPU_SW_C0,
                Class::Infinity => FPU_SW_C2 | FPU_SW_C0,
                Class::Zero => FPU_SW_C3,
                Class::Normal => FPU_SW_C2,
                Class::Denormal => FPU_SW_C3 | FPU_SW_C2,
                Class::Unsupported => 0,
            }
        };
        let sign = if value.is_sign_negative() {
            FPU_SW_C1
        } else {
            0
        };
        self.write_condition_codes(class | sign);
        Ok(())
    }

    /// FXTRACT: split ST(0) into its unbiased exponent and its significand,
    /// writing the exponent to ST(0) and then **pushing** the significand — so
    /// the significand ends on top and the exponent is ST(1).
    ///
    /// Both come back as floating-point values: the exponent as the integer it
    /// is, the significand in `[1, 2)` carrying ST(0)'s sign. `FSCALE` over the
    /// pair puts the original back together, which is what the instruction is
    /// for.
    ///
    /// The three special rows each differ from the general case, and a roster
    /// of ordinary values reaches none of them:
    ///
    /// * **±0** — the exponent is `-inf`, the masked result of a zero-divide
    ///   exception. `ZE` is **not** set here, unlike every neighbouring
    ///   handler that raises an exception it does not model — see
    ///   `execute_fpu_int_arith`'s note on `FIDIV`/`FIDIVR`'s zero-divide, in
    ///   company with the rest of the status word's arithmetic flags this
    ///   engine does not track. The significand is the zero itself, sign and
    ///   all.
    /// * **±inf** — the exponent is `+inf` for *either* sign, and the
    ///   significand is the infinity with its own sign. A negative infinity is
    ///   therefore the one input whose two results have different signs.
    /// * **NaN** — both results are the operand, quieted, with invalid
    ///   operation signalled if it was signalling.
    pub(crate) fn execute_fxtract(&mut self) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);
        let (exponent, significand) = match value.class() {
            Class::Nan => {
                let quieted = self.quiet_nan_operand(value);
                (quieted, quieted)
            }
            Class::Unsupported => {
                self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
                (F80::INDEFINITE, F80::INDEFINITE)
            }
            Class::Zero => (F80::NEG_INFINITY, value),
            Class::Infinity => (F80::INFINITY, value),
            Class::Normal | Class::Denormal => value.split_exponent(),
        };
        self.engine.cpu.fpu.write_st(0, exponent);
        self.engine.cpu.fpu.push(significand);
        Ok(())
    }

    /// Read the `ST(i)` operand at `index`, or a 32/64-bit float from memory,
    /// applying the load exception rules a memory operand is subject to.
    fn fpu_source(&mut self, inst: &Instruction, operand: u32) -> Result<(F80, bool)> {
        if inst.op_kind(operand) == iced_x86::OpKind::Register {
            let value = self
                .engine
                .cpu
                .fpu
                .read_st(inst.op_register(operand).number() as u8);
            // A register source is already in the stack's format, and the
            // denormal-operand exception belongs to the *conversion* a memory
            // operand goes through. A register can now genuinely be denormal —
            // below `2^-16382`, reachable through `FLD m80fp` and arithmetic
            // underflow — and DE is still not reported for it, because there was
            // no conversion. The oracle does not read the status word after
            // arithmetic (see `FPU_SW_INVALID`), so this is the SDM's rule
            // rather than a measured one.
            return Ok((value, false));
        }
        // The value is handed back *unquieted*, unlike FLD's. Quieting is what
        // an instruction does to the NaN it has chosen, and the choice is made
        // on the significands as they arrive: a signalling NaN in memory has a
        // smaller significand than the same payload quieted, so quieting it
        // first would change which operand wins. Measured — `fsub st(0),
        // qword` with a quieted NaN on the stack and a signalling one of the
        // same payload in memory returns the stack's, which only happens if the
        // memory operand kept its original significand.
        let addr = self.calculate_memory_address(inst, operand)?;
        Ok(match inst.memory_size().size() {
            4 => {
                let bits = self.read_memory_sized(addr, 4)? as u32 as u64;
                let (_, denormal) = self.note_load_exceptions(bits, 8, 23);
                (F80::from_f32_bits(bits as u32), denormal)
            }
            _ => {
                let bits = self.read_memory_sized(addr, 8)?;
                let (_, denormal) = self.note_load_exceptions(bits, 11, 52);
                (F80::from_f64(f64::from_bits(bits)), denormal)
            }
        })
    }

    /// Record the denormal-operand exception, unless this instruction has
    /// already signalled the invalid-operation exception that outranks it.
    fn record_denormal(&mut self, denormal: bool) {
        if denormal {
            self.engine.cpu.fpu.status_word |= FPU_SW_DENORMAL;
        }
    }

    /// Replace the condition-code field — C0, C1, C2 and C3 — with `codes`,
    /// leaving the rest of the status word untouched.
    ///
    /// C3 is bit 14 and the other three are bits 8-10, so the field is not
    /// contiguous and the clearing mask has to name all four; writing it out at
    /// each site is how one of them ends up clearing three. `FCOM`, `FICOM`,
    /// `FTST` and `FXAM` all replace the whole field in one go and share this.
    /// `FPREM`/`FPREM1` do not: they clear the field and then set the quotient
    /// bits across the rest of the handler, which is a different shape rather
    /// than a fifth copy of this one.
    fn write_condition_codes(&mut self, codes: u16) {
        let fpu = &mut self.engine.cpu.fpu;
        fpu.status_word =
            (fpu.status_word & !(FPU_SW_C0 | FPU_SW_C1 | FPU_SW_C2 | FPU_SW_C3)) | codes;
    }

    /// FCOM/FCOMP/FCOMPP and the unordered FUCOM forms: compare ST(0) against
    /// the source and report through the status word's condition codes.
    ///
    /// The two families differ only in which NaN is an invalid operation. FCOM
    /// signals on *any* NaN; FUCOM signals only on a signalling one, which is
    /// the entire reason it exists — it lets a language compare values that may
    /// be quiet NaNs without raising. The condition codes they write are
    /// identical.
    pub(crate) fn execute_fcom(&mut self, inst: &Instruction) -> Result<()> {
        let ((source, denormal), pops, quiet_ok) = match inst.code() {
            Code::Fcom_m32fp | Code::Fcom_m64fp => (self.fpu_source(inst, 0)?, 0, false),
            Code::Fcomp_m32fp | Code::Fcomp_m64fp => (self.fpu_source(inst, 0)?, 1, false),
            Code::Fcom_st0_sti | Code::Fcom_st0_sti_DCD0 => (self.fpu_source(inst, 1)?, 0, false),
            Code::Fcomp_st0_sti | Code::Fcomp_st0_sti_DCD8 | Code::Fcomp_st0_sti_DED0 => {
                (self.fpu_source(inst, 1)?, 1, false)
            }
            Code::Fcompp => ((self.engine.cpu.fpu.read_st(1), false), 2, false),
            Code::Fucom_st0_sti => (self.fpu_source(inst, 1)?, 0, true),
            Code::Fucomp_st0_sti => (self.fpu_source(inst, 1)?, 1, true),
            Code::Fucompp => ((self.engine.cpu.fpu.read_st(1), false), 2, true),
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FCOM encoding: {:?}",
                    code
                )));
            }
        };

        let top = self.engine.cpu.fpu.read_st(0);
        let codes = compare_condition_codes(top, source);
        let invalid = if quiet_ok {
            top.is_signalling()
                || source.is_signalling()
                || top.is_unsupported()
                || source.is_unsupported()
        } else {
            top.is_nan() || source.is_nan() || top.is_unsupported() || source.is_unsupported()
        };
        self.write_condition_codes(codes);
        if invalid {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        } else {
            self.record_denormal(denormal);
        }

        for _ in 0..pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    /// FCOMI/FCOMIP/FUCOMI/FUCOMIP: the same comparison, reported in EFLAGS
    /// instead of the status word, so the result reaches a conditional jump
    /// without a round trip through AX.
    ///
    /// ZF/PF/CF take the arrangement COMISS uses, and OF, SF and AF are
    /// *cleared* — the same rule, and the same trap, as `set_comparison_flags`.
    pub(crate) fn execute_fcomi(&mut self, inst: &Instruction) -> Result<()> {
        let (pops, quiet_ok) = match inst.code() {
            Code::Fcomi_st0_sti => (0, false),
            Code::Fcomip_st0_sti => (1, false),
            Code::Fucomi_st0_sti => (0, true),
            Code::Fucomip_st0_sti => (1, true),
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FCOMI encoding: {:?}",
                    code
                )));
            }
        };

        let (source, denormal) = self.fpu_source(inst, 1)?;
        let top = self.engine.cpu.fpu.read_st(0);

        use crate::cpu::Flags;
        self.engine
            .cpu
            .rflags
            .remove(Flags::ZF | Flags::CF | Flags::PF | Flags::OF | Flags::SF | Flags::AF);
        match top.partial_cmp_ieee(source) {
            Some(std::cmp::Ordering::Greater) => {}
            Some(std::cmp::Ordering::Less) => self.engine.cpu.rflags.insert(Flags::CF),
            Some(std::cmp::Ordering::Equal) => self.engine.cpu.rflags.insert(Flags::ZF),
            None => self
                .engine
                .cpu
                .rflags
                .insert(Flags::ZF | Flags::CF | Flags::PF),
        }

        if if quiet_ok {
            top.is_signalling()
                || source.is_signalling()
                || top.is_unsupported()
                || source.is_unsupported()
        } else {
            top.is_nan() || source.is_nan() || top.is_unsupported() || source.is_unsupported()
        } {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        } else {
            self.record_denormal(denormal);
        }

        for _ in 0..pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    /// FADD/FSUB/FSUBR/FMUL/FDIV/FDIVR in all their forms.
    ///
    /// Every one of them is "combine two operands and write the first", and the
    /// only things that vary are which stack slot is the destination, where the
    /// second operand comes from, whether the operands are swapped, and whether
    /// the stack is popped afterwards. Decoding those four out of the `Code` up
    /// front leaves one path through the arithmetic itself.
    pub(crate) fn execute_fpu_arith(&mut self, inst: &Instruction) -> Result<()> {
        use Code::*;
        let (op, reversed) = match inst.code() {
            Fadd_m32fp | Fadd_m64fp | Fadd_st0_sti | Fadd_sti_st0 | Faddp_sti_st0 => {
                (FpuOp::Add, false)
            }
            Fmul_m32fp | Fmul_m64fp | Fmul_st0_sti | Fmul_sti_st0 | Fmulp_sti_st0 => {
                (FpuOp::Mul, false)
            }
            Fsub_m32fp | Fsub_m64fp | Fsub_st0_sti | Fsub_sti_st0 | Fsubp_sti_st0 => {
                (FpuOp::Sub, false)
            }
            Fsubr_m32fp | Fsubr_m64fp | Fsubr_st0_sti | Fsubr_sti_st0 | Fsubrp_sti_st0 => {
                (FpuOp::Sub, true)
            }
            Fdiv_m32fp | Fdiv_m64fp | Fdiv_st0_sti | Fdiv_sti_st0 | Fdivp_sti_st0 => {
                (FpuOp::Div, false)
            }
            Fdivr_m32fp | Fdivr_m64fp | Fdivr_st0_sti | Fdivr_sti_st0 | Fdivrp_sti_st0 => {
                (FpuOp::Div, true)
            }
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported x87 arithmetic encoding: {:?}",
                    code
                )));
            }
        };

        // The memory forms take ST(0) as their destination and have one
        // operand; the register forms name both, destination first.
        let (dst_index, source, denormal, pops) = match inst.code() {
            Fadd_m32fp | Fadd_m64fp | Fmul_m32fp | Fmul_m64fp | Fsub_m32fp | Fsub_m64fp
            | Fsubr_m32fp | Fsubr_m64fp | Fdiv_m32fp | Fdiv_m64fp | Fdivr_m32fp | Fdivr_m64fp => {
                let (value, denormal) = self.fpu_source(inst, 0)?;
                (0u8, value, denormal, false)
            }
            Faddp_sti_st0 | Fmulp_sti_st0 | Fsubp_sti_st0 | Fsubrp_sti_st0 | Fdivp_sti_st0
            | Fdivrp_sti_st0 => {
                let (value, denormal) = self.fpu_source(inst, 1)?;
                (inst.op_register(0).number() as u8, value, denormal, true)
            }
            _ => {
                let (value, denormal) = self.fpu_source(inst, 1)?;
                (inst.op_register(0).number() as u8, value, denormal, false)
            }
        };

        let dst = self.engine.cpu.fpu.read_st(dst_index);
        // A reversed form swaps the operands and nothing else. The NaN rule is
        // symmetric under that swap — it picks by significand, not by position
        // — so applying it to the swapped pair is the same answer.
        let (a, b) = if reversed {
            (source, dst)
        } else {
            (dst, source)
        };
        // **Precision control decides the width, and it is the whole defect.**
        // The hardware computes into a 64-bit significand under a 15-bit
        // exponent and the store rounds again; `f80::add` and friends do the
        // first of those two roundings, `execute_fst` the second.
        let (precision, mode) = self.x87_rounding();
        let result = x87_binary(a, b, |x, y| match op {
            FpuOp::Add => f80::add(x, y, precision, mode),
            FpuOp::Sub => f80::sub(x, y, precision, mode),
            FpuOp::Mul => f80::mul(x, y, precision, mode),
            FpuOp::Div => f80::div(x, y, precision, mode),
        });

        // A *quiet* NaN operand is not an invalid operation — it propagates
        // silently, which is the whole point of quieting. What signals is a
        // signalling operand, or a NaN appearing out of operands that were not
        // NaNs, which can only be `inf - inf`, `0 * inf`, `0 / 0` or `inf / inf`.
        let invalid = dst.is_signalling()
            || source.is_signalling()
            || dst.is_unsupported()
            || source.is_unsupported()
            || (!dst.is_nan() && !source.is_nan() && result.is_nan());
        if invalid {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        } else {
            self.record_denormal(denormal);
        }

        self.engine.cpu.fpu.write_st(dst_index, result);
        if pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    pub(crate) fn execute_fldcw(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;
        self.engine.cpu.fpu.control_word = self.read_memory_sized(addr, 2)? as u16;
        Ok(())
    }

    pub(crate) fn execute_fnstsw(&mut self, inst: &Instruction) -> Result<()> {
        let status = self.engine.cpu.fpu.status_word_with_top() as u64;
        match inst.code() {
            // FNSTSW AX writes only AX; the upper half of EAX is preserved.
            Code::Fnstsw_AX | Code::Fstsw_AX => {
                self.engine.cpu.write_reg(Register::AX, status);
                Ok(())
            }
            Code::Fnstsw_m2byte | Code::Fstsw_m2byte => {
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, status, 2)
            }
            code => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported FNSTSW encoding: {:?}",
                code
            ))),
        }
    }

    /// Fill `image[..layout.len]` with the FPU environment, at the offsets
    /// [`EnvironmentLayout`] names.
    ///
    /// Every byte of the image is written, reserved fields included, so the
    /// result does not depend on what the buffer held first. Those reserved
    /// fields go out as **zero**, which this host does not do — it writes
    /// `0xFFFF` into the upper half of each 32-bit state slot — and neither
    /// answer is more correct than the other, so `tests/differential/x87.rs`
    /// blanks them before comparing rather than pinning one CPU's choice. The
    /// FPU data pointer and both selectors go out as zero too, for the harder
    /// reason that this engine tracks neither.
    fn store_x87_environment(&self, layout: EnvironmentLayout, image: &mut [u8]) {
        let fpu = &self.engine.cpu.fpu;
        image[..layout.len].fill(0);
        image[0..2].copy_from_slice(&fpu.control_word.to_le_bytes());
        image[layout.status..layout.status + 2]
            .copy_from_slice(&fpu.status_word_with_top().to_le_bytes());
        image[layout.tag..layout.tag + 2].copy_from_slice(&fpu.tag_word.to_le_bytes());

        let pointer = fpu.last_instruction_pointer.to_le_bytes();
        let at = layout.instruction_pointer;
        image[at..at + layout.pointer_width].copy_from_slice(&pointer[..layout.pointer_width]);
    }

    /// Read an FPU environment back out of `image`, the exact inverse of
    /// [`Self::store_x87_environment`], and return the **stored tag word** so a
    /// caller that also loads registers can re-apply it after they land.
    ///
    /// TOP travels inside the status word's bits 11-13 and is split back out
    /// here, which has to happen before any `ST(i)` is written — `ST(i)` is only
    /// defined relative to TOP. The tag word is installed through
    /// `FpuState::load_tag_word`, which explains why storing it verbatim would
    /// be wrong; `FRSTOR` calls that a second time once the register values are
    /// in place, since the tags it derives depend on them.
    ///
    /// The status word is taken as the image gives it. The hardware does not
    /// quite: bits 7 (ES) and 15 (B) are *derived* from the exception flags and
    /// masks rather than loaded, so a host that is handed `0xFFFF` reports
    /// `0x7F7F` back. This engine models neither bit anywhere — it never sets
    /// them — so the two agree on every image whose ES and B are clear, which is
    /// every image a real `FNSTENV`/`FNSAVE` on either engine ever wrote. See
    /// the gap list in `tests/differential/x87.rs`.
    fn load_x87_environment(&mut self, layout: EnvironmentLayout, image: &[u8]) -> u16 {
        let at = layout.status;
        let status_word = u16::from_le_bytes([image[at], image[at + 1]]);
        let at = layout.tag;
        let tag_word = u16::from_le_bytes([image[at], image[at + 1]]);
        let mut pointer = [0u8; 8];
        let at = layout.instruction_pointer;
        pointer[..layout.pointer_width].copy_from_slice(&image[at..at + layout.pointer_width]);

        let fpu = &mut self.engine.cpu.fpu;
        fpu.control_word = u16::from_le_bytes([image[0], image[1]]);
        fpu.top = ((status_word >> 11) & 7) as u8;
        fpu.status_word = status_word & !0x3800;
        fpu.last_instruction_pointer = u64::from_le_bytes(pointer);
        fpu.load_tag_word(tag_word);
        tag_word
    }

    /// FNSTENV: write the FPU environment image, then mask every
    /// floating-point exception (Intel SDM Vol. 2 "FSTENV").
    ///
    /// The two image sizes are [`ENVIRONMENT_32`] and [`ENVIRONMENT_16`], which
    /// is where the field offsets live and where the argument for their being a
    /// table rather than a flag is made.
    pub(crate) fn execute_fnstenv(&mut self, inst: &Instruction) -> Result<()> {
        let layout = match inst.code() {
            Code::Fnstenv_m28byte => ENVIRONMENT_32,
            Code::Fnstenv_m14byte => ENVIRONMENT_16,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FNSTENV encoding: {:?}",
                    code
                )));
            }
        };

        let addr = self.calculate_memory_address(inst, 0)?;
        let mut image = [0u8; ENVIRONMENT_MAX];
        self.store_x87_environment(layout, &mut image);
        self.mem_write_with_hooks(addr, &image[..layout.len])?;

        self.engine.cpu.fpu.control_word |= 0x3F;
        Ok(())
    }

    /// FLDENV: load the FPU environment — control, status and tag words and the
    /// instruction pointer — and **leave the eight data registers exactly as
    /// they were**.
    ///
    /// That is the whole difference between this and `FRSTOR`, and it is not
    /// visible in a test whose registers happen to hold what the image claims.
    /// Demonstrated on the host: build a stack, `FLDENV` an environment naming a
    /// different TOP, and the value the new `ST(0)` reports is the one that was
    /// already in that physical register — not a slot from the image, and not
    /// zero. `load_environment_leaves_the_stack_registers_alone` in
    /// `tests/differential/x87.rs` is that sequence, at both image sizes.
    ///
    /// The tag word is a consequence of the registers rather than a copy of the
    /// image's: `FpuState::load_tag_word` keeps only empty-against-not-empty
    /// and re-derives the rest from the values that stayed put, which is what
    /// the hardware does and is measured there.
    pub(crate) fn execute_fldenv(&mut self, inst: &Instruction) -> Result<()> {
        let layout = match inst.code() {
            Code::Fldenv_m28byte => ENVIRONMENT_32,
            Code::Fldenv_m14byte => ENVIRONMENT_16,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FLDENV encoding: {:?}",
                    code
                )));
            }
        };

        let addr = self.calculate_memory_address(inst, 0)?;
        let mut image = [0u8; ENVIRONMENT_MAX];
        self.mem_read_with_hooks(addr, &mut image[..layout.len])?;
        self.load_x87_environment(layout, &image);
        Ok(())
    }

    /// FNSAVE: write the environment **and** the eight data registers, then
    /// initialise the FPU exactly as `FNINIT` does (Intel SDM Vol. 2 "FSAVE").
    ///
    /// The second half is the one that gets forgotten, and a test that only
    /// reads the saved image back cannot see it missing. Measured on the host:
    /// `fldcw 0x0300; fnsave; fnstcw` reports `0x037F`, and an `FNSTENV` after
    /// the save reports status word 0, tag word `0xFFFF` and FIP 0 whatever the
    /// stack held a moment earlier. `save_writes_the_whole_state_and_reinitialises`
    /// in `tests/differential/x87.rs` reads the environment back after the save
    /// for exactly that reason.
    ///
    /// What the re-initialisation does *not* do is clear the registers. Measured
    /// too: two `FNSAVE`s in a row write the same eight slots, the second one
    /// out of registers the first had already tagged empty. That is why this
    /// calls [`Self::reset_x87`] — `FNINIT`'s state — rather than
    /// [`Self::initialize_x87_state`], which zeroes them and belongs to
    /// `XRSTOR`'s initial *configuration*.
    ///
    /// The register slots are 10 bytes each in `ST(0)`..`ST(7)` order — see
    /// [`SAVE_REGISTER_BYTES`] for why they are not `FXSAVE`'s.
    pub(crate) fn execute_fnsave(&mut self, inst: &Instruction) -> Result<()> {
        let layout = match inst.code() {
            Code::Fnsave_m108byte => ENVIRONMENT_32,
            Code::Fnsave_m94byte => ENVIRONMENT_16,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FNSAVE encoding: {:?}",
                    code
                )));
            }
        };

        let addr = self.calculate_memory_address(inst, 0)?;
        let mut image = [0u8; SAVE_MAX];
        self.store_x87_environment(layout, &mut image);
        for i in 0..8usize {
            let at = layout.len + i * 10;
            let value = self.engine.cpu.fpu.read_st(i as u8);
            image[at..at + 10].copy_from_slice(&value.to_bytes());
        }
        self.mem_write_with_hooks(addr, &image[..layout.len + SAVE_REGISTER_BYTES])?;

        self.reset_x87();
        Ok(())
    }

    /// FRSTOR: read back what [`Self::execute_fnsave`] wrote — environment and
    /// all eight data registers — at exactly the offsets that handler fills.
    ///
    /// The tag word is applied twice on purpose. `load_x87_environment` installs
    /// it once so TOP is in place before any `ST(i)` is named, and again here
    /// once the values have landed, because the tag a not-empty slot ends up
    /// with is derived from the value in it and the values were not there the
    /// first time. Measured: an image whose tag word says `0x000F` — two empty,
    /// six live — over slots holding one 1.5 and five zeros comes back as
    /// `0x554F`, which is those two empties plus one `valid` and five `zero`
    /// tags that no image field carried.
    pub(crate) fn execute_frstor(&mut self, inst: &Instruction) -> Result<()> {
        let layout = match inst.code() {
            Code::Frstor_m108byte => ENVIRONMENT_32,
            Code::Frstor_m94byte => ENVIRONMENT_16,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FRSTOR encoding: {:?}",
                    code
                )));
            }
        };

        let addr = self.calculate_memory_address(inst, 0)?;
        let mut image = [0u8; SAVE_MAX];
        let len = layout.len + SAVE_REGISTER_BYTES;
        self.mem_read_with_hooks(addr, &mut image[..len])?;

        let tag_word = self.load_x87_environment(layout, &image);
        for i in 0..8u8 {
            let at = layout.len + i as usize * 10;
            let bytes: [u8; 10] = image[at..at + 10].try_into().expect("ten bytes");
            self.engine.cpu.fpu.write_st(i, F80::from_bytes(bytes));
        }
        self.engine.cpu.fpu.load_tag_word(tag_word);
        Ok(())
    }

    /// FBSTP: round `ST(0)` to an integer, store it as an 80-bit packed decimal,
    /// and pop.
    ///
    /// Eighteen BCD digits, two per byte, least significant byte first, and a
    /// whole byte of sign on top — so **negative zero is representable**, and a
    /// roster of positive values cannot see a sign bug at all.
    ///
    /// Three things here are not what an implementation reaches for by default,
    /// and all three were measured on the host rather than read off:
    ///
    /// * **The value is rounded first, by the control word's RC field** — not
    ///   truncated. On this host `-2.5` stores `3` under round-down and `2`
    ///   under round-to-nearest, and `0.5` stores `1` under round-up and `0`
    ///   otherwise.
    /// * **A value that does not fit stores [`BCD_INDEFINITE`] and raises
    ///   `IE`.** It does not saturate to eighteen nines and it does not wrap.
    ///   `1e18`, `-1e18`, both infinities and every NaN all take this path.
    /// * **The pop happens either way**, indefinite included.
    ///
    /// The precision exception this raises on an inexact rounding is not
    /// modelled, in company with the rest of the status word's arithmetic flags
    /// — see [`FPU_SW_INVALID`]'s note. `IE` is set, because it is how a guest
    /// learns the store failed rather than succeeded; no oracle case reads it
    /// back, for the same reason none reads the status word after arithmetic,
    /// so it is modelled from the SDM and the host measurement rather than
    /// gated. What *is* gated is the indefinite image itself, byte for byte.
    pub(crate) fn execute_fbstp(&mut self, inst: &Instruction) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);
        let mode = super::RoundingMode::from_x87_control_word(self.engine.cpu.fpu.control_word);
        let rounded = value.round_to_integral(mode);
        // The bound is checked on the *integer*, exactly. An `f64` could not do
        // that -- eighteen nines round up to `1e18` in it -- so this test used
        // to be an inexact `< 1e18` with a paragraph explaining which values it
        // let through by accident. `to_int_checked` reports the magnitude and
        // whether it fitted, and eighteen digits fit in a `u64` with room.
        let (magnitude, overflowed) = rounded.to_int_checked(64, super::RoundingMode::Zero);
        let fits = !overflowed && magnitude.unsigned_abs() < BCD_LIMIT;

        let image = if fits {
            let mut remaining = magnitude.unsigned_abs();
            let mut bytes = [0u8; 10];
            for byte in bytes[..9].iter_mut() {
                *byte = (remaining % 10) as u8 | (((remaining / 10) % 10) as u8) << 4;
                remaining /= 100;
            }
            // The sign comes off the *rounded* value, which is what carries it
            // through the cases where the digits are all zero: rounding a
            // negative operand can only produce a negative result or a negative
            // zero, never a positive one, so -0.4 under round-to-nearest lands
            // on -0.0 and stores the 0x80 the hardware stores. Reading the sign
            // off the magnitude instead — after `abs()` — loses every one of
            // them, and `fbstp -0.5 rc=nearest` is the pinned case that says so.
            if rounded.is_sign_negative() {
                bytes[9] = 0x80;
            }
            bytes
        } else {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
            BCD_INDEFINITE
        };

        let addr = self.calculate_memory_address(inst, 0)?;
        self.mem_write_with_hooks(addr, &image)?;
        self.engine.cpu.fpu.pop();
        Ok(())
    }

    /// FBLD: push the value an 80-bit packed decimal denotes.
    ///
    /// The digits are read **as they are found**, and that is not a shortcut.
    /// `FBSTP` cannot produce a nibble above 9, but nothing stops a program
    /// handing one to `FBLD`, and the hardware does not reject it: measured on
    /// this host, a low byte of `0x0A` loads 10, `0x0F` loads 15 and `0xFF`
    /// loads 165 — each of them exactly the positional sum
    /// `sum(nibble[i] * 10^i)` with no validation and no exception. The load of
    /// the *indefinite* encoding is the same rule and is the sharpest check of
    /// it: [`BCD_INDEFINITE`] — seven zero bytes, then `C0 FF FF` — comes back
    /// as `-1.662e18`, which is exactly
    /// `-(12·10^15 + 15·10^16 + 15·10^17)`: the `C` and the four `F`s read as
    /// digits, with no notice taken of what they were supposed to mean.
    ///
    /// Only bit 7 of the sign byte is consulted; this host loads `0x7F` as
    /// positive and `0xFF` as negative, and stores the sign back as `0x80`.
    ///
    /// The sum cannot overflow: eighteen nibbles of 15 come to
    /// 1,666,666,666,666,666,665, comfortably inside `u64` — and inside the
    /// register's 64-bit significand, so the load is **exact**. It was not while
    /// the stack was an `f64`: 53 bits do not hold eighteen decimal digits, so
    /// anything above 2^53 rounded on the way in, the same root cause as
    /// `FILD m64int` and closed by the same change.
    pub(crate) fn execute_fbld(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;
        let mut bytes = [0u8; 10];
        self.mem_read_with_hooks(addr, &mut bytes)?;

        let mut digits = 0u64;
        for byte in bytes[..9].iter().rev() {
            digits = digits * 100 + ((byte >> 4) as u64) * 10 + (byte & 0x0F) as u64;
        }
        let value = F80::from_u64_with_sign(digits, bytes[9] & 0x80 != 0);

        self.engine.cpu.fpu.push(value);
        Ok(())
    }

    /// FNENI / FNDISI / FNSETPM: the 287-era control instructions, which every
    /// processor since the 387 executes as no-ops.
    ///
    /// This is a measurement, not a reading. On the host, each of the three
    /// leaves the control word, the status word, the tag word, TOP and all eight
    /// registers bit for bit as it found them — including the case that would
    /// catch the 287 behaviour if any of it survived: `FNDISI` is supposed to
    /// *set* control-word bit 7 and `FNENI` to clear it, and after either one
    /// the control word is unchanged. (Bit 7 is not implemented at all on this
    /// host: `FLDCW` of `0x03FF` reports `0x037F` back.)
    ///
    /// They do not update FIP either, which puts them in the control subset
    /// alongside `FNSTENV` rather than with `FNOP` —
    /// `updates_fpu_instruction_pointer` in `engine.rs` reflects that, and
    /// `obsolete_287_control_instructions` in `tests/differential/x87.rs` is
    /// what holds both halves of the claim.
    ///
    /// `FNSETPM` was the 287's "set protected mode", and the reason it is here
    /// rather than refused is that the oracle can run it and did: it is
    /// reachable from user code in long mode, and what it does there is nothing.
    pub(crate) fn execute_x87_obsolete_noop(&mut self) -> Result<()> {
        Ok(())
    }

    /// Quiet a NaN operand, flagging invalid-operation first if it was
    /// signalling. Shared by every unary op below that must propagate a NaN
    /// rather than compute through it.
    fn quiet_nan_operand(&mut self, value: F80) -> F80 {
        if value.is_signalling() {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }
        value.quieted()
    }

    /// FSQRT: square root of ST(0), replacing it.
    ///
    /// A negative operand (other than -0, which is its own square root under
    /// IEEE-754) is an invalid operation whose masked result is the QNaN
    /// indefinite, the same pairing every other invalid operation in this
    /// module uses.
    pub(crate) fn execute_fsqrt(&mut self, _inst: &Instruction) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);
        let (precision, mode) = self.x87_rounding();
        let result = if value.is_nan() {
            self.quiet_nan_operand(value)
        } else if value.is_unsupported() || (value.is_sign_negative() && !value.is_zero()) {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
            F80::INDEFINITE
        } else {
            f80::sqrt(value, precision, mode)
        };
        self.engine.cpu.fpu.write_st(0, result);
        Ok(())
    }

    /// FABS / FCHS: clear or flip ST(0)'s sign bit. Per the SDM neither one
    /// raises an exception for any operand, including a signalling NaN, so
    /// the payload — and its signalling bit — passes through untouched.
    pub(crate) fn execute_fabs(&mut self, _inst: &Instruction) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0).abs();
        self.engine.cpu.fpu.write_st(0, value);
        Ok(())
    }

    pub(crate) fn execute_fchs(&mut self, _inst: &Instruction) -> Result<()> {
        let value = -self.engine.cpu.fpu.read_st(0);
        self.engine.cpu.fpu.write_st(0, value);
        Ok(())
    }

    /// FRNDINT: round ST(0) to an integral value, by the control word's RC
    /// field — the same field, and the same decoder, `FIST`/`FISTP` use.
    pub(crate) fn execute_frndint(&mut self, _inst: &Instruction) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);
        let result = if value.is_nan() {
            self.quiet_nan_operand(value)
        } else if value.is_unsupported() {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
            F80::INDEFINITE
        } else {
            let mode = super::RoundingMode::from_x87_control_word(self.engine.cpu.fpu.control_word);
            value.round_to_integral(mode)
        };
        self.engine.cpu.fpu.write_st(0, result);
        Ok(())
    }

    /// FPREM / FPREM1: the remainder of ST(0) divided by ST(1), replacing
    /// ST(0). FPREM's quotient truncates toward zero (the legacy, non-IEEE
    /// form); FPREM1's rounds to nearest with ties to even, which makes it the
    /// IEEE-754 remainder operation.
    ///
    /// # The value
    ///
    /// Both are computed from `fmod` — Rust's `%` on `f64` — rather than from
    /// `a - b * (a / b).trunc()`, and the difference is not stylistic. The
    /// subtraction form is wrong in two ways the hardware is not: `a / b`
    /// rounds, so a quotient just under an integer can round *up* across it and
    /// produce a remainder of the wrong sign; and a remainder of zero comes out
    /// of the cancellation as `+0.0` whatever the dividend's sign was, where
    /// the architecture (and IEEE-754) require the sign of the dividend. The
    /// oracle found the second one on the eleventh draw of `FPREM(-x, -x)`,
    /// where the hardware answers `-0.0` and the subtraction answered `+0.0`.
    ///
    /// `fmod` has neither problem: it is exact, its result carries the sign of
    /// the dividend including for zero, and `|r| < |b|` holds by construction.
    /// `FPREM1` is then the IEEE remainder, which is `fmod` with one further
    /// reduction when the discarded fraction is more than half — see
    /// [`ieee_remainder`].
    ///
    /// # C2, and why it is always 0 here
    ///
    /// The architectural instruction reduces at most 63 binary exponents of
    /// difference per execution. When more remains it leaves a **partial**
    /// remainder in ST(0) and sets C2 to say so, and the caller loops —
    /// `fprem; fnstsw ax; sahf; jp` — until C2 is clear. This engine's stack is
    /// an `f64` and its reduction is a single exact `fmod`, so it always
    /// completes, and C2 = 0 is the *correct* report for that rather than an
    /// approximation of the hardware's. What it does not reproduce is the
    /// hardware's intermediate value on a draw that needed several passes; a
    /// program that reads ST(0) without testing C2 would see the difference,
    /// and such a program is wrong by the SDM's own description. The
    /// differential suite compares the two engines at the end of that loop,
    /// where they answer the same question — see `partial_remainders` in
    /// `tests/differential/x87.rs`.
    ///
    /// # C0, C1, C3
    ///
    /// The three low-order quotient bits (Intel SDM Vol. 1, 8.3.4) are still
    /// tracked, out of the quotient the reduction implies. They are meaningful
    /// while `|ST(0) / ST(1)|` stays under 2^53, which is where an `f64`
    /// quotient is an exact integer — and, not by coincidence, comfortably
    /// inside the range where the hardware also finishes in one pass. Past
    /// that the quotient is not exactly representable here and these three bits
    /// are not claimed to match; they are excluded from the oracle for the same
    /// reason the unmodelled precision and underflow flags are.
    pub(crate) fn execute_fprem(&mut self, inst: &Instruction) -> Result<()> {
        let ieee = matches!(inst.code(), Code::Fprem1);
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);

        // **The one arithmetic handler still computing in `f64`, and it is
        // deliberate.** The reduction is exact for any operand pair an `f64`
        // holds, which is every pair reachable from a memory load; what it
        // cannot see is the low eleven bits of an operand built at 64-bit
        // precision in a register. Moving it onto the 80-bit path means an exact
        // long-division remainder, which is a separate piece of work with its
        // own oracle rows rather than a line of this one. Recorded on
        // `FpuState::st_regs` with the transcendentals, which are in the same
        // position for the same reason.
        let result = x87_binary(st0, st1, |a, b| {
            let (a, b) = (a.to_f64(), b.to_f64());
            F80::from_f64(if ieee { ieee_remainder(a, b) } else { a % b })
        });
        let invalid = st0.is_signalling() || st1.is_signalling();

        let fpu = &mut self.engine.cpu.fpu;
        fpu.status_word &= !(FPU_SW_C0 | FPU_SW_C1 | FPU_SW_C2 | FPU_SW_C3);
        if invalid {
            fpu.status_word |= FPU_SW_INVALID;
        }
        if !st0.is_nan() && !st1.is_nan() {
            let ratio = st0.to_f64() / st1.to_f64();
            let quotient = if ieee {
                ratio.round_ties_even()
            } else {
                ratio.trunc()
            };
            if quotient.is_finite() {
                let bits = quotient.abs() as u64;
                if bits & 1 != 0 {
                    fpu.status_word |= FPU_SW_C1; // Q0
                }
                if bits & 2 != 0 {
                    fpu.status_word |= FPU_SW_C3; // Q1
                }
                if bits & 4 != 0 {
                    fpu.status_word |= FPU_SW_C0; // Q2
                }
            }
        }
        fpu.write_st(0, result);
        Ok(())
    }

    /// FSCALE: ST(0) := ST(0) * 2^trunc(ST(1)), leaving ST(1) in place.
    ///
    /// Built on the same NaN-propagation and invalid-operand rules the
    /// arithmetic ops share (`x87_binary`), plus one correction for an
    /// artifact `2f64.powi` introduces at extreme scales.
    ///
    /// A *finite* scale, however huge, moves zero or infinity by a
    /// well-defined amount that leaves both unchanged: `0 * 2^n` is exactly 0
    /// for any real `n`, and infinity has no finite exponent left to move —
    /// confirmed against the hardware, whose `FSCALE(-inf, -9.2e18)` is still
    /// `-inf`. `powi` cannot see that, because it can only return an `f64`:
    /// past a point it reports even a huge *finite* power of two as the
    /// *float* infinity, an artifact of the return type. Multiplied straight
    /// through, that artifact turns `0 * (huge finite)` into `0 * f64::INFINITY`
    /// — a spurious NaN — and would do the same to an infinite `ST(0)` scaled
    /// far enough negative to underflow the artifact to `0.0`. The special
    /// case below intercepts both before the multiplication ever sees them.
    ///
    /// A genuinely infinite *scale* — `ST(1)` itself ±infinity, so `trunc`
    /// leaves it infinite rather than merely huge — is not an artifact: the
    /// real instruction meets it with the QNaN indefinite too, e.g.
    /// `FSCALE(+inf, -inf)`. That case is left to the plain multiplication,
    /// where `powi` saturates the now-genuinely-unbounded scale to a real
    /// `0.0` or `f64::INFINITY` and the resulting `inf * 0` (or `0 * inf`)
    /// lands on the indefinite the same way the arithmetic ops' own
    /// `inf - inf` does.
    pub(crate) fn execute_fscale(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);
        let (_, mode) = self.x87_rounding();
        let result = x87_binary(st0, st1, |a, b| {
            if b.is_infinite() {
                // A genuinely infinite scale, which is not the same thing as a
                // huge finite one: two-to-the-minus-infinity is zero and
                // two-to-the-infinity is an infinity, so the products
                // `inf * 0` and `0 * inf` appear and are met with the
                // indefinite, exactly as `inf - inf` is.
                return if b.is_sign_negative() {
                    if a.is_infinite() {
                        F80::INDEFINITE
                    } else if a.is_sign_negative() {
                        F80::NEG_ZERO
                    } else {
                        F80::ZERO
                    }
                } else if a.is_zero() {
                    F80::INDEFINITE
                } else if a.is_sign_negative() {
                    F80::NEG_INFINITY
                } else {
                    F80::INFINITY
                };
            }
            // A *finite* scale, however huge, leaves zero and infinity alone:
            // zero times any power of two is exactly zero, and an infinity has
            // no finite exponent left to move. Confirmed against the hardware,
            // whose `FSCALE(-inf, -9.2e18)` is still `-inf`.
            if a.is_zero() || a.is_infinite() {
                return a;
            }
            // Truncation toward zero, and it is not the control word's job: the
            // SDM defines FSCALE's scale factor as `ST(1)` truncated, whatever
            // RC says.
            //
            // **A scale past `i64` saturates toward its own sign, and must.**
            // `to_int_checked` answers an out-of-range magnitude with the
            // integer indefinite — `i64::MIN` — which is a perfectly good
            // answer to the question it was asked and the *opposite* of the
            // right one for a huge positive scale. Taking it at face value
            // turned `FSCALE(1.5e127, 1.5e127)` into a flush to zero where the
            // hardware overflows to infinity; the oracle found it at draw 16.
            let (scale, out_of_range) = b
                .round_to_integral(super::RoundingMode::Zero)
                .to_int_checked(64, super::RoundingMode::Zero);
            let scale = if out_of_range {
                if b.is_sign_negative() {
                    i64::MIN
                } else {
                    i64::MAX
                }
            } else {
                scale
            };
            a.scale_by(scale, mode)
        });
        if st0.is_signalling() || st1.is_signalling() {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }
        self.engine.cpu.fpu.write_st(0, result);
        Ok(())
    }

    /// Note the *invalid-operation* flag for a binary transcendental, under the
    /// same rule `execute_fpu_arith` uses: a quiet NaN operand propagates
    /// silently and does not signal, a signalling one does, and a NaN appearing
    /// out of operands that were not NaNs can only be an invalid operation.
    fn note_transcendental_invalid(&mut self, first: F80, second: F80, result: F80) {
        if first.is_signalling()
            || second.is_signalling()
            || (!first.is_nan() && !second.is_nan() && result.is_nan())
        {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }
    }

    /// F2XM1: ST(0) := 2^ST(0) − 1 (Intel SDM Vol. 2, F2XM1).
    ///
    /// # Precision (shared by every transcendental below)
    ///
    /// The FPU stack is now the architectural 80-bit format, but **the
    /// transcendentals still compute in `f64`** and then widen the answer: Rust
    /// has no 80-bit `exp_m1`, `log2` or `atan2` to call, so a transcendental's
    /// *value* remains a correct `f64` approximation rather than a bit-for-bit
    /// match for a host x87 computing at 64 significand bits. What changed with
    /// the register file is the ordinary arithmetic around them, not this.
    ///
    /// It is the same standing limitation as before and is recorded in the same
    /// place — `FpuState::st_regs` — alongside `FPREM`, which is in this
    /// position for the same reason.
    ///
    /// The **special-value rows** are a different matter, and are not
    /// approximate at all: every case where the architecture names the result --
    /// a NaN, an infinity, a signed zero, the QNaN indefinite for an invalid
    /// operand — is specified exactly, is what a host math library gets wrong
    /// (a library NaN is not the x87 indefinite; `-0.0` survives `sin` but not
    /// the `- 1.0` in `exp2(x) - 1`), and is compared bit for bit against the
    /// hardware by `tests/differential/x87.rs`. That is the same split
    /// `Approx` makes for `RCP*`/`RSQRT*` and the same one the `DPPS` NaN note
    /// records: pin what the architecture pins, and say plainly where it
    /// declines to.
    ///
    /// `F2XM1` is architecturally defined for ST(0) in [-1, +1] and its result
    /// outside that range is *undefined*, so nothing here is claimed about it;
    /// the differential case reduces its operand into the domain with an
    /// `FPREM` against 1.0 rather than pretend otherwise.
    pub(crate) fn execute_f2xm1(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        let result = if st0.is_nan() {
            self.quiet_nan_operand(st0)
        } else {
            // `2^x - 1`, computed as `expm1(x ln 2)` and *not* as
            // `exp2(x) - 1.0`. Subtracting one is exactly the cancellation this
            // instruction exists to avoid: for any `|x|` below about 2^-53,
            // `exp2(x)` is already 1.0 and the subtraction returns a flat zero,
            // throwing away every significant digit of an answer that is
            // approximately `x ln 2`. Measured against the hardware, which
            // answers `-1.43e-308` for an operand near `-1e-304` where the
            // subtraction answered `+0.0`.
            //
            // `expm1` also carries the signed zero through — `exp2(-0.0) - 1.0`
            // is `+0.0`, and the architecture wants `-0.0` — so this needs no
            // separate zero case.
            F80::from_f64((st0.to_f64() * std::f64::consts::LN_2).exp_m1())
        };
        self.engine.cpu.fpu.write_st(0, result);
        Ok(())
    }

    /// FYL2X: compute ST(1) * log2(ST(0)), then pop — so the result ends up in
    /// the new ST(0). See `execute_f2xm1` for the precision note.
    ///
    /// Routed through [`x87_binary`] rather than computed directly, because
    /// every rule that function encodes applies here unchanged and getting them
    /// wrong is invisible on ordinary operands: two NaN operands must resolve
    /// by *significand* and not by whichever one Rust's multiplication happens
    /// to return (measured — the hardware returns ST(0)'s NaN for a pair whose
    /// payloads differ by one, where the plain multiply returned ST(1)'s), and
    /// a NaN produced from non-NaN operands — `log2` of a negative, or zero
    /// times infinity when ST(0) is 1 and ST(1) infinite — is the QNaN
    /// indefinite rather than whatever the host's library produced.
    pub(crate) fn execute_fyl2x(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);
        let result = x87_binary(st0, st1, |x, y| {
            F80::from_f64(y.to_f64() * x.to_f64().log2())
        });
        self.note_transcendental_invalid(st0, st1, result);
        // Write into ST(1) — the slot that becomes ST(0) once the pop discards
        // the old top — then pop.
        self.engine.cpu.fpu.write_st(1, result);
        self.engine.cpu.fpu.pop();
        Ok(())
    }

    /// FYL2XP1: compute ST(1) * log2(ST(0) + 1), then pop. `ln_1p` keeps the
    /// accuracy near ST(0) = 0 that `(st0 + 1.0).log2()` would throw away, then
    /// the divide by `ln 2` converts to base 2. See `execute_f2xm1`, and
    /// `execute_fyl2x` on why this goes through [`x87_binary`].
    pub(crate) fn execute_fyl2xp1(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);
        let result = x87_binary(st0, st1, |x, y| {
            F80::from_f64(y.to_f64() * x.to_f64().ln_1p() / std::f64::consts::LN_2)
        });
        self.note_transcendental_invalid(st0, st1, result);
        self.engine.cpu.fpu.write_st(1, result);
        self.engine.cpu.fpu.pop();
        Ok(())
    }

    /// FPATAN: compute atan2(ST(1), ST(0)), then pop — result in the new
    /// ST(0). See `execute_f2xm1` for the precision note and `execute_fyl2x`
    /// for the NaN rule. `FPATAN` has no restricted domain: every pair of
    /// operands has a defined answer, both infinities included, which is why
    /// `atan2` is the right primitive and `(y / x).atan()` is not.
    pub(crate) fn execute_fpatan(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);
        let result = x87_binary(st0, st1, |x, y| F80::from_f64(y.to_f64().atan2(x.to_f64())));
        self.note_transcendental_invalid(st0, st1, result);
        self.engine.cpu.fpu.write_st(1, result);
        self.engine.cpu.fpu.pop();
        Ok(())
    }

    /// What `FSIN`, `FCOS`, `FSINCOS` and `FPTAN` do with the operand they were
    /// handed, before any of them computes anything.
    ///
    /// The SDM's pseudocode for these reads `IF ST(0) < 2^63 THEN C2 := 0; ...
    /// ELSE C2 := 1`, which taken literally sends an infinite operand down the
    /// out-of-range path and leaves it sitting in ST(0). The same page's
    /// exception table says `#IA` for an infinite source, whose masked response
    /// is the QNaN indefinite — and the two cannot both be right.
    ///
    /// **The hardware settles it in favour of the exception table, and it
    /// draws the line in a third place for NaNs.** Both halves are measured
    /// rather than reasoned, because the two documents disagree:
    ///
    /// * an **infinity** takes the computing path and meets `#IA` there.
    ///   `FCOS` of negative infinity returns `0xFFF8_0000_0000_0000`, the QNaN
    ///   indefinite, not the operand it was given;
    /// * a **NaN** propagates, and the pushing forms push *it* rather than what
    ///   they would normally push. `FPTAN` of a quiet NaN leaves that NaN in
    ///   ST(0) **and** in ST(1) — the oracle caught remu64 pushing the constant
    ///   1.0 on top of it, which is what the computing path does and what the
    ///   instruction's own description would lead you to write;
    /// * only a **finite** magnitude at or above 2^63 is the "source out of
    ///   range" case, which sets C2, leaves the stack alone and pushes nothing.
    fn trig_operand(&mut self, value: F80) -> TrigOperand {
        if value.is_nan() {
            return TrigOperand::Special(self.quiet_nan_operand(value));
        }
        if value.is_infinite() || value.is_unsupported() {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
            return TrigOperand::Special(F80::INDEFINITE);
        }
        // The range test is on the register, not on a narrowed copy: the bound
        // is `2^63` exactly and an operand a hair under it must not round up
        // across the line on its way to an `f64`.
        if value
            .abs()
            .partial_cmp_ieee(F80::new(false, 16383 + 63, 1 << 63))
            == Some(std::cmp::Ordering::Less)
        {
            TrigOperand::InRange(value.to_f64())
        } else {
            TrigOperand::OutOfRange
        }
    }

    /// Clear or set C2, the "source operand out of range" report the
    /// trigonometric reductions share.
    fn set_trig_c2(&mut self, out_of_range: bool) {
        if out_of_range {
            self.engine.cpu.fpu.status_word |= FPU_SW_C2;
        } else {
            self.engine.cpu.fpu.status_word &= !FPU_SW_C2;
        }
    }

    /// FSIN: ST(0) := sin(ST(0)) when the operand is in range, clearing C2;
    /// otherwise the argument reduction cannot run, so ST(0) is left unchanged
    /// and C2 is set. See [`Self::trig_operand`] for what "in range" means and
    /// `execute_f2xm1` for the precision note.
    pub(crate) fn execute_fsin(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        match self.trig_operand(st0) {
            TrigOperand::InRange(value) => {
                self.engine.cpu.fpu.write_st(0, F80::from_f64(value.sin()))
            }
            TrigOperand::Special(value) => self.engine.cpu.fpu.write_st(0, value),
            TrigOperand::OutOfRange => {
                self.set_trig_c2(true);
                return Ok(());
            }
        }
        self.set_trig_c2(false);
        Ok(())
    }

    /// FCOS: ST(0) := cos(ST(0)), under the same range rule and C2 handling as
    /// FSIN.
    pub(crate) fn execute_fcos(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        match self.trig_operand(st0) {
            TrigOperand::InRange(value) => {
                self.engine.cpu.fpu.write_st(0, F80::from_f64(value.cos()))
            }
            TrigOperand::Special(value) => self.engine.cpu.fpu.write_st(0, value),
            TrigOperand::OutOfRange => {
                self.set_trig_c2(true);
                return Ok(());
            }
        }
        self.set_trig_c2(false);
        Ok(())
    }

    /// FSINCOS: ST(0) := sin(ST(0)), then push cos of the original, leaving
    /// ST(0) = cos and ST(1) = sin, and clear C2; out of range leaves the stack
    /// untouched and sets C2. A NaN or infinite operand still pushes — it takes
    /// the ordinary path with the special value standing in for both results.
    pub(crate) fn execute_fsincos(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        match self.trig_operand(st0) {
            TrigOperand::InRange(value) => {
                self.engine.cpu.fpu.write_st(0, F80::from_f64(value.sin()));
                self.engine.cpu.fpu.push(F80::from_f64(value.cos()));
            }
            TrigOperand::Special(value) => {
                self.engine.cpu.fpu.write_st(0, value);
                self.engine.cpu.fpu.push(value);
            }
            TrigOperand::OutOfRange => {
                self.set_trig_c2(true);
                return Ok(());
            }
        }
        self.set_trig_c2(false);
        Ok(())
    }

    /// FPTAN: ST(0) := tan(ST(0)), then push the constant 1.0, leaving
    /// ST(0) = 1.0 and ST(1) = tan, and clear C2; out of range leaves the stack
    /// untouched and sets C2.
    ///
    /// The special-value path pushes the NaN — or the indefinite — rather than
    /// the 1.0, so both slots come back carrying it. That is measured, not
    /// deduced; see [`Self::trig_operand`].
    pub(crate) fn execute_fptan(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        match self.trig_operand(st0) {
            TrigOperand::InRange(value) => {
                self.engine.cpu.fpu.write_st(0, F80::from_f64(value.tan()));
                self.engine.cpu.fpu.push(F80::ONE);
            }
            TrigOperand::Special(value) => {
                self.engine.cpu.fpu.write_st(0, value);
                self.engine.cpu.fpu.push(value);
            }
            TrigOperand::OutOfRange => {
                self.set_trig_c2(true);
                return Ok(());
            }
        }
        self.set_trig_c2(false);
        Ok(())
    }

    /// FCMOVcc: move `ST(i)` into `ST(0)` when the *integer* condition holds,
    /// and do nothing at all when it does not (Intel SDM Vol. 2, FCMOVcc).
    ///
    /// The conditions are read out of EFLAGS, not out of the FPU status word,
    /// which is the whole point of the family: `FCOMI` leaves its answer in
    /// CF/ZF/PF and an `FCMOVcc` then acts on it without a round trip through
    /// `FNSTSW AX` and `SAHF`. Only CF, ZF and PF are consulted — there is no
    /// signed member of this family, because the values being selected between
    /// were compared as floats and `FCOMI`'s three-bit answer has no SF or OF
    /// in it.
    ///
    /// The SDM leaves C0, C2 and C3 **undefined** after an `FCMOVcc` and
    /// defines C1 only for the stack-underflow case this engine does not
    /// model, so the status word is left exactly as it was. That is also why
    /// the differential cases for this family read the moved value back and
    /// never read `FNSTSW`: an undefined bit compared against hardware is
    /// noise, not a finding.
    pub(crate) fn execute_fcmovcc(&mut self, inst: &Instruction) -> Result<()> {
        use crate::cpu::Flags;
        let flags = self.engine.cpu.rflags;
        let (cf, zf, pf) = (
            flags.contains(Flags::CF),
            flags.contains(Flags::ZF),
            flags.contains(Flags::PF),
        );
        let condition = match inst.code() {
            Code::Fcmovb_st0_sti => cf,
            Code::Fcmove_st0_sti => zf,
            Code::Fcmovbe_st0_sti => cf || zf,
            Code::Fcmovu_st0_sti => pf,
            Code::Fcmovnb_st0_sti => !cf,
            Code::Fcmovne_st0_sti => !zf,
            Code::Fcmovnbe_st0_sti => !cf && !zf,
            Code::Fcmovnu_st0_sti => !pf,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FCMOVcc encoding: {:?}",
                    code
                )));
            }
        };

        if condition {
            // Operand 0 is the fixed ST(0) destination; operand 1 names the
            // source, the same way FXCH's does.
            let value = self
                .engine
                .cpu
                .fpu
                .read_st(inst.op_register(1).number() as u8);
            self.engine.cpu.fpu.write_st(0, value);
        }
        Ok(())
    }

    /// FNOP: architecturally a no-op. It still updates FIP, which is why it is
    /// in `updates_fpu_instruction_pointer` rather than being dispatched to
    /// `Ok(())` inline — the `fnstenv` GetEIP idiom can see the difference.
    pub(crate) fn execute_fnop(&mut self) -> Result<()> {
        Ok(())
    }

    /// WAIT / FWAIT: check for pending *unmasked* floating-point exceptions and
    /// take them here rather than at the next x87 instruction.
    ///
    /// This engine masks all six exceptions at `FNINIT` and models no mechanism
    /// for delivering an unmasked one — `tests/differential/x87.rs` records
    /// that as a deliberate exclusion, since an unmasked invalid operation
    /// inside the oracle's stub would take the test process down. With nothing
    /// to deliver, the architectural behaviour here *is* to do nothing.
    ///
    /// It is not a decorative arm. `9B` is a prefix-shaped byte that the
    /// assembler emits ahead of the FN-forms to make `FSTENV`, `FSTCW`,
    /// `FSTSW`, `FCLEX`, `FINIT` and `FSAVE` out of `FNSTENV`, `FNSTCW` and
    /// friends, and the decoder hands it over as its own instruction. Without
    /// this arm every one of those waiting forms halts the run on its first
    /// byte, having executed nothing — which is how the probe found it, since
    /// no list of "missing x87 instructions" names `WAIT`.
    ///
    /// FIP is deliberately *not* updated: WAIT is one of the control
    /// instructions the SDM excludes from that (Vol. 1, 8.1.8).
    pub(crate) fn execute_fwait(&mut self) -> Result<()> {
        Ok(())
    }

    /// FXCH: swap ST(0) and ST(i) — values and tags both, which `write_st`
    /// gives for free since a tag is only ever a function of the value it
    /// describes.
    pub(crate) fn execute_fxch(&mut self, inst: &Instruction) -> Result<()> {
        let index = inst.op_register(1).number() as u8;
        let fpu = &mut self.engine.cpu.fpu;
        let a = fpu.read_st(0);
        let b = fpu.read_st(index);
        fpu.write_st(0, b);
        fpu.write_st(index, a);
        Ok(())
    }

    /// The FPU's power-up state: control word `0x037F`, status and tag words
    /// clear, TOP zero — and **FIP zero**, which is the part a reading of
    /// "FNINIT resets the FPU" does not obviously include.
    ///
    /// Measured: `fninit; fldz; fninit; fnstenv` reports FIP 0, not the address
    /// of the `FLDZ`, and so does the same sequence with `FNSAVE` in place of
    /// the second `FNINIT`. That matters here because it is the one piece of
    /// state the `FNSTENV` GetEIP idiom reads, so an engine that kept a stale
    /// FIP across an `FNINIT` would hand a packer the wrong address.
    ///
    /// The eight data registers are deliberately left alone: two `FNSAVE`s in a
    /// row write the same eight slots on the host, so the re-initialisation
    /// retags them without clearing them. [`Self::initialize_x87_state`] is the
    /// other one, and says why it differs.
    fn reset_x87(&mut self) {
        let fpu = &mut self.engine.cpu.fpu;
        fpu.control_word = 0x037F;
        fpu.status_word = 0;
        fpu.tag_word = 0xFFFF;
        fpu.top = 0;
        fpu.last_instruction_pointer = 0;
    }

    /// FNINIT: reset the FPU to its power-up state. See [`Self::reset_x87`],
    /// which `FNSAVE`'s tail shares so the two cannot drift.
    pub(crate) fn execute_fninit(&mut self) -> Result<()> {
        self.reset_x87();
        Ok(())
    }

    /// FNCLEX: clear the exception flags (IE, DE, ZE, OE, UE, PE), the
    /// stack-fault bit, the exception-summary bit **and the busy bit** —
    /// status word bits 0-7 *and bit 15* — leaving TOP and the condition codes
    /// alone.
    ///
    /// **Bit 15 was missing, and a hand-written test pinned the wrong answer.**
    /// The SDM's FCLEX/FNCLEX operation is
    /// `FPUStatusWord[0:7] <- 0; FPUStatusWord[15] <- 0` — nine bits, not
    /// eight. `x87_state_test.rs` set the status word to `0xFFFF` and asserted
    /// `0xFF00`, where the architecture answers `0x7F00`, and this comment said
    /// "bits 0-7" so all three agreed with each other and with nothing else.
    ///
    /// It is reachable rather than theoretical: `FXRSTOR` and `FRSTOR` load bit
    /// 15 straight out of the image (both mask only `0x3800`), and `FNSTSW` and
    /// `FXSAVE` hand it back, so a guest that restores a busy state and clears
    /// it reads the bit back set.
    ///
    /// The differential oracle cannot catch this — `differential/x87.rs`
    /// excludes FNCLEX deliberately — which is exactly why it survived. Found
    /// by the review of the BMI batch, which went looking for the same shape of
    /// defect after three of four hand-written BMI flag tests turned out to
    /// assert the bug rather than the architecture.
    pub(crate) fn execute_fnclex(&mut self) -> Result<()> {
        self.engine.cpu.fpu.status_word &= !0x80FF;
        Ok(())
    }

    /// FDECSTP / FINCSTP: step TOP by one, mod 8, without touching any
    /// register's value or tag.
    pub(crate) fn execute_fdecstp(&mut self) -> Result<()> {
        let fpu = &mut self.engine.cpu.fpu;
        fpu.top = fpu.top.wrapping_sub(1) & 7;
        Ok(())
    }

    pub(crate) fn execute_fincstp(&mut self) -> Result<()> {
        let fpu = &mut self.engine.cpu.fpu;
        fpu.top = (fpu.top + 1) & 7;
        Ok(())
    }

    /// FFREE: mark ST(i) empty without disturbing its value — the tag moves,
    /// the bits underneath do not.
    ///
    /// `FFREEP` (`DF /0`, undocumented but universally implemented) is the same
    /// thing followed by a pop, which is why it shares this handler rather than
    /// getting one that could disagree about the free. Measured on the host with
    /// a three-deep stack at TOP 5: `ffreep st(1)` leaves TOP at 6 and the tag
    /// word at `0x3FFF` — physical 5 empty from the pop *and* physical 6 empty
    /// from the free — while the value in each of them is still there for a
    /// later `FNSAVE` to write out.
    pub(crate) fn execute_ffree(&mut self, inst: &Instruction) -> Result<()> {
        let index = Self::sti_index(inst);
        let fpu = &mut self.engine.cpu.fpu;
        let physical = fpu.st_index(index);
        fpu.tag_word |= crate::cpu::FPU_TAG_EMPTY << (physical * 2);
        if inst.code() == Code::Ffreep_sti {
            fpu.pop();
        }
        Ok(())
    }

    /// Fill the x87 half of a 512-byte legacy save image — the bytes
    /// [`X87_LEGACY_CONTROL_AREA`] and [`X87_LEGACY_REGISTER_AREA`] name, and
    /// only those. MXCSR at 24-31 and the XMM slots from 160 are the *SSE*
    /// state component's, and are left exactly as the caller had them, which
    /// is what lets `XSAVEC64` honour a request for one component without the
    /// other.
    ///
    /// The eight ST slots go out in `ST(i)` order — the stack's logical order,
    /// the one FSAVE and FSTENV use — while the abridged tag byte at +4 is per
    /// *physical* register, matching `FpuState::tag_word` with no reindexing.
    /// Every byte in the two ranges is written, padding and reserved bytes
    /// included, so the result does not depend on what the buffer held first.
    pub(crate) fn store_x87_legacy_state(&self, image: &mut [u8; 512]) {
        let fpu = &self.engine.cpu.fpu;

        // The abridged FTW packs one bit per physical register: clear when
        // that register's two-bit tag is 11 (empty), set otherwise — the
        // "zero" and "special" tags both count as "not empty" here.
        let mut abridged_tag = 0u8;
        for i in 0..8u16 {
            if (fpu.tag_word >> (i * 2)) & 0b11 != 0b11 {
                abridged_tag |= 1 << i;
            }
        }

        image[0..2].copy_from_slice(&fpu.control_word.to_le_bytes());
        image[2..4].copy_from_slice(&fpu.status_word_with_top().to_le_bytes());
        image[4] = abridged_tag;
        // Byte 5 is reserved, and 6-23 are FOP/FIP/FDP: this engine tracks
        // neither an opcode nor either pointer, so they go out as zero.
        image[5..24].fill(0);

        for i in 0..8usize {
            let off = 32 + i * 16;
            image[off..off + 10].copy_from_slice(&fpu.read_st(i as u8).to_bytes());
            // Bytes 10-15 of each slot are the MMX alias's unused padding.
            image[off + 10..off + 16].fill(0);
        }
    }

    /// Load the x87 half of a 512-byte legacy save image: the exact inverse of
    /// [`Self::store_x87_legacy_state`], reading only the bytes that function
    /// writes and touching no SSE state.
    ///
    /// TOP travels inside FSW bits 11-13, so it is split back out into
    /// `FpuState::top` and masked out of the stored status word — and that has
    /// to happen *before* the ST slots are loaded, since "ST(i)" is only
    /// defined relative to TOP. The abridged tag byte says no more than
    /// empty-or-not; the two-bit tags are rebuilt from the values by
    /// `write_st`, and the empty ones are put back afterwards, or a restored
    /// image would claim eight live registers whatever it was saved from.
    pub(crate) fn load_x87_legacy_state(&mut self, image: &[u8; 512]) {
        let status_word = u16::from_le_bytes([image[2], image[3]]);
        let abridged_tag = image[4];

        let fpu = &mut self.engine.cpu.fpu;
        fpu.control_word = u16::from_le_bytes([image[0], image[1]]);
        fpu.top = ((status_word >> 11) & 7) as u8;
        fpu.status_word = status_word & !0x3800;
        for i in 0..8u8 {
            let off = 32 + i as usize * 16;
            let bytes: [u8; 10] = image[off..off + 10].try_into().expect("ten bytes");
            fpu.write_st(i, F80::from_bytes(bytes));
        }
        for physical in 0..8u16 {
            if (abridged_tag >> physical) & 1 == 0 {
                fpu.tag_word |= crate::cpu::FPU_TAG_EMPTY << (physical * 2);
            }
        }
    }

    /// The x87 state component's *initial configuration*, which `XRSTOR` loads
    /// for a component whose XSTATE_BV bit is clear (Intel SDM Vol. 1 Table
    /// 13-1): control word `0x037F`, status and tag words as `FNINIT` leaves
    /// them — and, unlike `FNINIT`, the eight data registers zeroed. `FNINIT`
    /// only retags them; the initial *configuration* has them empty **and**
    /// zero, which is why this is not `execute_fninit`.
    pub(crate) fn initialize_x87_state(&mut self) {
        self.reset_x87();
        self.engine.cpu.fpu.st_regs = [F80::ZERO; 8];
    }

    /// FXSAVE / FXSAVE64: store x87 FPU, MMX, XMM and MXCSR state to a
    /// 512-byte memory image — the inverse of [`Self::execute_fxrstor`]
    /// below, at the offsets that handler reads. FXSAVE64 differs from
    /// FXSAVE only in the width of the FIP/FDP fields, which this engine
    /// leaves zero either way (it tracks neither an opcode nor a data
    /// pointer), so one body serves both.
    ///
    /// Layout (Intel SDM Vol. 2A "FXSAVE"): FCW/FSW at 0/2, the abridged FTW
    /// at 4, FOP/FIP/FDP left zero at 6-23, MXCSR and its mask at 24/28, the
    /// eight ST/MMX slots at 32 (16-byte stride, each an 80-bit extended
    /// value in its low 10 bytes), and XMM0-XMM15 at 160 (16-byte stride).
    ///
    /// The x87 half of that image is built by
    /// [`Self::store_x87_legacy_state`], which `XSAVEC64` calls too: it is one
    /// layout, and two implementations of one layout drift apart — `XSAVEC64`
    /// used to have the second one, writing a constant control word and no ST
    /// registers at all.
    pub(crate) fn execute_fxsave(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;

        let mut image = [0u8; 512];
        self.store_x87_legacy_state(&mut image);

        image[24..28].copy_from_slice(&self.engine.cpu.mxcsr.to_le_bytes());
        image[28..32].copy_from_slice(&MXCSR_MASK.to_le_bytes());

        let count = self.fxsave_xmm_registers();
        for (i, reg) in XMM_REGISTERS.into_iter().take(count).enumerate() {
            let value = self.engine.cpu.try_read_xmm(reg)?;
            let off = 160 + i * 16;
            image[off..off + 16].copy_from_slice(&value.to_le_bytes());
        }

        // Outside 64-bit mode the image stops at XMM7: bytes 288-511 are
        // reserved and the processor leaves them as they were. See
        // [`Self::fxsave_xmm_registers`]. In 64-bit mode the whole block is
        // written, the reserved tail as zeros, as it always was.
        let written = if count == 16 { 512 } else { 160 + count * 16 };
        self.mem_write_with_hooks(addr, &image[..written])
    }

    /// How many XMM registers `FXSAVE`/`FXRSTOR` transfer in the engine's
    /// current mode: sixteen in 64-bit mode, **eight outside it**.
    ///
    /// The SDM's rule, and the XSAVE family's (`system.rs`'s
    /// `xsave_vector_registers` is the same function for the same reason):
    /// XMM8-XMM15 are neither saved nor restored in non-64-bit mode, and the
    /// bytes 288-415 that would hold them are left untouched by the save.
    /// Measured on this host by `differential/mode32_residue.rs`'s
    /// `the_legacy_save_area_in_the_mode`: a compatibility-mode `FXSAVE` over
    /// a drawn page left all 128 of those bytes as it found them, in both
    /// save areas, where this handler had written zeros. The row was
    /// twin-covered — the mode-equivalence probe compares remu64 with remu64
    /// and could not see it.
    fn fxsave_xmm_registers(&self) -> usize {
        match self.engine.mode() {
            EngineMode::Mode64 => 16,
            EngineMode::Mode32 | EngineMode::Mode16 => 8,
        }
    }

    /// FXRSTOR / FXRSTOR64: reload x87 FPU, XMM and MXCSR state from the
    /// 512-byte image [`Self::execute_fxsave`] writes, at exactly the offsets
    /// that handler fills. FXRSTOR64 differs from FXRSTOR only in the width of
    /// the FIP/FDP fields, which this engine neither writes nor reads, so one
    /// body serves both — and the 64-bit form is the one 64-bit code actually
    /// emits, which is why its absence beside a working `FXRSTOR` mattered.
    ///
    /// # The x87 half, which this used to drop
    ///
    /// The previous implementation restored MXCSR and the XMM registers and
    /// skipped the FPU entirely, so `FXSAVE` followed by `FXRSTOR` silently
    /// lost the whole register stack — a save/restore pair that does not
    /// restore is worse than one that is missing, because the code around it
    /// looks correct. Every piece the SDM puts in the image is restored now:
    ///
    /// FCW at +0, FSW at +2 with TOP inside it, the abridged tag byte at +4
    /// and the eight ST slots at +32 all come back through
    /// [`Self::load_x87_legacy_state`], which `XRSTOR64` calls too — and which
    /// documents how each of them is put back.
    ///
    /// Reading the image as one 512-byte block, rather than as a dozen
    /// separate sized reads, is what makes it the exact inverse of `FXSAVE`'s
    /// single block write: the same bytes, the same hooks, the same one
    /// permission check.
    ///
    /// FXRSTOR touches only the legacy image, which has no room for YMM_Hi128
    /// — per the SDM it does not affect the upper 128 bits of the YMM
    /// registers — so this uses the legacy (preserving) XMM write, the same as
    /// a legacy-SSE instruction but for a different reason: there is no
    /// encoding here to have been VEX.128 in the first place.
    pub(crate) fn execute_fxrstor(&mut self, inst: &Instruction) -> Result<()> {
        if inst.op_count() != 1 || inst.op_kind(0) != iced_x86::OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(
                "FXRSTOR requires a single memory operand".to_string(),
            ));
        }

        let addr = self.calculate_memory_address(inst, 0)?;
        let mut image = [0u8; 512];
        self.mem_read_with_hooks(addr, &mut image)?;

        self.load_x87_legacy_state(&image);

        // Only the bits MXCSR_MASK says this processor implements; the rest of
        // the field is reserved and an image carrying garbage there must not be
        // able to set them. Same constant this handler's inverse *reports* at
        // offset 28, so the claim and the enforcement cannot drift.
        self.engine.cpu.mxcsr =
            u32::from_le_bytes(image[24..28].try_into().expect("four bytes")) & MXCSR_MASK;

        let count = self.fxsave_xmm_registers();
        for (i, reg) in XMM_REGISTERS.into_iter().take(count).enumerate() {
            let off = 160 + i * 16;
            let value =
                u128::from_le_bytes(image[off..off + 16].try_into().expect("sixteen bytes"));
            self.engine.cpu.try_write_xmm_legacy(reg, value)?;
        }

        Ok(())
    }
}
