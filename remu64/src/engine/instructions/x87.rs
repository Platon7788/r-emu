use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{HookManager, Register};
use iced_x86::{Code, Instruction};

/// Exponent bias plus the 63 fractional bits below the explicit integer bit,
/// i.e. the shift between an 80-bit significand and the value it denotes.
const F80_SCALE_BIAS: i32 = 16383 + 63;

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

/// The C3/C2/C0 encoding `FCOM` writes for `a` against `b` (Intel SDM Vol. 2,
/// FCOM): greater is all clear, less is C0, equal is C3, and unordered is all
/// three — which is what makes `sahf` after `fnstsw ax` land the result on
/// CF/ZF/PF in the arrangement the integer conditions already read.
fn compare_condition_codes(a: f64, b: f64) -> u16 {
    match a.partial_cmp(&b) {
        Some(std::cmp::Ordering::Greater) => 0,
        Some(std::cmp::Ordering::Less) => FPU_SW_C0,
        Some(std::cmp::Ordering::Equal) => FPU_SW_C3,
        None => FPU_SW_C0 | FPU_SW_C2 | FPU_SW_C3,
    }
}

/// Widen a single-precision bit pattern to double without quieting a NaN.
///
/// `f32 as f64` compiles to CVTSS2SD, which *sets the quiet bit* on a
/// signalling NaN. That is right for FLD, whose whole job is to quiet one, and
/// wrong for an arithmetic or compare operand, where the significand decides
/// which NaN propagates and quieting it first changes the answer. The
/// non-NaN path is left to the hardware conversion, which is exact.
fn widen_f32_bits(bits: u32) -> f64 {
    const EXPONENT: u32 = 0x7F80_0000;
    const MANTISSA: u32 = 0x007F_FFFF;
    if bits & EXPONENT == EXPONENT && bits & MANTISSA != 0 {
        let sign = (bits as u64 & 0x8000_0000) << 32;
        return f64::from_bits(sign | 0x7FF0_0000_0000_0000 | ((bits & MANTISSA) as u64) << 29);
    }
    f32::from_bits(bits) as f64
}

/// Is this value a signalling NaN, as the FPU stack holds it?
fn is_signalling(value: f64) -> bool {
    value.is_nan() && value.to_bits() & (1u64 << 51) == 0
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
fn x87_binary(first: f64, second: f64, op: impl FnOnce(f64, f64) -> f64) -> f64 {
    const SIGNIFICAND: u64 = (1u64 << 52) - 1;
    let quiet = |v: f64| f64::from_bits(v.to_bits() | (1u64 << 51));

    match (first.is_nan(), second.is_nan()) {
        (true, true) => {
            let (a, b) = (
                first.to_bits() & SIGNIFICAND,
                second.to_bits() & SIGNIFICAND,
            );
            match b.cmp(&a) {
                std::cmp::Ordering::Greater => quiet(second),
                std::cmp::Ordering::Less => quiet(first),
                std::cmp::Ordering::Equal if first.is_sign_positive() => quiet(first),
                std::cmp::Ordering::Equal => quiet(second),
            }
        }
        (true, false) => quiet(first),
        (false, true) => quiet(second),
        // Neither source is a NaN, so a NaN result can only be an invalid
        // operation — `inf - inf`, `0 * inf`, `0 / 0`, `inf / inf` — whose
        // answer is the QNaN indefinite rather than whatever the host produced.
        (false, false) => {
            let result = op(first, second);
            if result.is_nan() {
                f64::from_bits(0xFFF8_0000_0000_0000)
            } else {
                result
            }
        }
    }
}

/// Decode the 80-bit extended-precision format into the f64 the FPU stack holds.
///
/// Layout: a 64-bit significand carrying an *explicit* integer bit, then a
/// 15-bit biased exponent and a sign bit. Significand bits beyond f64's 53 are
/// rounded away and out-of-range exponents saturate — inherent to storing the
/// stack as f64, not specific to this conversion.
fn f80_to_f64(bytes: [u8; 10]) -> f64 {
    let significand = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let sign_exponent = u16::from_le_bytes([bytes[8], bytes[9]]);
    let sign = if sign_exponent & 0x8000 != 0 {
        -1.0
    } else {
        1.0
    };
    let exponent = (sign_exponent & 0x7FFF) as i32;

    if exponent == 0x7FFF {
        // A maximal exponent is infinity when only the integer bit is set,
        // and a NaN otherwise.
        return if significand << 1 == 0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        };
    }
    if significand == 0 {
        return sign * 0.0;
    }

    // A zero exponent field denotes the denormal exponent of 1. Apply the
    // scaling in two halves so an exponent that is large but still
    // f64-representable does not overflow the intermediate power of two.
    let scale = if exponent == 0 { 1 } else { exponent } - F80_SCALE_BIAS;
    let half = scale / 2;
    sign * (significand as f64) * 2f64.powi(half) * 2f64.powi(scale - half)
}

/// Encode an f64 into the 80-bit extended-precision format.
fn f64_to_f80(value: f64) -> [u8; 10] {
    let bits = value.to_bits();
    let sign = ((bits >> 63) as u16) << 15;
    let exponent = ((bits >> 52) & 0x7FF) as i32;
    let fraction = bits & 0x000F_FFFF_FFFF_FFFF;

    let (biased, significand) = if exponent == 0x7FF {
        let significand = if fraction == 0 {
            1u64 << 63
        } else {
            (1u64 << 63) | (fraction << 11)
        };
        (0x7FFFu16, significand)
    } else if exponent == 0 && fraction == 0 {
        (0, 0)
    } else if exponent == 0 {
        // f64 denormals are ordinary normals in the wider format: shift the
        // fraction up until its leading 1 reaches the explicit integer bit and
        // pay for it out of the exponent.
        let shift = fraction.leading_zeros() as i32;
        ((F80_SCALE_BIAS - 1074 - shift) as u16, fraction << shift)
    } else {
        (
            (exponent - 1023 + 16383) as u16,
            (1u64 << 63) | (fraction << 11),
        )
    };

    let mut bytes = [0u8; 10];
    bytes[..8].copy_from_slice(&significand.to_le_bytes());
    bytes[8..].copy_from_slice(&(sign | biased).to_le_bytes());
    bytes
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    fn read_f80(&mut self, inst: &Instruction) -> Result<f64> {
        let addr = self.calculate_memory_address(inst, 0)?;
        let mut bytes = [0u8; 10];
        self.mem_read_with_hooks(addr, &mut bytes)?;
        Ok(f80_to_f64(bytes))
    }

    fn write_f80(&mut self, inst: &Instruction, value: f64) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;
        self.mem_write_with_hooks(addr, &f64_to_f80(value))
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
                f32::from_bits(bits as u32) as f64
            }
            Code::Fld_m64fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                let bits = self.read_memory_sized(addr, 8)?;
                let (bits, denormal) = self.note_load_exceptions(bits, 11, 52);
                self.record_denormal(denormal);
                f64::from_bits(bits)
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

    /// FLD1 / FLDZ: push a constant.
    pub(crate) fn execute_fld_const(&mut self, value: f64) -> Result<()> {
        self.engine.cpu.fpu.push(value);
        Ok(())
    }

    /// FST / FSTP: store ST(0), popping afterwards for the P forms.
    pub(crate) fn execute_fst(&mut self, inst: &Instruction) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);

        let pops = match inst.code() {
            Code::Fst_m32fp | Code::Fst_m64fp | Code::Fst_sti => false,
            Code::Fstp_m32fp
            | Code::Fstp_m64fp
            | Code::Fstp_m80fp
            | Code::Fstp_sti
            | Code::Fstp_sti_DFD0
            | Code::Fstp_sti_DFD8 => true,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FST/FSTP encoding: {:?}",
                    code
                )));
            }
        };

        match inst.code() {
            Code::Fst_m32fp | Code::Fstp_m32fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, (value as f32).to_bits() as u64, 4)?;
            }
            Code::Fst_m64fp | Code::Fstp_m64fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                self.write_memory_sized(addr, value.to_bits(), 8)?;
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
    /// The 64-bit form is the one place this engine's `f64` stack shows
    /// through: the architecture converts to an 80-bit significand, which holds
    /// every 64-bit integer exactly, and an `f64` holds only 53 bits. Values
    /// past 2^53 are therefore rounded on the way in. Same root cause as the
    /// m80fp round trip, and documented in the same place.
    pub(crate) fn execute_fild(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;
        let value = match inst.code() {
            Code::Fild_m16int => self.read_memory_sized(addr, 2)? as u16 as i16 as f64,
            Code::Fild_m32int => self.read_memory_sized(addr, 4)? as u32 as i32 as f64,
            Code::Fild_m64int => self.read_memory_sized(addr, 8)? as i64 as f64,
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
    /// The out-of-range answer is `float_to_int`'s, shared with the SSE
    /// conversions: the integer indefinite rather than a saturated value when
    /// the result does not fit. At 16 bits that indefinite is `0x8000`, which
    /// is why the width has to reach the conversion rather than being applied
    /// to a 32-bit answer afterwards.
    ///
    /// Rounding follows the x87 control-word RC field (bits 10-11), the x87
    /// analogue of the MXCSR RC the SSE conversions honor.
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

        let value = self.engine.cpu.fpu.read_st(0);
        let bits = (width * 8) as u32;
        let mode = super::RoundingMode::from_x87_control_word(self.engine.cpu.fpu.control_word);
        let stored = super::float_to_int(value, bits, mode);
        // An unrepresentable result is an invalid operation, and the indefinite
        // value is its masked response — the same pairing FLD makes for a
        // signalling NaN.
        if stored == super::integer_indefinite(bits) && value != stored as f64 {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }

        let addr = self.calculate_memory_address(inst, 0)?;
        self.write_memory_sized(addr, stored as u64, width)?;

        if pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    /// Read the `ST(i)` operand at `index`, or a 32/64-bit float from memory,
    /// applying the load exception rules a memory operand is subject to.
    fn fpu_source(&mut self, inst: &Instruction, operand: u32) -> Result<(f64, bool)> {
        if inst.op_kind(operand) == iced_x86::OpKind::Register {
            let value = self
                .engine
                .cpu
                .fpu
                .read_st(inst.op_register(operand).number() as u8);
            // A register source is already in the stack's format, where this
            // engine's f64 has no denormal an 80-bit register would have had.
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
                (widen_f32_bits(bits as u32), denormal)
            }
            _ => {
                let bits = self.read_memory_sized(addr, 8)?;
                let (_, denormal) = self.note_load_exceptions(bits, 11, 52);
                (f64::from_bits(bits), denormal)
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
            is_signalling(top) || is_signalling(source)
        } else {
            top.is_nan() || source.is_nan()
        };
        let fpu = &mut self.engine.cpu.fpu;
        fpu.status_word =
            (fpu.status_word & !(FPU_SW_C0 | FPU_SW_C1 | FPU_SW_C2 | FPU_SW_C3)) | codes;
        if invalid {
            fpu.status_word |= FPU_SW_INVALID;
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
        match top.partial_cmp(&source) {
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
            is_signalling(top) || is_signalling(source)
        } else {
            top.is_nan() || source.is_nan()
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
        let result = x87_binary(a, b, |x, y| match op {
            FpuOp::Add => x + y,
            FpuOp::Sub => x - y,
            FpuOp::Mul => x * y,
            FpuOp::Div => x / y,
        });

        // A *quiet* NaN operand is not an invalid operation — it propagates
        // silently, which is the whole point of quieting. What signals is a
        // signalling operand, or a NaN appearing out of operands that were not
        // NaNs, which can only be `inf - inf`, `0 * inf`, `0 / 0` or `inf / inf`.
        let invalid = is_signalling(dst)
            || is_signalling(source)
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

    /// FNSTENV: write the FPU environment image, then mask every
    /// floating-point exception (Intel SDM Vol. 2 "FSTENV").
    ///
    /// The 28-byte 32-bit protected-mode image places CW/SW/TW at +0/+4/+8
    /// and the instruction-pointer offset at +0Ch; the 14-byte 16-bit image
    /// packs them at +0/+2/+4 with the offset at +6. Only the offsets are
    /// meaningful here — the selector and opcode fields are written as zero,
    /// since the engine models neither a descriptor table nor FOP.
    pub(crate) fn execute_fnstenv(&mut self, inst: &Instruction) -> Result<()> {
        let wide = match inst.code() {
            Code::Fnstenv_m28byte => true,
            Code::Fnstenv_m14byte => false,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FNSTENV encoding: {:?}",
                    code
                )));
            }
        };

        let addr = self.calculate_memory_address(inst, 0)?;
        let fpu = &self.engine.cpu.fpu;
        let control_word = fpu.control_word;
        let status_word = fpu.status_word_with_top();
        let tag_word = fpu.tag_word;
        let instruction_pointer = fpu.last_instruction_pointer;

        if wide {
            let mut image = [0u8; 28];
            image[0..2].copy_from_slice(&control_word.to_le_bytes());
            image[4..6].copy_from_slice(&status_word.to_le_bytes());
            image[8..10].copy_from_slice(&tag_word.to_le_bytes());
            image[12..16].copy_from_slice(&(instruction_pointer as u32).to_le_bytes());
            self.mem_write_with_hooks(addr, &image)?;
        } else {
            let mut image = [0u8; 14];
            image[0..2].copy_from_slice(&control_word.to_le_bytes());
            image[2..4].copy_from_slice(&status_word.to_le_bytes());
            image[4..6].copy_from_slice(&tag_word.to_le_bytes());
            image[6..8].copy_from_slice(&(instruction_pointer as u16).to_le_bytes());
            self.mem_write_with_hooks(addr, &image)?;
        }

        self.engine.cpu.fpu.control_word |= 0x3F;
        Ok(())
    }

    /// Quiet a NaN operand, flagging invalid-operation first if it was
    /// signalling. Shared by every unary op below that must propagate a NaN
    /// rather than compute through it.
    fn quiet_nan_operand(&mut self, value: f64) -> f64 {
        if is_signalling(value) {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }
        f64::from_bits(value.to_bits() | (1u64 << 51))
    }

    /// FSQRT: square root of ST(0), replacing it.
    ///
    /// A negative operand (other than -0, which is its own square root under
    /// IEEE-754) is an invalid operation whose masked result is the QNaN
    /// indefinite, the same pairing every other invalid operation in this
    /// module uses.
    pub(crate) fn execute_fsqrt(&mut self, _inst: &Instruction) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);
        let result = if value.is_nan() {
            self.quiet_nan_operand(value)
        } else if value.is_sign_negative() && value != 0.0 {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
            f64::from_bits(0xFFF8_0000_0000_0000)
        } else {
            value.sqrt()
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
        } else {
            let mode = super::RoundingMode::from_x87_control_word(self.engine.cpu.fpu.control_word);
            mode.round(value)
        };
        self.engine.cpu.fpu.write_st(0, result);
        Ok(())
    }

    /// FPREM / FPREM1: partial remainder of ST(0) by ST(1), replacing ST(0).
    /// FPREM's quotient truncates toward zero (the legacy, non-IEEE form);
    /// FPREM1's rounds to nearest with ties to even, which makes it the
    /// IEEE-754 remainder operation.
    ///
    /// The real instruction may need several partial reductions when the
    /// operands' exponents differ by 64 or more, and reports that with C2=1,
    /// leaving the job unfinished for a follow-up FPREM. A single `f64`
    /// division always reduces fully in one step here — there is no wider
    /// exponent range for the gap to hide in — so C2 is always 0; this is the
    /// "at minimum C2" documented as acceptable in lieu of a genuine
    /// multi-step reduction. The three low-order quotient bits (Intel SDM
    /// Vol. 1 8.3.4) are still tracked into C0/C1/C3.
    pub(crate) fn execute_fprem(&mut self, inst: &Instruction) -> Result<()> {
        let ieee = matches!(inst.code(), Code::Fprem1);
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);

        let quotient = |a: f64, b: f64| {
            if ieee {
                (a / b).round_ties_even()
            } else {
                (a / b).trunc()
            }
        };

        let result = x87_binary(st0, st1, |a, b| a - b * quotient(a, b));
        let invalid = is_signalling(st0) || is_signalling(st1);

        let fpu = &mut self.engine.cpu.fpu;
        fpu.status_word &= !(FPU_SW_C0 | FPU_SW_C1 | FPU_SW_C2 | FPU_SW_C3);
        if invalid {
            fpu.status_word |= FPU_SW_INVALID;
        }
        if !st0.is_nan() && !st1.is_nan() {
            let q = quotient(st0, st1);
            if q.is_finite() {
                let bits = q.abs() as u64;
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
        let result = x87_binary(st0, st1, |a, b| {
            let scale = b.trunc();
            if (a == 0.0 || !a.is_finite()) && scale.is_finite() {
                return a;
            }
            // `as i32` saturates rather than panicking or wrapping, which is
            // exactly what turns an out-of-range finite scale, or a genuinely
            // infinite one, into `powi`'s own infinity or zero.
            a * 2f64.powi(scale as i32)
        });
        if is_signalling(st0) || is_signalling(st1) {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
        }
        self.engine.cpu.fpu.write_st(0, result);
        Ok(())
    }

    /// F2XM1: ST(0) := 2^ST(0) − 1 (Intel SDM Vol. 2, F2XM1). Architecturally
    /// defined for ST(0) ∈ [−1, 1]; the value is simply computed here.
    ///
    /// # Precision (shared by every transcendental below)
    ///
    /// remu64 holds the FPU stack as `f64`, not the architectural 80-bit
    /// extended format, so a transcendental *cannot* be bit-for-bit identical
    /// to a host x87 — the hardware computes in 80 bits and then rounds, and
    /// there is no 80-bit intermediate here to round from. These handlers are
    /// therefore correct `f64` approximations via Rust's `std` math, and are
    /// deliberately **not** part of the bit-for-bit differential oracle. They
    /// are validated by hand against the mathematically-correct `f64` value
    /// plus the flag/stack effects — the same accommodation, and for the same
    /// reason, that the `FPREM` C2 case and the `DPPS`/`DPPD` NaN case are
    /// documented under.
    pub(crate) fn execute_f2xm1(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        self.engine.cpu.fpu.write_st(0, st0.exp2() - 1.0);
        Ok(())
    }

    /// FYL2X: compute ST(1) * log2(ST(0)), then pop — so the result ends up in
    /// the new ST(0). See `execute_f2xm1` for the f64-vs-80-bit precision note.
    pub(crate) fn execute_fyl2x(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);
        // Write into ST(1) — the slot that becomes ST(0) once the pop discards
        // the old top — then pop.
        self.engine.cpu.fpu.write_st(1, st1 * st0.log2());
        self.engine.cpu.fpu.pop();
        Ok(())
    }

    /// FYL2XP1: compute ST(1) * log2(ST(0) + 1), then pop. `ln_1p` keeps the
    /// accuracy near ST(0) = 0 that `(st0 + 1.0).log2()` would throw away, then
    /// the divide by `ln 2` converts to base 2. See `execute_f2xm1`.
    pub(crate) fn execute_fyl2xp1(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);
        self.engine
            .cpu
            .fpu
            .write_st(1, st1 * st0.ln_1p() / std::f64::consts::LN_2);
        self.engine.cpu.fpu.pop();
        Ok(())
    }

    /// FPATAN: compute atan2(ST(1), ST(0)), then pop — result in the new ST(0).
    /// See `execute_f2xm1` for the precision note.
    pub(crate) fn execute_fpatan(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        let st1 = self.engine.cpu.fpu.read_st(1);
        self.engine.cpu.fpu.write_st(1, st1.atan2(st0));
        self.engine.cpu.fpu.pop();
        Ok(())
    }

    /// FSIN: ST(0) := sin(ST(0)) when the operand is in range, clearing C2;
    /// otherwise the argument reduction cannot run, so ST(0) is left unchanged
    /// and C2 is set to report "source out of range" (Intel SDM Vol. 2, FSIN).
    /// The range is `|ST(0)| < 2^63`. See `execute_f2xm1` for the precision note.
    pub(crate) fn execute_fsin(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        if st0.abs() < 2f64.powi(63) {
            self.engine.cpu.fpu.write_st(0, st0.sin());
            self.engine.cpu.fpu.status_word &= !FPU_SW_C2;
        } else {
            self.engine.cpu.fpu.status_word |= FPU_SW_C2;
        }
        Ok(())
    }

    /// FCOS: ST(0) := cos(ST(0)), under the same `|ST(0)| < 2^63` range rule and
    /// C2 handling as FSIN. See `execute_f2xm1` for the precision note.
    pub(crate) fn execute_fcos(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        if st0.abs() < 2f64.powi(63) {
            self.engine.cpu.fpu.write_st(0, st0.cos());
            self.engine.cpu.fpu.status_word &= !FPU_SW_C2;
        } else {
            self.engine.cpu.fpu.status_word |= FPU_SW_C2;
        }
        Ok(())
    }

    /// FSINCOS: when in range, ST(0) := sin(ST(0)) then push cos(original
    /// ST(0)), leaving ST(0) = cos and ST(1) = sin, and clear C2; when out of
    /// range leave the stack untouched and set C2. Range is `|ST(0)| < 2^63`.
    /// See `execute_f2xm1` for the precision note.
    pub(crate) fn execute_fsincos(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        if st0.abs() < 2f64.powi(63) {
            self.engine.cpu.fpu.write_st(0, st0.sin());
            self.engine.cpu.fpu.push(st0.cos());
            self.engine.cpu.fpu.status_word &= !FPU_SW_C2;
        } else {
            self.engine.cpu.fpu.status_word |= FPU_SW_C2;
        }
        Ok(())
    }

    /// FPTAN: when in range, ST(0) := tan(ST(0)) then push the constant 1.0,
    /// leaving ST(0) = 1.0 and ST(1) = tan, and clear C2; when out of range
    /// leave the stack untouched and set C2. Range is `|ST(0)| < 2^63`. See
    /// `execute_f2xm1` for the precision note.
    pub(crate) fn execute_fptan(&mut self, _inst: &Instruction) -> Result<()> {
        let st0 = self.engine.cpu.fpu.read_st(0);
        if st0.abs() < 2f64.powi(63) {
            self.engine.cpu.fpu.write_st(0, st0.tan());
            self.engine.cpu.fpu.push(1.0);
            self.engine.cpu.fpu.status_word &= !FPU_SW_C2;
        } else {
            self.engine.cpu.fpu.status_word |= FPU_SW_C2;
        }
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

    /// FNINIT: reset the FPU to its power-up state.
    pub(crate) fn execute_fninit(&mut self) -> Result<()> {
        let fpu = &mut self.engine.cpu.fpu;
        fpu.control_word = 0x037F;
        fpu.status_word = 0;
        fpu.tag_word = 0xFFFF;
        fpu.top = 0;
        Ok(())
    }

    /// FNCLEX: clear the exception flags (IE, DE, ZE, OE, UE, PE), the
    /// exception-summary bit and the stack-fault bit — status word bits 0-7 —
    /// leaving TOP and the condition codes alone.
    pub(crate) fn execute_fnclex(&mut self) -> Result<()> {
        self.engine.cpu.fpu.status_word &= !0x00FF;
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
    pub(crate) fn execute_ffree(&mut self, inst: &Instruction) -> Result<()> {
        let index = Self::sti_index(inst);
        let fpu = &mut self.engine.cpu.fpu;
        let physical = fpu.st_index(index);
        fpu.tag_word |= 0b11 << (physical * 2);
        Ok(())
    }

    /// FXSAVE / FXSAVE64: store x87 FPU, MMX, XMM and MXCSR state to a
    /// 512-byte memory image — the inverse of `execute_fxrstor` in
    /// `system.rs`, at the offsets that handler reads. FXSAVE64 differs from
    /// FXSAVE only in the width of the FIP/FDP fields, which this engine
    /// leaves zero either way (it tracks neither an opcode nor a data
    /// pointer), so one body serves both.
    ///
    /// Layout (Intel SDM Vol. 2A "FXSAVE"): FCW/FSW at 0/2, the abridged FTW
    /// at 4, FOP/FIP/FDP left zero at 6-23, MXCSR and its mask at 24/28, the
    /// eight ST/MMX slots at 32 (16-byte stride, each an 80-bit extended
    /// value in its low 10 bytes), and XMM0-XMM15 at 160 (16-byte stride).
    ///
    /// The ST/MMX slots are stored in `ST(i)` order — the register stack's
    /// logical order, the same one FSAVE and FLDENV/FSTENV use — while the
    /// abridged tag byte is per *physical* register, matching `FpuState`'s
    /// own `tag_word` and letting it be copied across with no reindexing.
    pub(crate) fn execute_fxsave(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;

        let fpu = &self.engine.cpu.fpu;
        let control_word = fpu.control_word;
        let status_word = fpu.status_word_with_top();
        let tag_word = fpu.tag_word;
        let st_values: [f64; 8] = std::array::from_fn(|i| fpu.read_st(i as u8));

        // The abridged FTW packs one bit per physical register: clear when
        // that register's two-bit tag is 11 (empty), set otherwise — the
        // "zero" and "special" tags both count as "not empty" here.
        let mut abridged_tag = 0u8;
        for i in 0..8u16 {
            if (tag_word >> (i * 2)) & 0b11 != 0b11 {
                abridged_tag |= 1 << i;
            }
        }

        let mut image = [0u8; 512];
        image[0..2].copy_from_slice(&control_word.to_le_bytes());
        image[2..4].copy_from_slice(&status_word.to_le_bytes());
        image[4] = abridged_tag;
        // Byte 5 reserved; bytes 6-7 (FOP) and 8-23 (FIP/FDP) stay zero.

        image[24..28].copy_from_slice(&self.engine.cpu.mxcsr.to_le_bytes());
        image[28..32].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // MXCSR_MASK

        for (i, value) in st_values.into_iter().enumerate() {
            let off = 32 + i * 16;
            image[off..off + 10].copy_from_slice(&f64_to_f80(value));
            // Bytes 10-15 of each slot are the MMX alias's unused padding.
        }

        const XMM: [Register; 16] = [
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
        for (i, reg) in XMM.into_iter().enumerate() {
            let value = self.engine.cpu.try_read_xmm(reg)?;
            let off = 160 + i * 16;
            image[off..off + 16].copy_from_slice(&value.to_le_bytes());
        }

        self.mem_write_with_hooks(addr, &image)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f80_round_trips_exactly_representable_values() {
        for value in [0.0f64, 1.0, -1.5, 2.5, 1e300, -1e-300, f64::MAX, f64::MIN] {
            assert_eq!(f80_to_f64(f64_to_f80(value)), value, "round trip {value}");
        }
    }

    #[test]
    fn f80_round_trips_denormals_and_infinities() {
        let denormal = f64::from_bits(1);
        assert_eq!(f80_to_f64(f64_to_f80(denormal)), denormal);
        assert_eq!(f80_to_f64(f64_to_f80(f64::INFINITY)), f64::INFINITY);
        assert_eq!(f80_to_f64(f64_to_f80(f64::NEG_INFINITY)), f64::NEG_INFINITY);
        assert!(f80_to_f64(f64_to_f80(f64::NAN)).is_nan());
    }

    #[test]
    fn f80_encodes_one_point_five_as_the_manual_documents() {
        // 1.5 -> significand 0xC000_0000_0000_0000, biased exponent 0x3FFF.
        assert_eq!(f64_to_f80(1.5), [0, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0x3F]);
    }

    #[test]
    fn f80_preserves_the_sign_of_negative_zero() {
        assert!(f80_to_f64(f64_to_f80(-0.0)).is_sign_negative());
    }
}
