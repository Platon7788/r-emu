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

/// Decode the 80-bit extended-precision format into the f64 the FPU stack holds.
///
/// Layout: a 64-bit significand carrying an *explicit* integer bit, then a
/// 15-bit biased exponent and a sign bit. Significand bits beyond f64's 53 are
/// rounded away and out-of-range exponents saturate — inherent to storing the
/// stack as f64, not specific to this conversion.
fn f80_to_f64(bytes: [u8; 10]) -> f64 {
    let significand = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let sign_exponent = u16::from_le_bytes([bytes[8], bytes[9]]);
    let sign = if sign_exponent & 0x8000 != 0 { -1.0 } else { 1.0 };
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

    /// Apply the exception rules a memory load is defined to apply, and return
    /// the value the FPU stack actually receives.
    ///
    /// Two of them (Intel SDM Vol. 2, FLD). A signalling NaN raises the
    /// invalid-operation exception and — masked, which is the only way this
    /// engine runs — is *converted to a quiet NaN* before being pushed, so a
    /// load followed by a store does not give back the bits it was handed. A
    /// denormal source raises the denormal-operand exception, which changes no
    /// value but is visible to the FNSTSW that a great deal of hand-written
    /// floating-point code reads.
    ///
    /// `exponent_bits` and `significand_bits` describe the *source* format, not
    /// the stack's: a single-precision denormal is a perfectly ordinary double
    /// once widened, so the classification has to happen before the conversion.
    fn note_load_exceptions(&mut self, bits: u64, exponent_bits: u32, significand_bits: u32) -> u64 {
        let significand = bits & ((1u64 << significand_bits) - 1);
        let exponent = (bits >> significand_bits) & ((1u64 << exponent_bits) - 1);
        let quiet_bit = 1u64 << (significand_bits - 1);

        if exponent == (1 << exponent_bits) - 1 && significand != 0 && significand & quiet_bit == 0 {
            self.engine.cpu.fpu.status_word |= FPU_SW_INVALID;
            return bits | quiet_bit;
        }
        if exponent == 0 && significand != 0 {
            self.engine.cpu.fpu.status_word |= FPU_SW_DENORMAL;
        }
        bits
    }

    pub(crate) fn execute_fld(&mut self, inst: &Instruction) -> Result<()> {
        let value = match inst.code() {
            Code::Fld_m32fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                let bits = self.read_memory_sized(addr, 4)? as u32 as u64;
                f32::from_bits(self.note_load_exceptions(bits, 8, 23) as u32) as f64
            }
            Code::Fld_m64fp => {
                let addr = self.calculate_memory_address(inst, 0)?;
                let bits = self.read_memory_sized(addr, 8)?;
                f64::from_bits(self.note_load_exceptions(bits, 11, 52))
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
        assert_eq!(
            f64_to_f80(1.5),
            [0, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0x3F]
        );
    }

    #[test]
    fn f80_preserves_the_sign_of_negative_zero() {
        assert!(f80_to_f64(f64_to_f80(-0.0)).is_sign_negative());
    }
}
