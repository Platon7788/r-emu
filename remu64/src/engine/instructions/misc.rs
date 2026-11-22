use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use crate::{EngineMode, Flags, HookManager, Register};
use iced_x86::{Instruction, OpKind};

/// The status flags LAHF/SAHF transfer through AH: SF, ZF, AF, PF, CF.
const LOW_FLAG_MASK: u8 = 0b1101_0101;

/// EFLAGS bit 1 is reserved and reads as 1 on real hardware.
const RESERVED_FLAG_BIT: u8 = 0b10;

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    pub(crate) fn execute_cdq(&mut self, _inst: &Instruction) -> Result<()> {
        // CDQ: Sign-extend EAX into EDX:EAX (32-bit version)
        // If EAX high bit is set, EDX = 0xFFFFFFFF, else EDX = 0
        let eax = self.engine.cpu.read_reg(Register::RAX) as u32;
        let edx = if (eax & 0x80000000) != 0 {
            0xFFFFFFFFu32
        } else {
            0
        };
        self.engine.cpu.write_reg(Register::RDX, edx as u64);
        Ok(())
    }

    pub(crate) fn execute_cdqe(&mut self, _inst: &Instruction) -> Result<()> {
        // CDQE: Sign-extend EAX to RAX (convert dword to qword)
        let eax = self.engine.cpu.read_reg(Register::RAX) as u32;
        let rax = eax as i32 as i64 as u64; // Sign extend 32-bit to 64-bit
        self.engine.cpu.write_reg(Register::RAX, rax);
        Ok(())
    }

    pub(crate) fn execute_cbw(&mut self, _inst: &Instruction) -> Result<()> {
        // CBW: Sign-extend AL to AX (byte -> word). AL is the low byte
        // of RAX; result replaces the low word, upper bits of RAX are
        // preserved (this is the historical 16-bit-mode behaviour; on
        // real x86-64 CBW never affects bits 16-63).
        let rax = self.engine.cpu.read_reg(Register::RAX);
        let al = rax as u8;
        let ax = (al as i8 as i16 as u16) as u64;
        self.engine
            .cpu
            .write_reg(Register::RAX, (rax & !0xFFFF) | ax);
        Ok(())
    }

    pub(crate) fn execute_cwde(&mut self, _inst: &Instruction) -> Result<()> {
        // CWDE: Sign-extend AX to EAX (word -> dword). Writes to EAX,
        // which on x86-64 zero-extends into the upper 32 bits of RAX
        // per the standard x86-64 rule.
        let ax = self.engine.cpu.read_reg(Register::RAX) as u16;
        let eax = ax as i16 as i32 as u32 as u64;
        self.engine.cpu.write_reg(Register::RAX, eax);
        Ok(())
    }

    pub(crate) fn execute_cwd(&mut self, _inst: &Instruction) -> Result<()> {
        // CWD: Sign-extend AX into DX:AX (word -> DX:AX). Sets DX to
        // 0xFFFF if AX's sign bit is 1, else DX = 0. Upper bits of
        // RDX are preserved (real 16-bit-mode behaviour).
        let ax = self.engine.cpu.read_reg(Register::RAX) as u16;
        let dx: u16 = if (ax & 0x8000) != 0 { 0xFFFF } else { 0 };
        let rdx = self.engine.cpu.read_reg(Register::RDX);
        self.engine
            .cpu
            .write_reg(Register::RDX, (rdx & !0xFFFF) | dx as u64);
        Ok(())
    }

    pub(crate) fn execute_shld(&mut self, inst: &Instruction) -> Result<()> {
        // SHLD shifts dst left by count, filling from src
        let dst_value = self.read_operand(inst, 0)?;
        let src_value = self.read_operand(inst, 1)?;
        let size = self.get_operand_size_from_instruction(inst, 0)?;
        // SDM: the count is masked to 5 bits for word and dword operands and to
        // 6 bits only for qword. Masking everything with 0x3F lets a count the
        // architecture discards survive as far as the per-size re-mask below,
        // which then bails out without writing the destination at all.
        let count_mask: u64 = if size == 8 { 0x3F } else { 0x1F };
        let shift_count = (self.read_operand(inst, 2)? & count_mask) as u32;

        if shift_count == 0 {
            // Flags are untouched at a zero count, but the destination is still
            // written, and in 64-bit mode a 32-bit register write zeroes bits
            // 63:32. Returning without writing leaves the old upper half behind.
            return self.write_operand(inst, 0, dst_value);
        }

        let (result, cf, of) = match size {
            2 => {
                let count = shift_count & 0x1F; // For 16-bit, modulo 32
                if count >= 16 {
                    // SDM: for a 16-bit operand a count above 15 leaves the
                    // result — and CF with it — UNDEFINED, which is why the
                    // differential oracle's `shld r16,r16,cl` case is capped
                    // at `cl_max(16)`. `16 - count` underflows for counts 17
                    // to 31, so a 16-bit SHLD anywhere in a trace panics the
                    // whole emulator in a debug build. Saturating keeps the
                    // count-16 answer (bit 0) for the rest of the undefined
                    // range instead: still arbitrary, but arbitrary is what
                    // the architecture specifies here, and not aborting is
                    // the part that matters.
                    let result = (src_value as u16).wrapping_shl(count - 16) as u64;
                    let cf = ((dst_value >> 16u32.saturating_sub(count)) & 1) != 0;
                    (result, cf, false)
                } else {
                    let result =
                        ((dst_value as u16) << count) | ((src_value as u16) >> (16 - count));
                    let cf = ((dst_value >> (16 - count)) & 1) != 0;
                    let of = count == 1 && (((result >> 15) & 1) as u64 != ((dst_value >> 15) & 1));
                    (result as u64, cf, of)
                }
            }
            4 => {
                let count = shift_count;
                let dst32 = dst_value as u32;
                let src32 = src_value as u32;
                let result = (dst32 << count) | (src32 >> (32 - count));
                let cf = ((dst32 >> (32 - count)) & 1) != 0;
                let of = count == 1 && (((result >> 31) & 1) != ((dst32 >> 31) & 1));
                (result as u64, cf, of)
            }
            8 => {
                if shift_count >= 64 {
                    // Undefined behavior, but typically zeroes result
                    (0, false, false)
                } else {
                    let result = (dst_value << shift_count) | (src_value >> (64 - shift_count));
                    let cf = ((dst_value >> (64 - shift_count)) & 1) != 0;
                    let of = shift_count == 1 && (((result >> 63) & 1) != ((dst_value >> 63) & 1));
                    (result, cf, of)
                }
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "SHLD: Unsupported size: {}",
                    size
                )));
            }
        };

        self.write_operand(inst, 0, result)?;

        // Update flags
        if cf {
            self.engine.cpu.rflags.insert(Flags::CF);
        } else {
            self.engine.cpu.rflags.remove(Flags::CF);
        }
        if shift_count == 1 {
            if of {
                self.engine.cpu.rflags.insert(Flags::OF);
            } else {
                self.engine.cpu.rflags.remove(Flags::OF);
            }
        }
        // Update SF, ZF, PF based on result (but not CF/OF, which we already set)
        // Zero flag
        if result == 0 {
            self.engine.cpu.rflags.insert(Flags::ZF);
        } else {
            self.engine.cpu.rflags.remove(Flags::ZF);
        }

        // Sign flag
        let sign_bit = match size {
            2 => (result & 0x8000) != 0,
            4 => (result & 0x80000000) != 0,
            8 => (result & 0x8000000000000000) != 0,
            _ => false,
        };
        if sign_bit {
            self.engine.cpu.rflags.insert(Flags::SF);
        } else {
            self.engine.cpu.rflags.remove(Flags::SF);
        }

        // Parity flag - count 1-bits in low byte
        let low_byte = (result & 0xFF) as u8;
        if low_byte.count_ones().is_multiple_of(2) {
            self.engine.cpu.rflags.insert(Flags::PF);
        } else {
            self.engine.cpu.rflags.remove(Flags::PF);
        }

        Ok(())
    }

    pub(crate) fn execute_shrd(&mut self, inst: &Instruction) -> Result<()> {
        // SHRD shifts dst right by count, filling from src
        let dst_value = self.read_operand(inst, 0)?;
        let src_value = self.read_operand(inst, 1)?;
        let size = self.get_operand_size_from_instruction(inst, 0)?;
        // SDM: the count is masked to 5 bits for word and dword operands and to
        // 6 bits only for qword. Masking everything with 0x3F lets a count the
        // architecture discards survive as far as the per-size re-mask below,
        // which then bails out without writing the destination at all.
        let count_mask: u64 = if size == 8 { 0x3F } else { 0x1F };
        let shift_count = (self.read_operand(inst, 2)? & count_mask) as u32;

        if shift_count == 0 {
            // Flags are untouched at a zero count, but the destination is still
            // written, and in 64-bit mode a 32-bit register write zeroes bits
            // 63:32. Returning without writing leaves the old upper half behind.
            return self.write_operand(inst, 0, dst_value);
        }

        let (result, cf, of) = match size {
            2 => {
                let count = shift_count & 0x1F; // For 16-bit, modulo 32
                if count >= 16 {
                    let result = (src_value as u16).wrapping_shr(count - 16) as u64;
                    let cf = ((dst_value >> (count - 1)) & 1) != 0;
                    (result, cf, false)
                } else {
                    let result =
                        ((dst_value as u16) >> count) | ((src_value as u16) << (16 - count));
                    let cf = ((dst_value >> (count - 1)) & 1) != 0;
                    // OF at count 1 is a SIGN CHANGE of the destination: the
                    // MSB before against the MSB of the result. The result's
                    // top bit is bit 0 of src pulled up, not src's MSB — so
                    // comparing against src's MSB (the old code) was wrong.
                    // Measured on the host CPU; SDM says "sign change" too.
                    let msb = (dst_value >> 15) & 1;
                    let of = count == 1 && (msb != u64::from((result >> 15) & 1));
                    (result as u64, cf, of)
                }
            }
            4 => {
                let count = shift_count;
                let dst32 = dst_value as u32;
                let src32 = src_value as u32;
                let result = (dst32 >> count) | (src32 << (32 - count));
                let cf = ((dst32 >> (count - 1)) & 1) != 0;
                // OF at count 1 = sign change of the destination: MSB before
                // against MSB of the result (not of src). See the 16-bit arm.
                let msb = (dst32 >> 31) & 1;
                let of = count == 1 && (msb != ((result >> 31) & 1));
                (result as u64, cf, of)
            }
            8 => {
                if shift_count >= 64 {
                    // Undefined behavior, but typically zeroes result
                    (0, false, false)
                } else {
                    let result = (dst_value >> shift_count) | (src_value << (64 - shift_count));
                    let cf = ((dst_value >> (shift_count - 1)) & 1) != 0;
                    // OF at count 1 = sign change of the destination: MSB
                    // before against MSB of the result (not of src). See the
                    // 16-bit arm.
                    let msb = (dst_value >> 63) & 1;
                    let of = shift_count == 1 && (msb != ((result >> 63) & 1));
                    (result, cf, of)
                }
            }
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "SHRD: Unsupported size: {}",
                    size
                )));
            }
        };

        self.write_operand(inst, 0, result)?;

        // Update flags
        if cf {
            self.engine.cpu.rflags.insert(Flags::CF);
        } else {
            self.engine.cpu.rflags.remove(Flags::CF);
        }
        if shift_count == 1 {
            if of {
                self.engine.cpu.rflags.insert(Flags::OF);
            } else {
                self.engine.cpu.rflags.remove(Flags::OF);
            }
        }
        // Update SF, ZF, PF based on result (but not CF/OF, which we already set)
        // Zero flag
        if result == 0 {
            self.engine.cpu.rflags.insert(Flags::ZF);
        } else {
            self.engine.cpu.rflags.remove(Flags::ZF);
        }

        // Sign flag
        let sign_bit = match size {
            2 => (result & 0x8000) != 0,
            4 => (result & 0x80000000) != 0,
            8 => (result & 0x8000000000000000) != 0,
            _ => false,
        };
        if sign_bit {
            self.engine.cpu.rflags.insert(Flags::SF);
        } else {
            self.engine.cpu.rflags.remove(Flags::SF);
        }

        // Parity flag - count 1-bits in low byte
        let low_byte = (result & 0xFF) as u8;
        if low_byte.count_ones().is_multiple_of(2) {
            self.engine.cpu.rflags.insert(Flags::PF);
        } else {
            self.engine.cpu.rflags.remove(Flags::PF);
        }

        Ok(())
    }

    /// How many `YMM` registers `VZEROUPPER` and `VZEROALL` reach in the
    /// engine's current mode: sixteen in 64-bit mode, **eight outside it**.
    ///
    /// SDM Vol. 2C, `VZEROUPPER`: "In 64-bit mode, the instruction zeroes the
    /// upper 128 bits of YMM0-YMM15. In 32-bit mode, the instruction zeroes
    /// the upper 128 bits of YMM0-YMM7; YMM8-YMM15 are not modified."
    /// `VZEROALL` says the same over all 256 bits. The same per-mode rule
    /// `xsave_vector_registers` and `fxsave_xmm_registers` follow, and it was
    /// missed here for the same reason those two were: the encoding is one
    /// `Code` at both bitnesses, its `CODE64` twin is hardware-verified, and
    /// the census's twin probe compares remu64 with remu64 and so cannot see
    /// a rule the SDM states per mode. `tests/vzero_mode32_scope_test.rs` is
    /// the pin — hand-written, because the Mode32 oracle excursion carries
    /// no `YMM8`-`YMM15` and a hardware comparison cannot observe them.
    fn vzero_register_count(&self) -> usize {
        match self.engine.mode() {
            EngineMode::Mode64 => 16,
            EngineMode::Mode32 | EngineMode::Mode16 => 8,
        }
    }

    pub(crate) fn execute_vzeroupper(&mut self, _inst: &Instruction) -> Result<()> {
        // VZEROUPPER - Zero upper bits of all YMM registers
        // This sets the upper 128 bits (bits 255:128) of all YMM registers to zero
        // The lower 128 bits (XMM portions) are preserved

        // Zero the upper 128 bits of the YMM registers this mode has; see
        // `vzero_register_count`.
        let count = self.vzero_register_count();
        for reg in &mut self.engine.cpu.ymm_regs[..count] {
            // Keep the lower 128 bits (XMM part) and zero the upper 128 bits
            reg[1] = 0;
        }

        Ok(())
    }

    /// `VZEROALL` — zero **all 256 bits** of every vector register, which is
    /// what makes it a different instruction from `VZEROUPPER` rather than a
    /// louder spelling of it.
    ///
    /// `VZEROUPPER` clears bits 255:128 and leaves each XMM half exactly as it
    /// was; `VZEROALL` clears the XMM halves too. An implementation that shared
    /// a handler between them is right about the upper half of every register
    /// and wrong about the lower half of every register, and a test whose
    /// registers happened to hold zero below bit 128 cannot tell them apart.
    ///
    /// In 64-bit mode all sixteen registers are zeroed; outside it only the
    /// low eight, and the SDM leaves `YMM8`-`YMM15` untouched — see
    /// [`Self::vzero_register_count`]. (This comment used to say remu64
    /// decodes the encoding only in 64-bit mode, "where the distinction
    /// cannot arise". It does not: `tests/isa_surface.expected` records
    /// `CODE32 VEX_Vzeroall Executes`, and the handler zeroed all sixteen
    /// there until the test named above asked.)
    pub(crate) fn execute_vzeroall(&mut self, _inst: &Instruction) -> Result<()> {
        let count = self.vzero_register_count();
        for reg in &mut self.engine.cpu.ymm_regs[..count] {
            *reg = [0, 0];
        }
        Ok(())
    }

    pub(crate) fn execute_nop(&mut self, _inst: &Instruction) -> Result<()> {
        // NOP: No Operation - do nothing
        Ok(())
    }

    pub(crate) fn execute_cmpxchg(&mut self, inst: &Instruction) -> Result<()> {
        // CMPXCHG: Compare and exchange
        // Compare AL/AX/EAX/RAX with destination operand
        // If equal: ZF=1, destination = source
        // If not equal: ZF=0, AL/AX/EAX/RAX = destination

        // Cache the read's linear address: the accumulator may alias its base.
        let memory_addr = if inst.op_kind(0) == OpKind::Memory {
            Some(self.effective_address(inst, 0)?)
        } else {
            None
        };
        let dest_value = self.read_operand(inst, 0)?;
        let src_value = self.read_operand(inst, 1)?;
        let size = self.get_operand_size_from_instruction(inst, 0)?;

        // Get the appropriate accumulator register based on operand size
        let acc_reg = match size {
            1 => Register::AL,
            2 => Register::AX,
            4 => Register::EAX,
            8 => Register::RAX,
            _ => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported size for CMPXCHG: {}",
                    size
                )));
            }
        };

        let acc_value = self.engine.cpu.try_read_reg(acc_reg)?;

        // Mask values based on operand size
        let mask = match size {
            1 => 0xFF,
            2 => 0xFFFF,
            4 => 0xFFFFFFFF,
            8 => 0xFFFFFFFFFFFFFFFF,
            _ => unreachable!(),
        };

        let masked_acc = acc_value & mask;
        let masked_dest = dest_value & mask;

        if let Some(addr) = memory_addr {
            // Both outcomes perform a destination write cycle. Width and all
            // inputs are validated/captured before this fallible write; only
            // then publish instruction-owned registers and arithmetic flags.
            let equal = masked_acc == masked_dest;
            let value = if equal { src_value & mask } else { masked_dest };
            self.write_memory_sized(addr, value, size)?;
            if !equal {
                self.engine.cpu.try_write_reg(acc_reg, masked_dest)?;
            }
            let result = masked_acc.wrapping_sub(masked_dest);
            self.update_flags_arithmetic_sized(masked_acc, masked_dest, result, true, size);
            return Ok(());
        }

        if masked_acc == masked_dest {
            // Values are equal: set ZF=1, store source in destination
            self.engine.cpu.rflags.insert(Flags::ZF);
            self.write_operand(inst, 0, src_value & mask)?;
        } else {
            // Values are not equal: set ZF=0, load destination into accumulator
            self.engine.cpu.rflags.remove(Flags::ZF);
            self.engine.cpu.try_write_reg(acc_reg, dest_value & mask)?;
        }

        // Update other flags based on comparison (like CMP instruction)
        let result = masked_acc.wrapping_sub(masked_dest);
        self.update_flags_arithmetic_iced(masked_acc, masked_dest, result, true, inst)?;

        Ok(())
    }

    pub(crate) fn execute_stc(&mut self, _inst: &Instruction) -> Result<()> {
        // STC: Set carry flag
        self.engine.cpu.rflags.insert(Flags::CF);
        Ok(())
    }

    pub(crate) fn execute_clc(&mut self, _inst: &Instruction) -> Result<()> {
        // CLC: Clear carry flag
        self.engine.cpu.rflags.remove(Flags::CF);
        Ok(())
    }

    pub(crate) fn execute_cmc(&mut self, _inst: &Instruction) -> Result<()> {
        // CMC: Complement carry flag
        if self.engine.cpu.rflags.contains(Flags::CF) {
            self.engine.cpu.rflags.remove(Flags::CF);
        } else {
            self.engine.cpu.rflags.insert(Flags::CF);
        }
        Ok(())
    }

    /// `XLAT`/`XLATB`: `AL ← [seg:(r)BX + zero-extended AL]`.
    ///
    /// **The address goes through the ordinary memory path, and that is the
    /// whole of this handler's history.** It used to ignore the instruction
    /// entirely — `read_reg(RBX)` plus `AL`, with its own `TODO: Handle 32-bit
    /// and 16-bit modes when needed` — so the base was the full 64-bit `RBX`
    /// in every mode, and `67 D7` in Mode64 or a plain `D7` in Mode32 read a
    /// table the architecture never pointed at.
    ///
    /// It needs no special case now, because iced already describes `XLAT`'s
    /// implicit operand as a memory operand and the address-size attribute
    /// closed in `docs/plans/dual-architecture.md` task 4B.2 reads it. Measured
    /// on iced 1.21 — `Code::Xlat_m8` in all four combinations:
    ///
    /// ```text
    ///  bitness 64,    D7  ->  base=RBX index=AL      bitness 32,    D7  ->  base=EBX index=AL
    ///  bitness 64, 67 D7  ->  base=EBX index=AL      bitness 32, 67 D7  ->  base=BX  index=AL
    /// ```
    ///
    /// The index register **is** `AL`, at scale 1, which is exactly the
    /// zero-extended byte the SDM adds — so `effective_address` computes
    /// `base + AL`, wraps it at the address size, and adds a segment base if
    /// the encoding carries a prefix. The old code could do none of the three.
    ///
    /// `calculate_memory_address` rather than `effective_address` directly, for
    /// the `op_kind` check: a decode that did not produce a memory operand is
    /// a refusal rather than an address computed from whatever was in the
    /// fields.
    pub(crate) fn execute_xlat(&mut self, inst: &Instruction) -> Result<()> {
        let effective_addr = self.calculate_memory_address(inst, 0)?;

        // Read byte from memory at effective address
        let value = self.read_memory_sized(effective_addr, 1)? as u8;

        // Get current RAX value and preserve upper bits
        let rax = self.engine.cpu.read_reg(Register::RAX);
        let new_rax = (rax & 0xFFFFFFFFFFFFFF00) | (value as u64);

        // Store result, preserving upper bits of RAX
        self.engine.cpu.write_reg(Register::RAX, new_rax);

        // XLAT doesn't affect flags
        Ok(())
    }

    pub(crate) fn execute_pause(&mut self, _inst: &Instruction) -> Result<()> {
        // PAUSE: Spin-wait loop hint
        // This is a hint to the processor that the code is in a spin-wait loop
        // In emulation, we don't need to do anything special
        // Real processors use this to improve power consumption and performance
        // when one logical processor is waiting for another

        // PAUSE doesn't affect registers or flags
        // It's essentially a NOP with a hint for the processor
        Ok(())
    }

    pub(crate) fn execute_ud2(&mut self, _inst: &Instruction) -> Result<()> {
        // UD2: Undefined instruction
        // Guaranteed to raise an invalid opcode exception
        // Often used for marking unreachable code or debugging

        // Raise an invalid opcode error
        Err(EmulatorError::InvalidOpcode)
    }

    pub(crate) fn execute_mulx(&mut self, inst: &Instruction) -> Result<()> {
        // MULX: Unsigned Multiply Without Affecting Flags
        // Performs unsigned multiplication of RDX/EDX with source operand
        // Results go to two destination registers - high bits in dest1, low bits in dest2
        // Does NOT affect any flags

        // MULX encoding is special in VEX instructions
        // In Intel syntax: MULX r32a, r32b, r/m32
        // But iced-x86 seems to decode it as having EDX as both source and sometimes dest
        // We need to handle the VEX.vvvv encoded destination specially

        // Read every source this instruction needs — RDX (implicit) and the
        // explicit src operand — before writing either destination. MULX's
        // encoding legally allows dest_high, dest_low and src to name the
        // same physical register (e.g. `mulx eax, ecx, eax`); computing both
        // results into plain locals first, and only then writing dest_high
        // and dest_low, means neither write can clobber a source the other
        // result still needed. See `mulx_test.rs`'s aliasing cases.
        let src = self.read_operand(inst, 2)?;

        // Get operand size to determine which register and operation size
        let size = inst.op0_register().size();

        let (high, low) = match size {
            4 => {
                // 32-bit mode: EDX * src -> 64-bit result
                let edx_value = (self.engine.cpu.read_reg(Register::RDX) & 0xFFFFFFFF) as u32;
                let src32 = (src & 0xFFFFFFFF) as u32;
                let result = edx_value as u64 * src32 as u64;
                let high = result >> 32;
                let low = result & 0xFFFFFFFF;
                (high, low)
            }
            8 => {
                // 64-bit mode: RDX * src -> 128-bit result
                let rdx_value = self.engine.cpu.read_reg(Register::RDX);
                // Perform 128-bit multiplication
                let result = (rdx_value as u128) * (src as u128);
                let high = (result >> 64) as u64;
                let low = (result & 0xFFFFFFFFFFFFFFFF) as u64;
                (high, low)
            }
            _ => {
                return Err(EmulatorError::InvalidInstruction(
                    self.engine.cpu.read_reg(Register::RIP),
                ));
            }
        };

        // Both results are fully computed from the unclobbered reads above,
        // so the write order between them no longer matters — low is written
        // first only as the safer default named alongside this rule.
        self.write_operand(inst, 1, low)?;
        self.write_operand(inst, 0, high)?;

        // MULX does not modify any flags - this is its key difference from MUL

        Ok(())
    }

    pub(crate) fn execute_cqo(&mut self, _inst: &Instruction) -> Result<()> {
        // CQO: Convert Quadword to Octoword
        // Sign-extend RAX to RDX:RAX
        let rax_value = self.engine.cpu.read_reg(Register::RAX);

        // Sign extend RAX to RDX
        let sign_extended = if rax_value & 0x8000000000000000 != 0 {
            0xFFFFFFFFFFFFFFFF // Negative, fill RDX with 1s
        } else {
            0x0000000000000000 // Positive, fill RDX with 0s
        };

        self.engine.cpu.write_reg(Register::RDX, sign_extended);

        Ok(())
    }

    pub(crate) fn execute_xadd(&mut self, inst: &Instruction) -> Result<()> {
        // XADD: Exchange and Add
        // Exchanges the first operand (destination) with the second operand (source),
        // then adds the original destination value to the source and stores in destination

        let dest_value = self.read_operand(inst, 0)?;
        let src_value = self.read_operand(inst, 1)?;

        let sum = dest_value.wrapping_add(src_value);
        // SDM: SRC ← DEST, then DEST ← TEMP. On one register the sum must be
        // the last write, so `xadd rax, rax` ends with the sum (6 from 3), not
        // the old value. But when DEST is a memory operand whose effective
        // address is derived from the SRC register (`xadd [rax], rax`), writing
        // SRC first would clobber that register before this handler recomputes
        // the destination address, aiming the store at the wrong location. Real
        // hardware resolves the address once, up front; a register destination
        // has no such address, so only the register-destination case needs
        // SRC-first ordering. Write the memory-destination case DEST-first,
        // which resolves the address from the still-original registers.
        if inst.op_kind(0) == OpKind::Register {
            self.write_operand(inst, 1, dest_value)?;
            self.write_operand(inst, 0, sum)?;
        } else {
            self.write_operand(inst, 0, sum)?;
            self.write_operand(inst, 1, dest_value)?;
        }

        // Update flags based on the addition
        self.update_flags_arithmetic_iced(dest_value, src_value, sum, false, inst)?;

        Ok(())
    }

    pub(crate) fn execute_bswap(&mut self, inst: &Instruction) -> Result<()> {
        // BSWAP: Byte swap - reverses the byte order of a 32-bit or 64-bit register
        if inst.op_kind(0) != OpKind::Register {
            return Err(EmulatorError::InvalidOperand);
        }

        let reg = inst.op0_register();
        let reg_enum = self.convert_register(reg)?;
        let value = self.engine.cpu.try_read_reg(reg_enum)?;

        let swapped = match reg.size() {
            4 => {
                // 32-bit swap
                let val32 = value as u32;
                let swapped32 = val32.swap_bytes();
                // Zero-extend for 64-bit mode
                swapped32 as u64
            }
            8 => {
                // 64-bit swap
                value.swap_bytes()
            }
            _ => return Err(EmulatorError::InvalidOperand),
        };

        self.engine.cpu.try_write_reg(reg_enum, swapped)?;
        Ok(())
    }

    pub(crate) fn execute_cld(&mut self, _inst: &Instruction) -> Result<()> {
        // CLD: Clear Direction Flag
        self.engine.cpu.rflags.remove(Flags::DF);
        Ok(())
    }

    /// CLI / STI: IOPL-gated, and this engine runs at CPL 3 with IOPL 0 —
    /// see `execute_port_io` and `execute_popfq` for the same model. On silicon
    /// both raise #GP(0) from user mode; a guest whose `cli` succeeded would
    /// then read back an `IF` no `POPF` at this privilege can change, which is
    /// a machine that exists nowhere.
    ///
    /// Until hardening wave 3 these were the only two privileged handlers that
    /// ran as if the guest were ring 0 — they flipped the flag bit, on the
    /// argument that with no interrupt delivery to gate the bit was all there
    /// was to model. The differential oracle disagreed at both bitnesses
    /// (`tests/differential/faults.rs::the_interrupt_flag_instructions`,
    /// `mode32_blind.rs::cli_and_sti_fault_at_cpl3_in_the_mode`): the host
    /// refuses with `STATUS_PRIVILEGED_INSTRUCTION`, and an analysed program's
    /// own expectation is that exception — anti-debug tricks depend on it
    /// being delivered. The message keeps `execute_port_io`'s text shape so a
    /// caller matching on it sees one family.
    pub(crate) fn execute_cli(&mut self, inst: &Instruction) -> Result<()> {
        Self::iopl_gated_flag_fault(inst)
    }

    /// STI: see [`execute_cli`](Self::execute_cli).
    pub(crate) fn execute_sti(&mut self, inst: &Instruction) -> Result<()> {
        Self::iopl_gated_flag_fault(inst)
    }

    /// The one refusal both interrupt-flag handlers return, so the two cannot
    /// drift apart in wording or in variant.
    fn iopl_gated_flag_fault(inst: &Instruction) -> Result<()> {
        Err(EmulatorError::FaultsInUserMode(format!(
            "{:?} (#GP: I/O privilege level)",
            inst.mnemonic()
        )))
    }

    pub(crate) fn execute_lahf(&mut self, _inst: &Instruction) -> Result<()> {
        // LAHF: AH <- SF:ZF:0:AF:0:PF:1:CF
        // Bit 1 is reserved and always reads back as 1; bits 3 and 5 read 0.
        let flags = self.engine.cpu.rflags.bits() as u8;
        let ah = (flags & LOW_FLAG_MASK) | RESERVED_FLAG_BIT;
        let rax = self.engine.cpu.read_reg(Register::RAX);
        self.engine
            .cpu
            .write_reg(Register::RAX, (rax & !0xFF00) | ((ah as u64) << 8));
        Ok(())
    }

    pub(crate) fn execute_sahf(&mut self, _inst: &Instruction) -> Result<()> {
        // SAHF: SF, ZF, AF, PF and CF <- AH. Everything above the low byte —
        // OF in particular — is left untouched.
        let ah = ((self.engine.cpu.read_reg(Register::RAX) >> 8) & 0xFF) as u8;
        let restored = (ah & LOW_FLAG_MASK) as u64;
        let preserved = self.engine.cpu.rflags.bits() & !(LOW_FLAG_MASK as u64);
        self.engine.cpu.rflags = Flags::from_bits_truncate(preserved | restored) | Flags::RESERVED1;
        Ok(())
    }

    pub(crate) fn execute_std(&mut self, _inst: &Instruction) -> Result<()> {
        // STD: Set Direction Flag
        self.engine.cpu.rflags.insert(Flags::DF);
        Ok(())
    }

    pub(crate) fn execute_vshufps(&mut self, inst: &Instruction) -> Result<()> {
        // VSHUFPS - Shuffle Packed Single-Precision Floating-Point Values
        // VEX.256: VSHUFPS ymm1, ymm2, ymm3/m256, imm8
        // VEX.128: VSHUFPS xmm1, xmm2, xmm3/m128, imm8

        if inst.op_count() != 4 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VSHUFPS requires exactly 4 operands".to_string(),
            ));
        }

        let imm8 = inst.immediate8() as usize;

        // Check if we're dealing with YMM (256-bit) or XMM (128-bit) registers
        if inst.op_register(0).is_ymm() {
            // YMM version (256-bit)
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1 = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2 = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VSHUFPS source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Process each 128-bit lane separately
            let mut result = [0u128; 2];

            for lane in 0..2 {
                let src1_lane = src1[lane];
                let src2_lane = src2[lane];

                // Extract the 4 floats from each source
                let src1_bytes = src1_lane.to_le_bytes();
                let src2_bytes = src2_lane.to_le_bytes();

                let mut src1_floats = [0f32; 4];
                let mut src2_floats = [0f32; 4];
                for i in 0..4 {
                    src1_floats[i] = f32::from_le_bytes([
                        src1_bytes[i * 4],
                        src1_bytes[i * 4 + 1],
                        src1_bytes[i * 4 + 2],
                        src1_bytes[i * 4 + 3],
                    ]);
                    src2_floats[i] = f32::from_le_bytes([
                        src2_bytes[i * 4],
                        src2_bytes[i * 4 + 1],
                        src2_bytes[i * 4 + 2],
                        src2_bytes[i * 4 + 3],
                    ]);
                }

                // Shuffle according to imm8
                let mut result_floats = [0f32; 4];
                result_floats[0] = src1_floats[imm8 & 0x3];
                result_floats[1] = src1_floats[(imm8 >> 2) & 0x3];
                result_floats[2] = src2_floats[(imm8 >> 4) & 0x3];
                result_floats[3] = src2_floats[(imm8 >> 6) & 0x3];

                // Build result for this lane
                let mut lane_bytes = [0u8; 16];
                for i in 0..4 {
                    let bytes = result_floats[i].to_le_bytes();
                    lane_bytes[i * 4..i * 4 + 4].copy_from_slice(&bytes);
                }
                result[lane] = u128::from_le_bytes(lane_bytes);
            }

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // XMM version (128-bit)
            let src1_reg = self.convert_register(inst.op_register(1))?;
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
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VSHUFPS source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Extract the 4 floats from each source
            let src1_bytes = src1.to_le_bytes();
            let src2_bytes = src2.to_le_bytes();

            let mut src1_floats = [0f32; 4];
            let mut src2_floats = [0f32; 4];
            for i in 0..4 {
                src1_floats[i] = f32::from_le_bytes([
                    src1_bytes[i * 4],
                    src1_bytes[i * 4 + 1],
                    src1_bytes[i * 4 + 2],
                    src1_bytes[i * 4 + 3],
                ]);
                src2_floats[i] = f32::from_le_bytes([
                    src2_bytes[i * 4],
                    src2_bytes[i * 4 + 1],
                    src2_bytes[i * 4 + 2],
                    src2_bytes[i * 4 + 3],
                ]);
            }

            // Shuffle according to imm8
            let mut result_floats = [0f32; 4];
            result_floats[0] = src1_floats[imm8 & 0x3];
            result_floats[1] = src1_floats[(imm8 >> 2) & 0x3];
            result_floats[2] = src2_floats[(imm8 >> 4) & 0x3];
            result_floats[3] = src2_floats[(imm8 >> 6) & 0x3];

            // Build result
            let mut result_bytes = [0u8; 16];
            for i in 0..4 {
                let bytes = result_floats[i].to_le_bytes();
                result_bytes[i * 4..i * 4 + 4].copy_from_slice(&bytes);
            }

            let result = u128::from_le_bytes(result_bytes);
            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    pub(crate) fn execute_vshufpd(&mut self, inst: &Instruction) -> Result<()> {
        // VSHUFPD - Shuffle Packed Double-Precision Floating-Point Values
        // VEX.256: VSHUFPD ymm1, ymm2, ymm3/m256, imm8
        // VEX.128: VSHUFPD xmm1, xmm2, xmm3/m128, imm8

        if inst.op_count() != 4 {
            return Err(EmulatorError::UnsupportedInstruction(
                "VSHUFPD requires exactly 4 operands".to_string(),
            ));
        }

        let imm8 = inst.immediate8() as usize;

        // Check if we're dealing with YMM (256-bit) or XMM (128-bit) registers
        if inst.op_register(0).is_ymm() {
            // YMM version (256-bit) - contains 4 doubles
            let src1_reg = self.convert_register(inst.op_register(1))?;
            let src1 = self.engine.cpu.try_read_ymm(src1_reg)?;

            let src2 = match inst.op_kind(2) {
                OpKind::Register => {
                    let src2_reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(src2_reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VSHUFPD source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Process each 128-bit lane separately
            let mut result = [0u128; 2];

            for lane in 0..2 {
                let src1_lane = src1[lane];
                let src2_lane = src2[lane];

                // Extract the 2 doubles from each source
                let src1_bytes = src1_lane.to_le_bytes();
                let src2_bytes = src2_lane.to_le_bytes();

                let src1_doubles = [
                    f64::from_le_bytes([
                        src1_bytes[0],
                        src1_bytes[1],
                        src1_bytes[2],
                        src1_bytes[3],
                        src1_bytes[4],
                        src1_bytes[5],
                        src1_bytes[6],
                        src1_bytes[7],
                    ]),
                    f64::from_le_bytes([
                        src1_bytes[8],
                        src1_bytes[9],
                        src1_bytes[10],
                        src1_bytes[11],
                        src1_bytes[12],
                        src1_bytes[13],
                        src1_bytes[14],
                        src1_bytes[15],
                    ]),
                ];
                let src2_doubles = [
                    f64::from_le_bytes([
                        src2_bytes[0],
                        src2_bytes[1],
                        src2_bytes[2],
                        src2_bytes[3],
                        src2_bytes[4],
                        src2_bytes[5],
                        src2_bytes[6],
                        src2_bytes[7],
                    ]),
                    f64::from_le_bytes([
                        src2_bytes[8],
                        src2_bytes[9],
                        src2_bytes[10],
                        src2_bytes[11],
                        src2_bytes[12],
                        src2_bytes[13],
                        src2_bytes[14],
                        src2_bytes[15],
                    ]),
                ];

                // Shuffle according to imm8 bits for this lane
                let bit_offset = lane * 2;
                let result_doubles = [
                    src1_doubles[(imm8 >> bit_offset) & 0x1],
                    src2_doubles[(imm8 >> (bit_offset + 1)) & 0x1],
                ];

                // Build result for this lane
                let mut lane_bytes = [0u8; 16];
                lane_bytes[0..8].copy_from_slice(&result_doubles[0].to_le_bytes());
                lane_bytes[8..16].copy_from_slice(&result_doubles[1].to_le_bytes());
                result[lane] = u128::from_le_bytes(lane_bytes);
            }

            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_ymm(dst_reg, result)?;
        } else {
            // XMM version (128-bit) - contains 2 doubles
            let src1_reg = self.convert_register(inst.op_register(1))?;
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
                _ => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported VSHUFPD source operand type: {:?}",
                        inst.op_kind(2)
                    )));
                }
            };

            // Extract the 2 doubles from each source
            let src1_bytes = src1.to_le_bytes();
            let src2_bytes = src2.to_le_bytes();

            let src1_doubles = [
                f64::from_le_bytes([
                    src1_bytes[0],
                    src1_bytes[1],
                    src1_bytes[2],
                    src1_bytes[3],
                    src1_bytes[4],
                    src1_bytes[5],
                    src1_bytes[6],
                    src1_bytes[7],
                ]),
                f64::from_le_bytes([
                    src1_bytes[8],
                    src1_bytes[9],
                    src1_bytes[10],
                    src1_bytes[11],
                    src1_bytes[12],
                    src1_bytes[13],
                    src1_bytes[14],
                    src1_bytes[15],
                ]),
            ];
            let src2_doubles = [
                f64::from_le_bytes([
                    src2_bytes[0],
                    src2_bytes[1],
                    src2_bytes[2],
                    src2_bytes[3],
                    src2_bytes[4],
                    src2_bytes[5],
                    src2_bytes[6],
                    src2_bytes[7],
                ]),
                f64::from_le_bytes([
                    src2_bytes[8],
                    src2_bytes[9],
                    src2_bytes[10],
                    src2_bytes[11],
                    src2_bytes[12],
                    src2_bytes[13],
                    src2_bytes[14],
                    src2_bytes[15],
                ]),
            ];

            // Shuffle according to imm8
            let result_doubles = [
                src1_doubles[imm8 & 0x1],        // Bit 0 selects from src1
                src2_doubles[(imm8 >> 1) & 0x1], // Bit 1 selects from src2
            ];

            // Build result
            let mut result_bytes = [0u8; 16];
            result_bytes[0..8].copy_from_slice(&result_doubles[0].to_le_bytes());
            result_bytes[8..16].copy_from_slice(&result_doubles[1].to_le_bytes());

            let result = u128::from_le_bytes(result_bytes);
            let dst_reg = self.convert_register(inst.op_register(0))?;
            self.engine.cpu.try_write_xmm(dst_reg, result)?;
        }

        Ok(())
    }

    /// The whole `PREFETCH` family: `PREFETCH`, `PREFETCHW`, `PREFETCHWT1`,
    /// `PREFETCHT0`, `PREFETCHT1`, `PREFETCHT2` and `PREFETCHNTA`.
    ///
    /// Every one of them is a *hint*. The SDM is explicit that they do not
    /// change the architectural state, do not affect flags, and — the part that
    /// decides this implementation — "the operation is a no-op" whenever the
    /// hint cannot be honoured, with an address that is invalid, unmapped or
    /// unreadable simply ignored rather than faulting. An emulator with no
    /// cache hierarchy is the limiting case of "cannot be honoured", so
    /// modelling these as no-ops is the architecture's own answer and not an
    /// approximation of it. That is why `calculate_memory_address` is called
    /// and its result *discarded*, error included: the effective address is
    /// computed because computing it is the only part with a defined effect,
    /// and a bad one must not stop a run that the hardware would not stop.
    ///
    /// # Why `PREFETCH` is dispatched despite an ambiguous CPUID bit
    ///
    /// `PREFETCH` and `PREFETCHW` share the `0F 0D` opcode, and the feature bit
    /// behind them — `CPUID.80000001H:ECX` bit 8 — is read differently by the
    /// two vendors: Intel documents it as `PREFETCHW` alone, AMD as
    /// `PREFETCH` *and* `PREFETCHW` (it is AMD's 3DNow! prefetch, which
    /// outlived the rest of 3DNow!). This engine's vendor string is neither, so
    /// there is no reading of the bit that settles what `PREFETCH` should do
    /// here.
    ///
    /// The ambiguity is resolved in favour of dispatching, because the two
    /// failure modes are not symmetric. Executing a hint that a stricter
    /// reading says is unavailable costs nothing: the instruction has no
    /// architectural effect, so a program that would have taken #UD instead
    /// observes a state identical to one where the prefetch was simply not
    /// useful. Refusing it halts the emulation of a program that runs fine on
    /// real silicon. A hint that stops the run is a worse answer than the
    /// CPUID ambiguity behind it.
    ///
    /// The temporal-locality hints (`T0`/`T1`/`T2`/`NTA`) carry no such
    /// ambiguity — they are SSE, advertised by `CPUID.1:EDX.SSE`, which this
    /// engine sets and backs. `PREFETCHWT1` is likewise gated by its own leaf-7
    /// bit. All of them reduce to the same no-op regardless.
    pub(crate) fn execute_prefetch(&mut self, inst: &Instruction) -> Result<()> {
        let _ = self.calculate_memory_address(inst, 0);
        Ok(())
    }

    pub(crate) fn execute_cmpxchg16b(&mut self, inst: &Instruction) -> Result<()> {
        // CMPXCHG16B: Compare and Exchange 16 Bytes
        // Compares the 128-bit value in RDX:RAX with the 128-bit value at the memory location
        // If equal: ZF=1, memory location = RCX:RBX
        // If not equal: ZF=0, RDX:RAX = memory location
        //
        // This instruction requires the LOCK prefix to be atomic

        if inst.op_count() != 1 || inst.op_kind(0) != OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(
                "CMPXCHG16B requires exactly one memory operand".to_string(),
            ));
        }

        let addr = self.calculate_memory_address(inst, 0)?;

        // Ensure 16-byte alignment for CMPXCHG16B
        if addr & 0xF != 0 {
            return Err(EmulatorError::UnalignedMemoryAccess(addr));
        }

        // Read the 128-bit comparand from RDX:RAX (RDX = high, RAX = low)
        let rax = self.engine.cpu.read_reg(Register::RAX);
        let rdx = self.engine.cpu.read_reg(Register::RDX);
        let comparand = ((rdx as u128) << 64) | (rax as u128);

        // Read the 128-bit value from memory
        let memory_value = self.read_memory_128(addr)?;

        let equal = comparand == memory_value;
        let value = if equal {
            let rbx = self.engine.cpu.read_reg(Register::RBX);
            let rcx = self.engine.cpu.read_reg(Register::RCX);
            ((rcx as u128) << 64) | (rbx as u128)
        } else {
            memory_value
        };
        // A mismatch still writes the unchanged destination. Retain the existing
        // full-width guest write; publish registers/ZF only after it succeeds.
        self.write_memory_128(addr, value)?;
        if !equal {
            self.engine
                .cpu
                .write_reg(Register::RAX, memory_value as u64);
            self.engine
                .cpu
                .write_reg(Register::RDX, (memory_value >> 64) as u64);
        }
        self.engine.cpu.rflags.set(Flags::ZF, equal);

        // CMPXCHG16B only affects the ZF flag, no other flags are modified
        Ok(())
    }
}
