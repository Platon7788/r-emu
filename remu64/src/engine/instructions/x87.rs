use crate::cpu::FpuState;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::f80::{self, Class, F80, Rounding};
use crate::memory::MemoryTrait;
use crate::{EngineMode, HookManager, Register};
use iced_x86::{Code, Instruction};

/// The exception flags of the x87 status word (Intel SDM Vol. 1, 8.1.3).
const FPU_SW_INVALID: u16 = 0x0001;
const FPU_SW_DENORMAL: u16 = 0x0002;
const FPU_SW_ZERO_DIVIDE: u16 = 0x0004;
const FPU_SW_PRECISION: u16 = 0x0020;

/// Found before a result exists: unmasked, one of these leaves the destination
/// and the register stack alone (SDM Vol. 1, 8.5.1-8.5.3).
const BEFORE: u16 = FPU_SW_INVALID | FPU_SW_DENORMAL | FPU_SW_ZERO_DIVIDE;
/// A store to memory is held back by an unmasked OE or UE as well (8.5.4,
/// 8.5.5): memory cannot take the exponent-wrapped result a register can.
const BEFORE_STORE: u16 = BEFORE | Rounding::OVERFLOW | Rounding::UNDERFLOW;

/// The condition-code bits a comparison writes. C0/C2/C3 carry the result and
/// C1 is cleared, since it reports a stack fault's direction rather than
/// anything a compare computed.
const FPU_SW_C0: u16 = 1 << 8;
const FPU_SW_C1: u16 = 1 << 9;
/// Stack fault, always beside IE. C1 says which: set for an overflow.
const FPU_SW_STACK_FAULT: u16 = 1 << 6;
const FPU_SW_C2: u16 = 1 << 10;
const FPU_SW_C3: u16 = 1 << 14;

const UNDERFLOW_FAULT: u16 = FPU_SW_INVALID | FPU_SW_STACK_FAULT;
const OVERFLOW_FAULT: u16 = UNDERFLOW_FAULT | FPU_SW_C1;

/// Does one of `flags` stop the instruction before it writes?
fn held(fpu: &FpuState, flags: u16, before: u16) -> bool {
    flags & before & !fpu.control_word != 0
}

/// **The one place an instruction's exceptions reach the status word.** C1 is
/// replaced by the one in `flags`; ES and B follow the masks, and #MF is taken
/// by the next waiting instruction (`check_x87_wait`). `false`: an unmasked
/// exception holds the instruction back, so nothing may be written or popped.
fn commit(fpu: &mut FpuState, flags: u16, before: u16) -> bool {
    let held = held(fpu, flags, before);
    let flags = if held && flags & FPU_SW_STACK_FAULT == 0 {
        flags & before
    } else {
        flags
    };
    fpu.status_word = (fpu.status_word & !FPU_SW_C1) | flags;
    refresh_x87_summary(fpu);
    !held
}

/// Bytes of FIP in a legacy save image: the REX.W forms hold all 64 bits.
fn saved_pointer_width(inst: &Instruction) -> usize {
    use iced_x86::Mnemonic::*;
    match inst.mnemonic() {
        Fxsave64 | Fxrstor64 | Xsave64 | Xsavec64 | Xrstor64 => 8,
        _ => 4,
    }
}

fn empty(fpu: &FpuState, i: u8) -> bool {
    fpu.tag_of(i) == crate::cpu::FPU_TAG_EMPTY
}

/// Canonical FCW installed by guest control/environment loads. The legacy
/// infinity-control bit (12) is retained even though it has no arithmetic
/// effect. This is not a filter on direct client CPU-context interchange.
fn loaded_x87_control_word(raw: u16) -> u16 {
    (raw & 0x1f3f) | 0x0040
}

/// ES and B summarize pending *unmasked* exceptions, not the incoming
/// image's summary bits. SF is not a seventh independent exception flag.
fn refresh_x87_summary(fpu: &mut FpuState) {
    let pending = fpu.status_word & !fpu.control_word & 0x3f != 0;
    fpu.status_word = (fpu.status_word & !0x8080) | if pending { 0x8080 } else { 0 };
}

#[derive(Clone, Copy)]
enum IntegerDestination {
    Binary(usize),
    PackedBcd,
}

/// Encode an already range-checked integer as eighteen little-endian decimal
/// digits. The sign of the original operand preserves negative zero.
fn packed_decimal(value: i64, negative: bool) -> [u8; 10] {
    let mut remaining = value.unsigned_abs();
    let mut bytes = [0; 10];
    for byte in &mut bytes[..9] {
        *byte = (remaining % 10) as u8 | (((remaining / 10) % 10) as u8) << 4;
        remaining /= 100;
    }
    bytes[9] = u8::from(negative) << 7;
    bytes
}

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

/// The exceptions a comparison raises.
fn compare_flags(a: F80, b: F80, source: Source, quiet_ok: bool) -> u16 {
    let has = |class| a.class() == class || b.class() == class;
    let quiet = !a.is_signalling() && !b.is_signalling();
    if source.empty {
        UNDERFLOW_FAULT
    } else if has(Class::Unsupported) || (has(Class::Nan) && !(quiet_ok && quiet)) {
        FPU_SW_INVALID
    } else if !has(Class::Nan) && (source.denormal || has(Class::Denormal)) {
        FPU_SW_DENORMAL
    } else {
        0
    }
}

/// What an operand's fetch found, beside its value.
#[derive(Clone, Copy, Default)]
struct Source {
    /// A register operand is empty: stack underflow.
    empty: bool,
    /// A memory operand is denormal in its own narrower format.
    denormal: bool,
}

impl Source {
    fn registers(fpu: &FpuState, i: u8, j: u8) -> Source {
        Source {
            empty: empty(fpu, i) || empty(fpu, j),
            denormal: false,
        }
    }
}

/// One x87 arithmetic result and its exceptions, under the x87 NaN rules.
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
fn x87_binary(
    first: F80,
    second: F80,
    denormal: bool,
    rounding: &mut Rounding,
    op: impl FnOnce(F80, F80, &mut Rounding) -> F80,
) -> (F80, u16) {
    // An unsupported operand outranks NaN propagation, and the order is
    // measured: the hardware answers the indefinite even when the other operand
    // is a NaN whose payload the propagation rule would have chosen.
    let (ca, cb) = (first.class(), second.class());
    if ca == Class::Unsupported || cb == Class::Unsupported {
        return (F80::INDEFINITE, FPU_SW_INVALID);
    }
    if let Some(value) = x87_nan_result(first, second, ca, cb) {
        let invalid = first.is_signalling() || second.is_signalling();
        return (value, if invalid { FPU_SW_INVALID } else { 0 });
    }
    let result = op(first, second, rounding);
    if result.is_nan() {
        return (F80::INDEFINITE, FPU_SW_INVALID);
    }
    // ZE outranks DE, as IE does.
    if rounding.status & FPU_SW_ZERO_DIVIDE != 0 {
        return (result, FPU_SW_ZERO_DIVIDE);
    }
    let denormal = denormal || ca == Class::Denormal || cb == Class::Denormal;
    let flag = if denormal { FPU_SW_DENORMAL } else { 0 };
    (result, rounding.status | flag)
}

/// Quiet the selected NaN, if any. Pure selection: callers handle empty,
/// unsupported and signalling operands before publishing the result.
fn x87_nan_result(first: F80, second: F80, ca: Class, cb: Class) -> Option<F80> {
    Some(match (ca, cb) {
        (Class::Nan, Class::Nan) => match second.significand.cmp(&first.significand) {
            std::cmp::Ordering::Greater => second.quieted(),
            std::cmp::Ordering::Less => first.quieted(),
            std::cmp::Ordering::Equal if !first.is_sign_negative() => first.quieted(),
            std::cmp::Ordering::Equal => second.quieted(),
        },
        (Class::Nan, _) => first.quieted(),
        (_, Class::Nan) => second.quieted(),
        _ => return None,
    })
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

    /// How an arithmetic result rounds: `FCW[9:8]` chooses 24, 53 or 64
    /// significand bits and `FCW[11:10]` the direction.
    fn x87_rounding(&self) -> Rounding {
        Rounding::from_control_word(self.engine.cpu.fpu.control_word)
    }

    /// As [`Self::x87_rounding`], for the instructions precision control does
    /// not apply to.
    fn x87_full_rounding(&self) -> Rounding {
        Rounding {
            precision: 64,
            ..self.x87_rounding()
        }
    }

    /// Combine two operands already in mathematical order and settle the
    /// exceptions. `None`: an unmasked one holds the instruction back.
    fn compute(
        &mut self,
        (a, b): (F80, F80),
        source: Source,
        mut rounding: Rounding,
        op: impl FnOnce(F80, F80, &mut Rounding) -> F80,
    ) -> Option<F80> {
        let (result, flags) = if source.empty {
            (F80::INDEFINITE, UNDERFLOW_FAULT)
        } else {
            x87_binary(a, b, source.denormal, &mut rounding, op)
        };
        commit(&mut self.engine.cpu.fpu, flags, BEFORE).then_some(result)
    }

    /// [`Self::compute`] for an instruction that replaces ST(0) alone.
    fn compute_st0(&mut self, rounding: Rounding, op: impl FnOnce(F80, &mut Rounding) -> F80) {
        let fpu = &self.engine.cpu.fpu;
        let source = Source::registers(fpu, 0, 0);
        // ONE is never the operand the NaN and denormal rules pick.
        let operands = (fpu.read_st(0), F80::ONE);
        if let Some(result) = self.compute(operands, source, rounding, |x, _, r| op(x, r)) {
            self.engine.cpu.fpu.write_st(0, result);
        }
    }

    /// [`Self::compute`] for an instruction that replaces ST(1) by a function
    /// of ST(0) and ST(1), then pops.
    fn compute_and_pop(&mut self, op: impl FnOnce(F80, F80, &mut Rounding) -> F80) {
        let fpu = &self.engine.cpu.fpu;
        let operands = (fpu.read_st(0), fpu.read_st(1));
        let source = Source::registers(fpu, 0, 1);
        if let Some(result) = self.compute(operands, source, self.x87_full_rounding(), op) {
            let fpu = &mut self.engine.cpu.fpu;
            fpu.write_st(1, result);
            fpu.pop();
        }
    }

    /// Index of the `ST(i)` operand of a register-form x87 instruction.
    fn sti_index(inst: &Instruction) -> u8 {
        inst.op_register(0).number() as u8
    }

    /// FLD: push a float from memory, or ST(i).
    ///
    /// A signalling NaN in the two narrower formats raises IE and is quieted;
    /// the 80-bit load converts nothing and raises nothing.
    pub(crate) fn execute_fld(&mut self, inst: &Instruction) -> Result<()> {
        let (value, flags) = match inst.code() {
            Code::Fld_m32fp | Code::Fld_m64fp => {
                let (value, source) = self.fpu_source(inst, 0)?;
                if value.is_signalling() {
                    (value.quieted(), FPU_SW_INVALID)
                } else if source.denormal {
                    (value, FPU_SW_DENORMAL)
                } else {
                    (value, 0)
                }
            }
            Code::Fld_m80fp => (self.read_f80(inst)?, 0),
            // FLD ST(i) resolves its source against the *current* TOP, before
            // the push moves it.
            Code::Fld_sti => {
                let (fpu, i) = (&self.engine.cpu.fpu, Self::sti_index(inst));
                if empty(fpu, i) {
                    (F80::INDEFINITE, UNDERFLOW_FAULT)
                } else {
                    (fpu.read_st(i), 0)
                }
            }
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FLD encoding: {:?}",
                    code
                )));
            }
        };
        self.push_loaded(value, flags);
        Ok(())
    }

    /// Push a loaded value, or the indefinite onto a full stack.
    fn push_loaded(&mut self, value: F80, flags: u16) {
        let fpu = &mut self.engine.cpu.fpu;
        let (value, flags) = if empty(fpu, 7) || flags & FPU_SW_STACK_FAULT != 0 {
            (value, flags)
        } else {
            (F80::INDEFINITE, OVERFLOW_FAULT)
        };
        // An unmasked DE does not hold a load back (measured).
        if commit(fpu, flags, FPU_SW_INVALID) {
            fpu.push(value);
        }
    }

    /// FLD1 / FLDZ / FLDPI / FLDL2E / FLDL2T / FLDLG2 / FLDLN2: push a constant.
    ///
    /// Intel SDM Vol. 2: round the internal constant to extended precision
    /// using RC, independently of PC. The public F80 constants are the
    /// nearest values. Of the five inexact values, only log2(10) has its
    /// nearest value at the lower endpoint. Zero and one are exact.
    pub(crate) fn execute_fld_const(&mut self, nearest: F80) -> Result<()> {
        use super::RoundingMode::{Down, Up, Zero};

        let rc = self.x87_rounding().mode;
        let significand = match (rc, nearest) {
            (Down | Zero, F80::PI | F80::LOG2_E | F80::LOG10_2 | F80::LN_2) => {
                nearest.significand - 1
            }
            (Up, F80::LOG2_10) => nearest.significand + 1,
            _ => nearest.significand,
        };
        let value = F80 {
            significand,
            ..nearest
        };
        // Rounding the constant does not raise PE.
        self.push_loaded(value, 0);
        Ok(())
    }

    /// FST / FSTP: store ST(0), popping afterwards for the P forms.
    ///
    /// The store is a second rounding: the register is 64 significand bits wide
    /// whatever `m32fp` or `m64fp` can hold. Only the two narrowing forms
    /// convert, so only they signal IE for a value, and OE, UE and PE.
    ///
    /// On the tested AMD host the undocumented FSTPNCE (D9 D8+i) both
    /// checks for an already pending exception and, when allowed to execute,
    /// stores and pops like FSTP ST(i). Dispatch performs the wait check.
    pub(crate) fn execute_fst(&mut self, inst: &Instruction) -> Result<()> {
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

        let fpu = &self.engine.cpu.fpu;
        let (value, mut flags) = if empty(fpu, 0) {
            (F80::INDEFINITE, UNDERFLOW_FAULT)
        } else {
            (fpu.read_st(0), 0)
        };
        let narrow = match inst.code() {
            Code::Fst_m32fp | Code::Fstp_m32fp => Some((4, 8, 23)),
            Code::Fst_m64fp | Code::Fstp_m64fp => Some((8, 11, 52)),
            _ => None,
        };
        let written = if let Some((size, exponent_bits, fraction_bits)) = narrow {
            let mut rounding = self.x87_rounding();
            let bits = value.to_ieee_bits(exponent_bits, fraction_bits, &mut rounding);
            flags |= if value.is_signalling() || value.is_unsupported() {
                FPU_SW_INVALID
            } else {
                rounding.status
            };
            let addr = self.calculate_memory_address(inst, 0)?;
            self.store_x87(addr, &bits.to_le_bytes()[..size], flags, BEFORE_STORE)?
        } else if inst.code() == Code::Fstp_m80fp {
            let addr = self.calculate_memory_address(inst, 0)?;
            self.store_x87(addr, &value.to_bytes(), flags, BEFORE)?
        } else {
            // The destination is resolved before the pop, exactly as for FLD.
            let fpu = &mut self.engine.cpu.fpu;
            let written = commit(fpu, flags, BEFORE);
            if written {
                fpu.write_st(Self::sti_index(inst), value);
            }
            written
        };
        if pops && written {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    /// Store `bytes`, or only check that they could be stored when an unmasked
    /// exception holds the instruction back; then settle the exceptions.
    fn store_x87(&mut self, addr: u64, bytes: &[u8], flags: u16, before: u16) -> Result<bool> {
        if !held(&self.engine.cpu.fpu, flags, before) {
            self.mem_write_with_hooks(addr, bytes)?;
        } else if let Err(error) = self.check_suppressed_x87_store(addr, bytes.len()) {
            self.repair_write_fault(error)?;
            self.check_suppressed_x87_store(addr, bytes.len())?;
        }
        Ok(commit(&mut self.engine.cpu.fpu, flags, before))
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
        self.push_loaded(value, 0);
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
        self.store_st0_as_integer(inst, IntegerDestination::Binary(width), mode, pops)
    }

    /// Convert once in binary80. Masked invalid stores the destination's
    /// indefinite; unmasked invalid suppresses write and pop, but not the
    /// write-permission check. Inexact stores complete before reporting #P.
    fn store_st0_as_integer(
        &mut self,
        inst: &Instruction,
        dest: IntegerDestination,
        mode: super::RoundingMode,
        pops: bool,
    ) -> Result<()> {
        use crate::f80::IntegerRounding;
        let fpu = &self.engine.cpu.fpu;
        let value = fpu.read_st(0);
        let empty = empty(fpu, 0);
        let (size, bits) = match dest {
            IntegerDestination::Binary(size) => (size, (size * 8) as u32),
            IntegerDestination::PackedBcd => (10, 64),
        };
        let (integer, rounding) = if empty {
            (-1i64 << (bits - 1), IntegerRounding::Invalid)
        } else {
            value.to_int_with_status(bits, mode)
        };
        // The BCD limit must be checked *after* rounding, as an integer.
        let invalid = rounding == IntegerRounding::Invalid
            || matches!(dest, IntegerDestination::PackedBcd) && integer.unsigned_abs() >= BCD_LIMIT;
        let raised = if invalid {
            FPU_SW_INVALID | if empty { FPU_SW_STACK_FAULT } else { 0 }
        } else if let IntegerRounding::Inexact {
            increased_magnitude,
        } = rounding
        {
            FPU_SW_PRECISION | if increased_magnitude { FPU_SW_C1 } else { 0 }
        } else {
            0
        };

        let bytes = match dest {
            IntegerDestination::PackedBcd if invalid => BCD_INDEFINITE,
            IntegerDestination::PackedBcd => packed_decimal(integer, value.is_sign_negative()),
            IntegerDestination::Binary(_) => {
                let mut bytes = [0; 10];
                bytes[..8].copy_from_slice(&integer.to_le_bytes());
                bytes
            }
        };
        let addr = self.calculate_memory_address(inst, 0)?;
        if self.store_x87(addr, &bytes[..size], raised, BEFORE)? && pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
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
    /// Every encoding requests a pop; an unmasked invalid conversion suppresses it.
    ///
    /// Out of range is `float_to_int_checked`'s answer, the integer indefinite,
    /// not a saturated value — see [`execute_fist`](Self::execute_fist), whose note
    /// on why the width has to reach the conversion applies here unchanged.
    ///
    /// Inexact truncation sets PE; its magnitude never rounds up, so C1 is clear.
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

        self.store_st0_as_integer(
            inst,
            IntegerDestination::Binary(width),
            super::RoundingMode::Zero,
            true,
        )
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
    /// Like floating-point FDIV, the integer forms report ZE on a finite
    /// nonzero numerator over either signed zero.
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
        self.arithmetic(op, reversed, 0, source, Source::default());
        Ok(())
    }

    /// FICOM / FICOMP: compare ST(0) against a signed integer from memory.
    pub(crate) fn execute_ficom(&mut self, inst: &Instruction) -> Result<()> {
        let pops = match inst.code() {
            Code::Ficom_m16int | Code::Ficom_m32int => 0,
            Code::Ficomp_m16int | Code::Ficomp_m32int => 1,
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FICOM encoding: {:?}",
                    code
                )));
            }
        };
        let source = self.int_source(inst)?;
        self.compare_st0(source, Source::default(), false, pops);
        Ok(())
    }

    /// FTST: compare ST(0) against `+0.0`. `-0.0` compares equal to it.
    pub(crate) fn execute_ftst(&mut self) -> Result<()> {
        self.compare_st0(F80::ZERO, Source::default(), false, 0);
        Ok(())
    }

    /// The comparison every `FCOM`, `FUCOM`, `FICOM` and `FTST` makes, reported
    /// in the status word's condition codes. An empty operand, a NaN and an
    /// unsupported encoding are unordered; a quiet NaN raises IE unless
    /// `quiet_ok`, which is all that tells `FUCOM` from `FCOM`.
    fn compare_st0(&mut self, other: F80, mut source: Source, quiet_ok: bool, pops: u8) {
        let fpu = &mut self.engine.cpu.fpu;
        let top = fpu.read_st(0);
        source.empty |= empty(fpu, 0);
        if !commit(fpu, compare_flags(top, other, source, quiet_ok), BEFORE) {
            return;
        }
        let codes = if source.empty {
            FPU_SW_C0 | FPU_SW_C2 | FPU_SW_C3
        } else {
            compare_condition_codes(top, other)
        };
        self.write_condition_codes(codes);
        for _ in 0..pops {
            self.engine.cpu.fpu.pop();
        }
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

    /// FXTRACT: replace ST(0) by its exponent and push its significand.
    ///
    /// A zero is `-inf` and itself, with ZE; an infinity is `+inf` and itself;
    /// a NaN is itself twice, quieted.
    pub(crate) fn execute_fxtract(&mut self) -> Result<()> {
        let value = self.engine.cpu.fpu.read_st(0);
        let (exponent, significand, flags) = match value.class() {
            Class::Nan if value.is_signalling() => {
                (value.quieted(), value.quieted(), FPU_SW_INVALID)
            }
            Class::Nan => (value, value, 0),
            Class::Unsupported => (F80::INDEFINITE, F80::INDEFINITE, FPU_SW_INVALID),
            Class::Zero => (F80::NEG_INFINITY, value, FPU_SW_ZERO_DIVIDE),
            Class::Infinity => (F80::INFINITY, value, 0),
            class => {
                let (exponent, significand) = value.split_exponent();
                let denormal = class == Class::Denormal;
                let flags = if denormal { FPU_SW_DENORMAL } else { 0 };
                (exponent, significand, flags)
            }
        };
        self.replace_and_push(exponent, significand, flags);
        Ok(())
    }

    /// Write ST(0), then push: FXTRACT, FSINCOS and FPTAN. An empty ST(0) or a
    /// full stack makes both the indefinite.
    fn replace_and_push(&mut self, replaced: F80, pushed: F80, flags: u16) -> bool {
        let fpu = &mut self.engine.cpu.fpu;
        let fault = if empty(fpu, 0) {
            UNDERFLOW_FAULT
        } else if !empty(fpu, 7) {
            OVERFLOW_FAULT
        } else {
            0
        };
        let (replaced, pushed, flags) = if fault != 0 {
            (F80::INDEFINITE, F80::INDEFINITE, fault)
        } else {
            (replaced, pushed, flags)
        };
        let written = commit(fpu, flags, BEFORE);
        if written {
            fpu.write_st(0, replaced);
            fpu.push(pushed);
        }
        written
    }

    /// Read the `ST(i)` operand at `index`, or a 32/64-bit float from memory.
    ///
    /// A memory NaN comes back *unquieted*: the x87 rule picks the NaN with the
    /// larger significand as they arrive, and quieting first would change which
    /// operand wins (measured).
    fn fpu_source(&mut self, inst: &Instruction, operand: u32) -> Result<(F80, Source)> {
        if inst.op_kind(operand) == iced_x86::OpKind::Register {
            let i = inst.op_register(operand).number() as u8;
            let fpu = &self.engine.cpu.fpu;
            return Ok((fpu.read_st(i), Source::registers(fpu, i, i)));
        }
        let addr = self.calculate_memory_address(inst, operand)?;
        // A denormal of the memory format is an ordinary number in a register,
        // so it is classified before it is widened.
        let (value, denormal) = if inst.memory_size().size() == 4 {
            let bits = self.read_memory_sized(addr, 4)? as u32;
            (
                F80::from_f32_bits(bits),
                f32::from_bits(bits).is_subnormal(),
            )
        } else {
            let value = f64::from_bits(self.read_memory_sized(addr, 8)?);
            (F80::from_f64(value), value.is_subnormal())
        };
        let source = Source {
            empty: false,
            denormal,
        };
        Ok((value, source))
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

    /// FCOM/FCOMP/FCOMPP and the unordered FUCOM forms.
    pub(crate) fn execute_fcom(&mut self, inst: &Instruction) -> Result<()> {
        let (operand, pops, quiet_ok) = match inst.code() {
            Code::Fcom_m32fp | Code::Fcom_m64fp => (Some(0), 0, false),
            Code::Fcomp_m32fp | Code::Fcomp_m64fp => (Some(0), 1, false),
            Code::Fcom_st0_sti | Code::Fcom_st0_sti_DCD0 => (Some(1), 0, false),
            Code::Fcomp_st0_sti | Code::Fcomp_st0_sti_DCD8 | Code::Fcomp_st0_sti_DED0 => {
                (Some(1), 1, false)
            }
            Code::Fcompp => (None, 2, false),
            Code::Fucom_st0_sti => (Some(1), 0, true),
            Code::Fucomp_st0_sti => (Some(1), 1, true),
            Code::Fucompp => (None, 2, true),
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FCOM encoding: {:?}",
                    code
                )));
            }
        };
        let (other, source) = match operand {
            Some(operand) => self.fpu_source(inst, operand)?,
            None => {
                let fpu = &self.engine.cpu.fpu;
                (fpu.read_st(1), Source::registers(fpu, 1, 1))
            }
        };
        self.compare_st0(other, source, quiet_ok, pops);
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
            Code::Fcomi_st0_sti => (false, false),
            Code::Fcomip_st0_sti => (true, false),
            Code::Fucomi_st0_sti => (false, true),
            Code::Fucomip_st0_sti => (true, true),
            code => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported FCOMI encoding: {:?}",
                    code
                )));
            }
        };

        use crate::cpu::Flags;
        let fpu = &mut self.engine.cpu.fpu;
        let i = inst.op_register(1).number() as u8;
        let (top, other) = (fpu.read_st(0), fpu.read_st(i));
        let source = Source::registers(fpu, 0, i);
        let c1 = fpu.status_word & FPU_SW_C1;
        let go = commit(fpu, compare_flags(top, other, source, quiet_ok), BEFORE);
        if !source.empty {
            // Unlike the other compares, these leave C1 alone (measured on AMD).
            fpu.status_word |= c1;
        }
        if !go {
            return Ok(());
        }
        let relation = if source.empty {
            None
        } else {
            top.partial_cmp_ieee(other)
        };

        self.engine
            .cpu
            .rflags
            .remove(Flags::ZF | Flags::CF | Flags::PF | Flags::OF | Flags::SF | Flags::AF);
        match relation {
            Some(std::cmp::Ordering::Greater) => {}
            Some(std::cmp::Ordering::Less) => self.engine.cpu.rflags.insert(Flags::CF),
            Some(std::cmp::Ordering::Equal) => self.engine.cpu.rflags.insert(Flags::ZF),
            None => self
                .engine
                .cpu
                .rflags
                .insert(Flags::ZF | Flags::CF | Flags::PF),
        }

        if pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    /// `ST(dst) := ST(dst) op other`, or the operands swapped. `false`: an
    /// unmasked exception held the instruction back.
    fn arithmetic(
        &mut self,
        op: FpuOp,
        reversed: bool,
        dst: u8,
        other: F80,
        mut source: Source,
    ) -> bool {
        let fpu = &self.engine.cpu.fpu;
        source.empty |= empty(fpu, dst);
        let value = fpu.read_st(dst);
        let operands = if reversed {
            (other, value)
        } else {
            (value, other)
        };
        let result = self.compute(operands, source, self.x87_rounding(), |a, b, r| match op {
            FpuOp::Add => f80::add(a, b, r),
            FpuOp::Sub => f80::sub(a, b, r),
            FpuOp::Mul => f80::mul(a, b, r),
            FpuOp::Div => f80::div(a, b, r),
        });
        if let Some(result) = result {
            self.engine.cpu.fpu.write_st(dst, result);
        }
        result.is_some()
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
        let (operand, dst, pops) = match inst.code() {
            Fadd_m32fp | Fadd_m64fp | Fmul_m32fp | Fmul_m64fp | Fsub_m32fp | Fsub_m64fp
            | Fsubr_m32fp | Fsubr_m64fp | Fdiv_m32fp | Fdiv_m64fp | Fdivr_m32fp | Fdivr_m64fp => {
                (0, 0, false)
            }
            Faddp_sti_st0 | Fmulp_sti_st0 | Fsubp_sti_st0 | Fsubrp_sti_st0 | Fdivp_sti_st0
            | Fdivrp_sti_st0 => (1, Self::sti_index(inst), true),
            _ => (1, Self::sti_index(inst), false),
        };
        let (value, source) = self.fpu_source(inst, operand)?;
        if self.arithmetic(op, reversed, dst, value, source) && pops {
            self.engine.cpu.fpu.pop();
        }
        Ok(())
    }

    pub(crate) fn execute_fldcw(&mut self, inst: &Instruction) -> Result<()> {
        let addr = self.calculate_memory_address(inst, 0)?;
        self.engine.cpu.fpu.control_word =
            loaded_x87_control_word(self.read_memory_sized(addr, 2)? as u16);
        refresh_x87_summary(&mut self.engine.cpu.fpu);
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
        fpu.control_word = loaded_x87_control_word(u16::from_le_bytes([image[0], image[1]]));
        fpu.top = ((status_word >> 11) & 7) as u8;
        fpu.status_word = status_word & !0x3800;
        refresh_x87_summary(fpu);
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
        refresh_x87_summary(&mut self.engine.cpu.fpu);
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
    /// * A masked invalid conversion writes the indefinite and pops. An
    ///   unmasked invalid conversion checks destination permissions but writes
    ///   nothing and does not pop. Inexact conversion stores the rounded
    ///   value and pops even when #P is pending for the next waiting operation.
    pub(crate) fn execute_fbstp(&mut self, inst: &Instruction) -> Result<()> {
        let mode = super::RoundingMode::from_x87_control_word(self.engine.cpu.fpu.control_word);
        self.store_st0_as_integer(inst, IntegerDestination::PackedBcd, mode, true)
    }

    /// Only for a suppressed store (2–10 bytes). Query guest write permission,
    /// not a readable slice, a writable COW page, or fabricated write data.
    fn check_suppressed_x87_store(&self, addr: u64, len: usize) -> Result<()> {
        use crate::{AccessKind, Permission};
        for offset in 0..len {
            let address = addr.checked_add(offset as u64).ok_or_else(|| {
                EmulatorError::InvalidArgument(
                    "x87 store destination wraps the address space".into(),
                )
            })?;
            let size = len - offset;
            let kind = AccessKind::Write;
            match self.engine.memory.permissions(address) {
                Ok(p) if p.contains(Permission::WRITE) => {}
                Ok(_) | Err(EmulatorError::PermissionDenied { .. }) => {
                    return Err(EmulatorError::PermissionDenied {
                        address,
                        size,
                        kind,
                    });
                }
                Err(EmulatorError::UnmappedMemory { .. }) => {
                    return Err(EmulatorError::UnmappedMemory {
                        address,
                        size,
                        kind,
                    });
                }
                Err(other) => return Err(other),
            }
        }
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

        self.push_loaded(value, 0);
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

    /// FSQRT. A negative operand other than -0 is an invalid operation.
    pub(crate) fn execute_fsqrt(&mut self, _inst: &Instruction) -> Result<()> {
        self.compute_st0(self.x87_rounding(), |value, r| {
            if value.is_sign_negative() && !value.is_zero() {
                F80::INDEFINITE
            } else {
                f80::sqrt(value, r)
            }
        });
        Ok(())
    }

    /// FABS / FCHS: clear or flip ST(0)'s sign bit. Neither raises anything for
    /// any operand but an empty one, so a signalling NaN passes through.
    pub(crate) fn execute_fabs(&mut self, _inst: &Instruction) -> Result<()> {
        self.change_sign(F80::abs);
        Ok(())
    }

    fn change_sign(&mut self, f: fn(F80) -> F80) {
        let fpu = &mut self.engine.cpu.fpu;
        let (value, flags) = if empty(fpu, 0) {
            (F80::INDEFINITE, UNDERFLOW_FAULT)
        } else {
            (f(fpu.read_st(0)), 0)
        };
        if commit(fpu, flags, BEFORE) {
            fpu.write_st(0, value);
        }
    }

    pub(crate) fn execute_fchs(&mut self, _inst: &Instruction) -> Result<()> {
        self.change_sign(|value| -value);
        Ok(())
    }

    /// FRNDINT: round ST(0) to an integral value, by the control word's RC.
    pub(crate) fn execute_frndint(&mut self, _inst: &Instruction) -> Result<()> {
        self.compute_st0(self.x87_full_rounding(), |value, r| {
            value.round_to_integral(r)
        });
        Ok(())
    }

    /// Reduce ST(0) modulo ST(1) once. Exact final steps publish Q2/Q1/Q0
    /// in C0/C3/C1; partial steps set C2 and retain the divisor for resume.
    pub(crate) fn execute_fprem(&mut self, inst: &Instruction) -> Result<()> {
        let nearest = matches!(inst.code(), Code::Fprem1);
        let fpu = &self.engine.cpu.fpu;
        let operands = (fpu.read_st(0), fpu.read_st(1));
        let source = Source::registers(fpu, 0, 1);
        // The remainder is exact, so neither RC nor PC applies to it.
        let rounding = Rounding {
            mode: super::RoundingMode::Nearest,
            ..self.x87_full_rounding()
        };
        let mut quotient = Some(0);
        let result = self.compute(operands, source, rounding, |a, b, r| {
            if a.is_infinite() || b.is_zero() {
                return F80::INDEFINITE;
            }
            let (value, q) = f80::remainder_step(a, b, nearest, r);
            quotient = q;
            value
        });
        let Some(result) = result else {
            return Ok(());
        };
        let codes = match quotient {
            None => FPU_SW_C2,
            Some(q) => [(1, FPU_SW_C1), (2, FPU_SW_C3), (4, FPU_SW_C0)]
                .iter()
                .filter(|(bit, _)| q & bit != 0)
                .fold(0, |codes, (_, code)| codes | code),
        };
        self.write_condition_codes(codes);
        self.engine.cpu.fpu.write_st(0, result);
        Ok(())
    }

    /// FSCALE: ST(0) := ST(0) * 2^trunc(ST(1)), leaving ST(1) in place.
    ///
    /// A *finite* scale, however huge, leaves a zero or an infinity unchanged
    /// (measured: `FSCALE(-inf, -9.2e18)` is `-inf`). An infinite one is the
    /// product it looks like, so `FSCALE(+inf, -inf)` is an invalid operation.
    pub(crate) fn execute_fscale(&mut self, _inst: &Instruction) -> Result<()> {
        let fpu = &self.engine.cpu.fpu;
        let operands = (fpu.read_st(0), fpu.read_st(1));
        let source = Source::registers(fpu, 0, 1);
        let rounding = self.x87_full_rounding();
        let result = self.compute(operands, source, rounding, |a, b, r| {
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
            let (scale, out_of_range) = b.to_int_checked(64, super::RoundingMode::Zero);
            let scale = if out_of_range {
                if b.is_sign_negative() {
                    i64::MIN
                } else {
                    i64::MAX
                }
            } else {
                scale
            };
            a.scale_by(scale, r)
        });
        if let Some(result) = result {
            self.engine.cpu.fpu.write_st(0, result);
        }
        Ok(())
    }

    /// F2XM1: ST(0) := 2^ST(0) − 1 (Intel SDM Vol. 2, F2XM1).
    ///
    /// # Precision
    ///
    /// Most transcendental operations narrow to binary64 before the host
    /// library call. FYL2X instead works on the extended input and keeps
    /// guard bits until the final product is rounded (see `f80::mul_log2`).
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
        self.compute_st0(self.x87_full_rounding(), |x, r| {
            if x.is_zero() || x == F80::ONE {
                x
            } else if x == -F80::ONE {
                F80::new(true, F80::ONE.biased_exponent() - 1, 1 << 63)
            } else if x.biased_exponent() < F80::ONE.biased_exponent() {
                f80::exp2_minus_one(x, r)
            } else if x == F80::NEG_INFINITY {
                -F80::ONE
            } else {
                // Undefined for a finite operand; an infinity is itself.
                x
            }
        });
        Ok(())
    }

    /// FYL2X: compute ST(1) * log2(ST(0)), then pop — so the result ends up in
    /// the new ST(0). The integer log kernel does not narrow either operand.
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
        self.compute_and_pop(f80::mul_log2);
        Ok(())
    }

    /// FYL2XP1: compute ST(1) * log2(1 + ST(0)), then pop. The log kernel
    /// keeps the small operand rather than rounding 1 + ST(0) first.
    pub(crate) fn execute_fyl2xp1(&mut self, _inst: &Instruction) -> Result<()> {
        self.compute_and_pop(f80::mul_log2p1);
        Ok(())
    }

    /// FPATAN: compute atan2(ST(1), ST(0)), then pop — result in the new
    /// ST(0). Keep the extended exponent through the angle reduction.
    pub(crate) fn execute_fpatan(&mut self, _inst: &Instruction) -> Result<()> {
        self.compute_and_pop(|x, y, r| f80::atan2(y, x, r));
        Ok(())
    }

    /// FSIN, FCOS, FSINCOS and FPTAN: `f` gives the new ST(0) and, for the last
    /// two, the value to push.
    ///
    /// Where the SDM's pseudocode and its exception table disagree, the host
    /// decides: an infinity is an invalid operation, and a NaN propagates into
    /// *both* slots of a pushing form. Only a finite magnitude at or above 2^63
    /// is out of range, which sets C2 and leaves the stack alone.
    fn trigonometric(
        &mut self,
        pushes: bool,
        f: impl FnOnce(f80::TrigArgument, &mut Rounding) -> (F80, F80),
    ) -> Result<()> {
        const LIMIT: u16 = 16383 + 63;
        let fpu = &mut self.engine.cpu.fpu;
        let value = fpu.read_st(0);
        fpu.status_word &= !FPU_SW_C2;
        let occupied = !empty(fpu, 0) && (!pushes || empty(fpu, 7));
        if occupied
            && value.biased_exponent() >= LIMIT
            && matches!(value.class(), Class::Normal | Class::Denormal)
        {
            fpu.status_word = (fpu.status_word & !FPU_SW_C1) | FPU_SW_C2;
            return Ok(());
        }
        let mut pushed = None;
        let op = |x: F80, r: &mut Rounding| {
            if x.is_infinite() {
                return F80::INDEFINITE;
            }
            let (result, second) = f(f80::TrigArgument::new(x), r);
            pushed = Some(second);
            result
        };
        if pushes {
            let mut rounding = self.x87_full_rounding();
            let (result, flags) = if occupied {
                x87_binary(value, F80::ONE, false, &mut rounding, |x, _, r| op(x, r))
            } else {
                (F80::INDEFINITE, 0)
            };
            self.replace_and_push(result, pushed.unwrap_or(result), flags);
        } else {
            self.compute_st0(self.x87_full_rounding(), op);
        }
        Ok(())
    }

    /// FSIN. Large finite angles are reduced against the x87 value of pi.
    pub(crate) fn execute_fsin(&mut self, _inst: &Instruction) -> Result<()> {
        self.trigonometric(false, |x, r| (x.sin(r), F80::ZERO))
    }

    pub(crate) fn execute_fcos(&mut self, _inst: &Instruction) -> Result<()> {
        self.trigonometric(false, |x, r| (x.cos(r), F80::ZERO))
    }

    /// FSINCOS: the sine replaces ST(0) and the cosine is pushed.
    pub(crate) fn execute_fsincos(&mut self, _inst: &Instruction) -> Result<()> {
        self.trigonometric(true, |x, r| x.sin_cos(r))
    }

    /// FPTAN: the tangent replaces ST(0) and 1.0 is pushed.
    pub(crate) fn execute_fptan(&mut self, _inst: &Instruction) -> Result<()> {
        self.trigonometric(true, |x, r| (x.tan(r), F80::ONE))
    }

    /// With both operands occupied, FCMOVcc moves `ST(i)` into `ST(0)`
    /// when the integer condition holds, otherwise preserving the destination.
    ///
    /// The conditions are read out of EFLAGS, not out of the FPU status word,
    /// which is the whole point of the family: `FCOMI` leaves its answer in
    /// CF/ZF/PF and an `FCMOVcc` then acts on it without a round trip through
    /// `FNSTSW AX` and `SAHF`. Only CF, ZF and PF are consulted — there is no
    /// signed member of this family, because the values being selected between
    /// were compared as floats and `FCOMI`'s three-bit answer has no SF or OF
    /// in it.
    ///
    /// Test both logical tags regardless of the predicate. Masked stack
    /// underflow writes the indefinite to ST(0) and clears C1. On ordinary
    /// moves leave the x87 condition codes alone; C0/C2/C3 are undefined.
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

        let source = inst.op_register(1).number() as u8;
        let fpu = &mut self.engine.cpu.fpu;
        if empty(fpu, 0) || empty(fpu, source) {
            if commit(fpu, UNDERFLOW_FAULT, BEFORE) {
                fpu.write_st(0, F80::INDEFINITE);
            }
        } else if condition {
            fpu.write_st(0, fpu.read_st(source));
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
    /// Deliver no guest handler: like other architectural user-mode faults,
    /// report #MF to the caller. Non-waiting FN operations may still inspect,
    /// mask or clear the pending state and a client can then retry.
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
    pub(crate) fn check_x87_wait(&mut self, ip: u64) -> Result<()> {
        let fpu = &self.engine.cpu.fpu;
        if fpu.status_word & !fpu.control_word & 0x3f != 0 {
            // Execution pre-advances RIP. Unlike a trap, #MF is restartable
            // at the waiting instruction, not the instruction following it.
            self.engine.cpu.rip = ip;
            return Err(EmulatorError::FaultsInUserMode(
                "pending unmasked x87 floating-point exception (#MF)".into(),
            ));
        }
        Ok(())
    }

    /// FXCH: swap ST(0) and ST(i), an empty one counting as the indefinite.
    pub(crate) fn execute_fxch(&mut self, inst: &Instruction) -> Result<()> {
        let index = inst.op_register(1).number() as u8;
        let fpu = &mut self.engine.cpu.fpu;
        let read = |i| {
            if empty(fpu, i) {
                F80::INDEFINITE
            } else {
                fpu.read_st(i)
            }
        };
        let (a, b) = (read(0), read(index));
        let underflow = Source::registers(fpu, 0, index).empty;
        if commit(fpu, if underflow { UNDERFLOW_FAULT } else { 0 }, BEFORE) {
            fpu.write_st(0, b);
            fpu.write_st(index, a);
        }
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
    /// A guest restore with sticky unmasked flags sets ES/B. FNCLEX clears
    /// both, permitting a faulted waiting instruction to be retried.
    pub(crate) fn execute_fnclex(&mut self) -> Result<()> {
        self.engine.cpu.fpu.status_word &= !0x80FF;
        Ok(())
    }

    /// FDECSTP / FINCSTP: step TOP by one, mod 8, without touching any
    /// register's value or tag.
    pub(crate) fn execute_fdecstp(&mut self) -> Result<()> {
        let fpu = &mut self.engine.cpu.fpu;
        fpu.top = fpu.top.wrapping_sub(1) & 7;
        fpu.status_word &= !FPU_SW_C1;
        Ok(())
    }

    pub(crate) fn execute_fincstp(&mut self) -> Result<()> {
        let fpu = &mut self.engine.cpu.fpu;
        fpu.top = (fpu.top + 1) & 7;
        fpu.status_word &= !FPU_SW_C1;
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
    pub(crate) fn store_x87_legacy_state(&self, inst: &Instruction, image: &mut [u8; 512]) {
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
        // Byte 5 is reserved, and 6-23 are FOP/FIP/FDP. The opcode and the data
        // pointer are not tracked and go out as zero.
        image[5..24].fill(0);
        let width = saved_pointer_width(inst);
        image[8..8 + width].copy_from_slice(&fpu.last_instruction_pointer.to_le_bytes()[..width]);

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
    pub(crate) fn load_x87_legacy_state(&mut self, inst: &Instruction, image: &[u8; 512]) {
        let status_word = u16::from_le_bytes([image[2], image[3]]);
        let abridged_tag = image[4];

        let fpu = &mut self.engine.cpu.fpu;
        fpu.control_word = loaded_x87_control_word(u16::from_le_bytes([image[0], image[1]]));
        fpu.top = ((status_word >> 11) & 7) as u8;
        fpu.status_word = status_word & !0x3800;
        refresh_x87_summary(fpu);
        let width = saved_pointer_width(inst);
        let mut pointer = [0; 8];
        pointer[..width].copy_from_slice(&image[8..8 + width]);
        fpu.last_instruction_pointer = u64::from_le_bytes(pointer);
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
    /// FXSAVE only in the width of the FIP/FDP fields.
    ///
    /// Layout (Intel SDM Vol. 2A "FXSAVE"): FCW/FSW at 0/2, the abridged FTW
    /// at 4, FIP at 8, FOP/FDP left zero in 6-23, MXCSR and its mask at 24/28, the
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
        self.store_x87_legacy_state(inst, &mut image);

        image[24..28].copy_from_slice(&self.engine.cpu.mxcsr.to_le_bytes());
        image[28..32].copy_from_slice(&self.engine.cpu.mxcsr_mask().to_le_bytes());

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

        self.load_x87_legacy_state(inst, &image);

        // Only the bits MXCSR_MASK says this processor implements; the rest of
        // the field is reserved and an image carrying garbage there must not be
        // able to set them. Same constant this handler's inverse *reports* at
        // offset 28, so the claim and the enforcement cannot drift.
        self.engine.cpu.mxcsr = u32::from_le_bytes(image[24..28].try_into().expect("four bytes"))
            & self.engine.cpu.mxcsr_mask();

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
