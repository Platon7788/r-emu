//! The FMA family: `VFMADD`, `VFMSUB`, `VFNMADD`, `VFNMSUB`, `VFMADDSUB` and
//! `VFMSUBADD`, in their `132`/`213`/`231` operand orders and their `ps`/`pd`/
//! `ss`/`sd` widths — 60 mnemonics and 96 encodings over one arithmetic core.
//!
//! Everything that varies between those 96 is a row of [`form_of`]'s table:
//! which two operands multiply, which one is added, whether the product or the
//! addend is negated, whether the parity of the lane flips the addend's sign,
//! and how wide a lane is. Each active lane passes its three operands through
//! DAZ before calling [`flagged_fma`]. The exact integer product and addend
//! are combined before any rounding; the guest MXCSR selects rounding and FTZ.
//! No fused or intermediate arithmetic inherits the caller's host environment.
//!
//! # What was measured rather than read
//!
//! Every rule below was taken off this host with a probe — three distinct
//! operands per position, distinct NaN payloads per operand — before any of it
//! was written, and all of it is gated by `tests/differential/fma.rs` against
//! the silicon afterwards:
//!
//! * **The operand orders.** `132` is `dst*src3 + src2`, `213` is
//!   `src2*dst + src3`, `231` is `src2*src3 + dst`. With `dst=3, src2=5,
//!   src3=7` the hardware answers 26, 22 and 38 — three different numbers, so
//!   the three orders are separated by that draw and by no draw in which two
//!   of the operands coincide.
//! * **NaN priority follows the arithmetic roles, not the encoded operand
//!   positions.** The first multiplicand wins, then the second, then the
//!   addend — which is a *different* register order in each of the three
//!   forms, and is why [`Order::roles`] returns the operands already sorted
//!   into those roles. Measured: `132` prefers dst, then src3, then src2;
//!   `213` prefers src2, then dst, then src3; `231` prefers src2, then src3,
//!   then dst. Signalling versus quiet does not reorder them — position
//!   decides, and the winner is quieted.
//! * **A NaN operand beats an invalid operation.** `inf * 0 + QNaN` returns
//!   the QNaN, not the indefinite.
//! * **The scalar forms merge from the destination**, not from source 1 —
//!   `DEST[127:64] := DEST[127:64]`, which is what the SDM says and is the
//!   opposite of `VADDSD`, whose upper bits come from *its* source 1. That is
//!   not a subtlety of wording: the destination **is** this family's source 1.
//!   Bits 255:128 are zeroed like every other VEX.128 write.
//! * **`VFMADDSUB` subtracts on the even lanes and adds on the odd ones**, and
//!   `VFMSUBADD` is the other way round — the same parity `ADDSUBPD` has.
//!   Measured with a product of `[15, 77]` and an addend of `[1, 2]`:
//!   `VFMADDSUB213PD` gives `[14, 79]` and `VFMSUBADD213PD` gives `[16, 75]`.
//! * **Zero sign.** Like-signed zero terms retain their sign. Exact
//!   cancellation of opposite signs yields -0 only under round-down.

use super::avx_arithmetic::keep_above;
use super::fp_exceptions::{FpFlags, flagged_fma, with_masked_ftz};
use super::{RoundingMode, SseFloat};
use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::{EmulatorError, Result};
use crate::memory::MemoryTrait;
use iced_x86::{Instruction, Mnemonic, OpKind};

// ---------------------------------------------------------------------------
// The 96 encodings, as a table.
// ---------------------------------------------------------------------------

/// Which operands multiply and which is added. All three forms are three-
/// operand with the destination also a source, and they differ only in the
/// roles the three registers play.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    /// `dst = dst·src3 + src2`
    O132,
    /// `dst = src2·dst + src3`
    O213,
    /// `dst = src2·src3 + dst`
    O231,
}

impl Order {
    /// The three operands sorted into their arithmetic roles: first
    /// multiplicand, second multiplicand, addend.
    ///
    /// **The order of the two multiplicands is not decoration**, even though
    /// multiplication commutes: it is the NaN priority, measured on this host,
    /// and it names a different register in each of the three forms. Getting
    /// it wrong is invisible on every draw in which at most one operand is a
    /// NaN.
    fn roles<T>(self, dst: T, src2: T, src3: T) -> (T, T, T) {
        match self {
            Order::O132 => (dst, src3, src2),
            Order::O213 => (src2, dst, src3),
            Order::O231 => (src2, src3, dst),
        }
    }
}

/// Everything that varies across the family's 96 encodings.
#[derive(Clone, Copy)]
struct FmaForm {
    order: Order,
    /// `VFNMADD`/`VFNMSUB`: the negation applies to the **product**, not to
    /// the whole expression, so `nmsub` is `−(a·b) − c` and not `−(a·b − c)`.
    negate_product: bool,
    /// `VFMSUB`/`VFNMSUB`.
    negate_addend: bool,
    /// `Some(true)` — subtract on the even lanes and add on the odd ones
    /// (`VFMADDSUB`); `Some(false)` — the other way round (`VFMSUBADD`);
    /// `None` — every lane alike.
    alternate: Option<bool>,
    lane_bits: u32,
    scalar: bool,
}

impl FmaForm {
    /// Whether lane `lane` flips the addend's sign relative to the form's own.
    fn flips(&self, lane: u32) -> bool {
        match self.alternate {
            Some(subtract_on_even) => lane.is_multiple_of(2) == subtract_on_even,
            None => false,
        }
    }
}

/// The table. One row per mnemonic, which is the whole reason implementing all
/// 96 encodings costs what implementing the sixteen that appear in shipped
/// code would have: the arithmetic is shared, and only these six fields differ.
fn form_of(mnemonic: Mnemonic) -> Option<FmaForm> {
    use Mnemonic as M;
    use Order::{O132, O213, O231};

    const fn f(
        order: Order,
        negate_product: bool,
        negate_addend: bool,
        alternate: Option<bool>,
        lane_bits: u32,
        scalar: bool,
    ) -> FmaForm {
        FmaForm {
            order,
            negate_product,
            negate_addend,
            alternate,
            lane_bits,
            scalar,
        }
    }

    Some(match mnemonic {
        M::Vfmadd132ps => f(O132, false, false, None, 32, false),
        M::Vfmadd132pd => f(O132, false, false, None, 64, false),
        M::Vfmadd132ss => f(O132, false, false, None, 32, true),
        M::Vfmadd132sd => f(O132, false, false, None, 64, true),
        M::Vfmadd213ps => f(O213, false, false, None, 32, false),
        M::Vfmadd213pd => f(O213, false, false, None, 64, false),
        M::Vfmadd213ss => f(O213, false, false, None, 32, true),
        M::Vfmadd213sd => f(O213, false, false, None, 64, true),
        M::Vfmadd231ps => f(O231, false, false, None, 32, false),
        M::Vfmadd231pd => f(O231, false, false, None, 64, false),
        M::Vfmadd231ss => f(O231, false, false, None, 32, true),
        M::Vfmadd231sd => f(O231, false, false, None, 64, true),
        M::Vfmsub132ps => f(O132, false, true, None, 32, false),
        M::Vfmsub132pd => f(O132, false, true, None, 64, false),
        M::Vfmsub132ss => f(O132, false, true, None, 32, true),
        M::Vfmsub132sd => f(O132, false, true, None, 64, true),
        M::Vfmsub213ps => f(O213, false, true, None, 32, false),
        M::Vfmsub213pd => f(O213, false, true, None, 64, false),
        M::Vfmsub213ss => f(O213, false, true, None, 32, true),
        M::Vfmsub213sd => f(O213, false, true, None, 64, true),
        M::Vfmsub231ps => f(O231, false, true, None, 32, false),
        M::Vfmsub231pd => f(O231, false, true, None, 64, false),
        M::Vfmsub231ss => f(O231, false, true, None, 32, true),
        M::Vfmsub231sd => f(O231, false, true, None, 64, true),
        M::Vfnmadd132ps => f(O132, true, false, None, 32, false),
        M::Vfnmadd132pd => f(O132, true, false, None, 64, false),
        M::Vfnmadd132ss => f(O132, true, false, None, 32, true),
        M::Vfnmadd132sd => f(O132, true, false, None, 64, true),
        M::Vfnmadd213ps => f(O213, true, false, None, 32, false),
        M::Vfnmadd213pd => f(O213, true, false, None, 64, false),
        M::Vfnmadd213ss => f(O213, true, false, None, 32, true),
        M::Vfnmadd213sd => f(O213, true, false, None, 64, true),
        M::Vfnmadd231ps => f(O231, true, false, None, 32, false),
        M::Vfnmadd231pd => f(O231, true, false, None, 64, false),
        M::Vfnmadd231ss => f(O231, true, false, None, 32, true),
        M::Vfnmadd231sd => f(O231, true, false, None, 64, true),
        M::Vfnmsub132ps => f(O132, true, true, None, 32, false),
        M::Vfnmsub132pd => f(O132, true, true, None, 64, false),
        M::Vfnmsub132ss => f(O132, true, true, None, 32, true),
        M::Vfnmsub132sd => f(O132, true, true, None, 64, true),
        M::Vfnmsub213ps => f(O213, true, true, None, 32, false),
        M::Vfnmsub213pd => f(O213, true, true, None, 64, false),
        M::Vfnmsub213ss => f(O213, true, true, None, 32, true),
        M::Vfnmsub213sd => f(O213, true, true, None, 64, true),
        M::Vfnmsub231ps => f(O231, true, true, None, 32, false),
        M::Vfnmsub231pd => f(O231, true, true, None, 64, false),
        M::Vfnmsub231ss => f(O231, true, true, None, 32, true),
        M::Vfnmsub231sd => f(O231, true, true, None, 64, true),
        M::Vfmaddsub132ps => f(O132, false, false, Some(true), 32, false),
        M::Vfmaddsub132pd => f(O132, false, false, Some(true), 64, false),
        M::Vfmaddsub213ps => f(O213, false, false, Some(true), 32, false),
        M::Vfmaddsub213pd => f(O213, false, false, Some(true), 64, false),
        M::Vfmaddsub231ps => f(O231, false, false, Some(true), 32, false),
        M::Vfmaddsub231pd => f(O231, false, false, Some(true), 64, false),
        M::Vfmsubadd132ps => f(O132, false, false, Some(false), 32, false),
        M::Vfmsubadd132pd => f(O132, false, false, Some(false), 64, false),
        M::Vfmsubadd213ps => f(O213, false, false, Some(false), 32, false),
        M::Vfmsubadd213pd => f(O213, false, false, Some(false), 64, false),
        M::Vfmsubadd231ps => f(O231, false, false, Some(false), 32, false),
        M::Vfmsubadd231pd => f(O231, false, false, Some(false), 64, false),
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// The plumbing.
// ---------------------------------------------------------------------------

/// Apply one 128-bit lane group. `dst`, `src2` and `src3` are the three
/// operands' bits for this half, in encoded order.
fn fma_half<T: SseFloat>(
    flags: &FpFlags,
    dst: u128,
    src2: u128,
    src3: u128,
    form: &FmaForm,
    mxcsr: u32,
) -> u128 {
    // **A scalar form computes lane 0 and no other.** The caller masks the rest
    // away, so which lanes are computed made no difference to the value — but
    // it makes all the difference to `MXCSR`, whose sticky bits accumulate
    // across every lane this loop touches. Running all four lanes of a
    // `VFMADD213SS` would report the exceptions of three lanes the instruction
    // does not have.
    let mode = RoundingMode::from_mxcsr(mxcsr);
    let lanes = if form.scalar { 1 } else { 128 / T::LANE_BITS };
    let mut result = 0u128;
    for lane in 0..lanes {
        let shift = lane * T::LANE_BITS;
        // Normalize active inputs before NaN/invalid priority and the fused operation.
        let (m1, m2, addend) = form.order.roles(
            T::from_lane(dst >> shift).with_daz(mxcsr),
            T::from_lane(src2 >> shift).with_daz(mxcsr),
            T::from_lane(src3 >> shift).with_daz(mxcsr),
        );
        let value = with_masked_ftz(flags, mxcsr, |flags| {
            flagged_fma(
                flags,
                m1,
                m2,
                addend,
                form.negate_product,
                form.negate_addend != form.flips(lane),
                mode,
            )
        });
        result |= value.to_lane() << shift;
    }
    result
}

/// [`fma_half`] dispatched on the form's lane width, so the table's `32`/`64`
/// is the only place the precision is named.
fn fma_apply(
    flags: &FpFlags,
    dst: u128,
    src2: u128,
    src3: u128,
    form: &FmaForm,
    mxcsr: u32,
) -> u128 {
    if form.lane_bits == 32 {
        fma_half::<f32>(flags, dst, src2, src3, form, mxcsr)
    } else {
        fma_half::<f64>(flags, dst, src2, src3, form, mxcsr)
    }
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Every FMA encoding, dispatched from `engine.rs`'s single arm for the
    /// family and separated here by [`form_of`].
    ///
    /// The destination is operand 0 and is **read as well as written** — it is
    /// this family's source 1 — which is what makes this a different shape
    /// from `execute_vex_binop`'s and why it does not go through it.
    pub(crate) fn execute_fma(&mut self, inst: &Instruction) -> Result<()> {
        let mnemonic = inst.mnemonic();
        let Some(form) = form_of(mnemonic) else {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic:?} reached the FMA handler but is not one of its forms"
            )));
        };
        if inst.op_count() != 3 {
            return Err(EmulatorError::UnsupportedInstruction(format!(
                "{mnemonic:?} requires exactly 3 operands"
            )));
        }

        let mxcsr = self.engine.cpu.mxcsr;
        let flags = FpFlags::new();
        let dst_reg = self.convert_register(inst.op_register(0))?;
        let src2_reg = self.convert_register(inst.op_register(1))?;

        if form.scalar {
            // `DEST[63:0]` (or `[31:0]`) is computed; the rest of the low 128
            // bits comes from the **destination**, which is source 1 here, and
            // bits 255:128 are zeroed by `try_write_xmm`. The third operand is
            // one lane, so a memory form reads four or eight bytes and not
            // sixteen — an implementation that read a whole `m128` would
            // answer identically and fault on an operand in the last eight
            // bytes of a page.
            let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
            let src2 = self.engine.cpu.try_read_xmm(src2_reg)?;
            let src3 = self.sse_scalar_source(inst, 2, form.lane_bits, "FMA")?;
            let low =
                fma_apply(&flags, dst, src2, src3, &form, mxcsr) & !keep_above(form.lane_bits);
            let result = (dst & keep_above(form.lane_bits)) | low;
            self.raise_mxcsr(flags.take());
            return self.engine.cpu.try_write_xmm(dst_reg, result);
        }

        if inst.op_register(0).is_ymm() {
            let dst = self.engine.cpu.try_read_ymm(dst_reg)?;
            let src2 = self.engine.cpu.try_read_ymm(src2_reg)?;
            let src3 = match inst.op_kind(2) {
                OpKind::Register => {
                    let reg = self.convert_register(inst.op_register(2))?;
                    self.engine.cpu.try_read_ymm(reg)?
                }
                OpKind::Memory => self.read_ymm_memory(inst, 2)?,
                kind => {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Unsupported {mnemonic:?} source operand type: {kind:?}"
                    )));
                }
            };
            let result = [
                fma_apply(&flags, dst[0], src2[0], src3[0], &form, mxcsr),
                fma_apply(&flags, dst[1], src2[1], src3[1], &form, mxcsr),
            ];
            self.raise_mxcsr(flags.take());
            return self.engine.cpu.try_write_ymm(dst_reg, result);
        }

        let dst = self.engine.cpu.try_read_xmm(dst_reg)?;
        let src2 = self.engine.cpu.try_read_xmm(src2_reg)?;
        let src3 = match inst.op_kind(2) {
            OpKind::Register => {
                let reg = self.convert_register(inst.op_register(2))?;
                self.engine.cpu.try_read_xmm(reg)?
            }
            OpKind::Memory => {
                let addr = self.calculate_memory_address(inst, 2)?;
                self.read_memory_128(addr)?
            }
            kind => {
                return Err(EmulatorError::UnsupportedInstruction(format!(
                    "Unsupported {mnemonic:?} source operand type: {kind:?}"
                )));
            }
        };
        let result = fma_apply(&flags, dst, src2, src3, &form, mxcsr);
        self.raise_mxcsr(flags.take());
        self.engine.cpu.try_write_xmm(dst_reg, result)
    }
}
