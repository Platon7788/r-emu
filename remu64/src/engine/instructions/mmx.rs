//! MMX: the eight 64-bit `MM` registers over the x87 register file (task MMX,
//! PLAN 2.5; `openspec/changes/mmx`).
//!
//! `MMi` is the significand of **physical** x87 register `Ri`
//! ([`crate::cpu::FpuState::mm_read`]), so there is no second register file
//! and every save format, context and trace delta that carries the x87
//! registers carries MMX too. Every MMX instruction except `EMMS` puts the
//! x87 unit in its MMX state, TOP 0 and every tag in use
//! ([`crate::cpu::FpuState::enter_mmx`]).
//!
//! Every instruction of the family arrives here, by [`is_mmx`], ahead of the
//! mnemonic dispatch that shares its mnemonics with SSE. Today this module
//! hands each one back to that dispatch unchanged, so every MMX encoding is
//! refused exactly as before, with the same error text: `isa_surface.expected`,
//! the census and `cpuid_honesty_test` tell "no arm" from "an arm that refuses"
//! by that text, and the groundwork moves none of them. The family computes and
//! `CPUID.(01H):EDX` bit 23 is set in one later commit, so the engine never
//! computes what its CPUID says it lacks.

use crate::HookManager;
use crate::engine::ExecutionContext;
use crate::error::Result;
use crate::memory::MemoryTrait;
use iced_x86::{Code, Instruction, Mnemonic, OpKind};

/// Whether `inst` belongs to the MMX family: it names an `MM` register, is
/// `EMMS` (or AMD's `FEMMS`), or is the memory form of `CVTPI2PS`/`CVTPI2PD`,
/// whose `m64` source is MMX-shaped with no `MM` register in sight.
pub(crate) fn is_mmx(inst: &Instruction) -> bool {
    // Most instructions leave at the mnemonic, which compiles to a table: this
    // runs ahead of every instruction's dispatch.
    if !has_an_mmx_form(inst.mnemonic()) {
        return false;
    }
    matches!(inst.mnemonic(), Mnemonic::Emms | Mnemonic::Femms)
        || matches!(
            inst.code(),
            Code::Cvtpi2ps_xmm_mmm64 | Code::Cvtpi2pd_xmm_mmm64
        )
        || (0..inst.op_count())
            .any(|i| inst.op_kind(i) == OpKind::Register && inst.op_register(i).is_mm())
}

/// Every mnemonic one of whose encodings has an `MM` operand, as iced 1.22
/// lists them (MMX, the SSE and SSSE3 forms on `MM`, AMD's 3DNow! and Cyrix's
/// extensions), and `EMMS`/`FEMMS`. The test below holds this list to iced's
/// own operand tables.
fn has_an_mmx_form(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Emms
            | Mnemonic::Femms
            | Mnemonic::Cvtpd2pi
            | Mnemonic::Cvtpi2pd
            | Mnemonic::Cvtpi2ps
            | Mnemonic::Cvtps2pi
            | Mnemonic::Cvttpd2pi
            | Mnemonic::Cvttps2pi
            | Mnemonic::Maskmovq
            | Mnemonic::Movd
            | Mnemonic::Movdq2q
            | Mnemonic::Movntq
            | Mnemonic::Movq
            | Mnemonic::Movq2dq
            | Mnemonic::Pabsb
            | Mnemonic::Pabsd
            | Mnemonic::Pabsw
            | Mnemonic::Packssdw
            | Mnemonic::Packsswb
            | Mnemonic::Packuswb
            | Mnemonic::Paddb
            | Mnemonic::Paddd
            | Mnemonic::Paddq
            | Mnemonic::Paddsb
            | Mnemonic::Paddsiw
            | Mnemonic::Paddsw
            | Mnemonic::Paddusb
            | Mnemonic::Paddusw
            | Mnemonic::Paddw
            | Mnemonic::Palignr
            | Mnemonic::Pand
            | Mnemonic::Pandn
            | Mnemonic::Paveb
            | Mnemonic::Pavgb
            | Mnemonic::Pavgusb
            | Mnemonic::Pavgw
            | Mnemonic::Pcmpeqb
            | Mnemonic::Pcmpeqd
            | Mnemonic::Pcmpeqw
            | Mnemonic::Pcmpgtb
            | Mnemonic::Pcmpgtd
            | Mnemonic::Pcmpgtw
            | Mnemonic::Pdistib
            | Mnemonic::Pextrw
            | Mnemonic::Pf2id
            | Mnemonic::Pf2iw
            | Mnemonic::Pfacc
            | Mnemonic::Pfadd
            | Mnemonic::Pfcmpeq
            | Mnemonic::Pfcmpge
            | Mnemonic::Pfcmpgt
            | Mnemonic::Pfmax
            | Mnemonic::Pfmin
            | Mnemonic::Pfmul
            | Mnemonic::Pfnacc
            | Mnemonic::Pfpnacc
            | Mnemonic::Pfrcp
            | Mnemonic::Pfrcpit1
            | Mnemonic::Pfrcpit2
            | Mnemonic::Pfrcpv
            | Mnemonic::Pfrsqit1
            | Mnemonic::Pfrsqrt
            | Mnemonic::Pfrsqrtv
            | Mnemonic::Pfsub
            | Mnemonic::Pfsubr
            | Mnemonic::Phaddd
            | Mnemonic::Phaddsw
            | Mnemonic::Phaddw
            | Mnemonic::Phsubd
            | Mnemonic::Phsubsw
            | Mnemonic::Phsubw
            | Mnemonic::Pi2fd
            | Mnemonic::Pi2fw
            | Mnemonic::Pinsrw
            | Mnemonic::Pmachriw
            | Mnemonic::Pmaddubsw
            | Mnemonic::Pmaddwd
            | Mnemonic::Pmagw
            | Mnemonic::Pmaxsw
            | Mnemonic::Pmaxub
            | Mnemonic::Pminsw
            | Mnemonic::Pminub
            | Mnemonic::Pmovmskb
            | Mnemonic::Pmulhriw
            | Mnemonic::Pmulhrsw
            | Mnemonic::Pmulhrw
            | Mnemonic::Pmulhuw
            | Mnemonic::Pmulhw
            | Mnemonic::Pmullw
            | Mnemonic::Pmuludq
            | Mnemonic::Pmvgezb
            | Mnemonic::Pmvlzb
            | Mnemonic::Pmvnzb
            | Mnemonic::Pmvzb
            | Mnemonic::Por
            | Mnemonic::Psadbw
            | Mnemonic::Pshufb
            | Mnemonic::Pshufw
            | Mnemonic::Psignb
            | Mnemonic::Psignd
            | Mnemonic::Psignw
            | Mnemonic::Pslld
            | Mnemonic::Psllq
            | Mnemonic::Psllw
            | Mnemonic::Psrad
            | Mnemonic::Psraw
            | Mnemonic::Psrld
            | Mnemonic::Psrlq
            | Mnemonic::Psrlw
            | Mnemonic::Psubb
            | Mnemonic::Psubd
            | Mnemonic::Psubq
            | Mnemonic::Psubsb
            | Mnemonic::Psubsiw
            | Mnemonic::Psubsw
            | Mnemonic::Psubusb
            | Mnemonic::Psubusw
            | Mnemonic::Psubw
            | Mnemonic::Pswapd
            | Mnemonic::Punpckhbw
            | Mnemonic::Punpckhdq
            | Mnemonic::Punpckhwd
            | Mnemonic::Punpcklbw
            | Mnemonic::Punpckldq
            | Mnemonic::Punpcklwd
            | Mnemonic::Pxor
    )
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// An MMX-family instruction. For now, the mnemonic dispatch it always
    /// reached, which refuses it.
    pub(crate) fn execute_mmx(&mut self, inst: &Instruction) -> Result<()> {
        self.dispatch_instruction(inst)
    }
}

#[cfg(test)]
mod tests {
    use super::has_an_mmx_form;
    use iced_x86::{Code, OpCodeOperandKind};

    #[test]
    fn every_encoding_with_an_mm_operand_passes_the_mnemonic_filter() {
        let mut seen = 0;
        for code in Code::values() {
            let op_code = code.op_code();
            let has_mm = (0..op_code.op_count()).any(|i| {
                matches!(
                    op_code.op_kind(i),
                    OpCodeOperandKind::mm_reg
                        | OpCodeOperandKind::mm_rm
                        | OpCodeOperandKind::mm_or_mem
                )
            });
            if has_mm {
                seen += 1;
                assert!(has_an_mmx_form(code.mnemonic()), "{code:?}");
            }
        }
        // iced 1.22 has 140 such encodings; a much smaller count means the scan
        // stopped seeing them.
        assert!(seen >= 140, "{seen}");
    }
}
