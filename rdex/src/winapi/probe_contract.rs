//! R22 import contracts. No in-image execution is intercepted.
use super::{
    GuestEngine,
    probe_assist::{TrampolineAssist, gpr_poison},
};
use crate::crt_helpers::{CrtHelperKind, HelperAbi, HelperExit};
use crate::evidence::Tier;
use remu64::{Register, memory::MemoryTrait};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Contract {
    pub kind: CrtHelperKind,
    pub abi: HelperAbi,
    pub tier: Tier,
}
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(feature = "emulate"), expect(dead_code, reason = "read by probe"))]
pub(crate) enum ContractStop {
    Refused,
    FastFail,
    Stack { address: u64 },
    Underflow { entry_sp: u64, requested: u64 },
    Cookie { address: u64 },
}
impl TrampolineAssist {
    /// None means a normal return; Some is a typed stop. A refusal changes
    /// neither SP nor registers, and never falls through to unchecked mode.
    pub fn contract(
        &mut self,
        engine: &mut GuestEngine,
        index: u64,
        contract: &Contract,
        entry_sp: u64,
        stack: (u64, u64),
        alignment: Option<u8>,
    ) -> remu64::Result<Option<ContractStop>> {
        let width = if self.is_x86 { 4 } else { 8 };
        let Some(mut sp) = entry_sp.checked_add(width) else {
            return Ok(Some(ContractStop::Stack { address: entry_sp }));
        };
        let mut set_rcx = None;
        match &contract.kind {
            CrtHelperKind::AllocaProbe | CrtHelperKind::AllocaProbeAligned { .. } => {
                if !self.is_x86 {
                    return Ok(Some(ContractStop::Refused));
                }
                let size = engine.reg_read(Register::EAX);
                let Some(after) = sp.checked_sub(size) else {
                    self.log[index as usize].contract = Some(contract.clone());
                    return Ok(Some(ContractStop::Underflow {
                        entry_sp,
                        requested: size,
                    }));
                };
                sp = after;
                if let CrtHelperKind::AllocaProbeAligned { align } = contract.kind {
                    if !matches!(align, 8 | 16) {
                        return Ok(Some(ContractStop::Refused));
                    }
                    sp &= !(u64::from(align) - 1);
                }
                if let Some(a) = alignment
                    && (!matches!(a, 8 | 16) || !sp.is_multiple_of(u64::from(a)))
                {
                    return Ok(Some(ContractStop::Refused));
                }
                if sp < stack.0 || sp >= stack.1 || !engine.memory.is_mapped(sp) {
                    self.log[index as usize].contract = Some(contract.clone());
                    return Ok(Some(ContractStop::Stack { address: sp }));
                }
            }
            CrtHelperKind::SecurityCheckCookie => {
                let HelperExit::ReturnsUnlessCookieMismatch { cookie_va, .. } = contract.abi.exit
                else {
                    return Ok(Some(ContractStop::Refused));
                };
                let cookie = if self.is_x86 {
                    engine.memory.read_u32(cookie_va).map(u64::from)
                } else {
                    engine.memory.read_u64(cookie_va)
                };
                let Ok(cookie) = cookie else {
                    return Ok(Some(ContractStop::Cookie { address: cookie_va }));
                };
                self.log[index as usize].contract = Some(contract.clone());
                let value = engine.reg_read(if self.is_x86 {
                    Register::ECX
                } else {
                    Register::RCX
                });
                if value != cookie {
                    return Ok(Some(ContractStop::FastFail));
                }
                if !self.is_x86 {
                    set_rcx = Some(value.rotate_left(16));
                }
            }
            CrtHelperKind::ReportGsFailure => {
                self.log[index as usize].contract = Some(contract.clone());
                return Ok(Some(ContractStop::FastFail));
            }
            CrtHelperKind::StackProbe => {}
            CrtHelperKind::GsHandlerCheck(_) => return Ok(Some(ContractStop::Refused)),
        }
        self.log[index as usize].contract = Some(contract.clone());
        // A direct dispatcher call returns to its machinery without poison.
        if !self.log[index as usize].dispatcher {
            const GPRS: [Register; 16] = [
                Register::RAX,
                Register::RCX,
                Register::RDX,
                Register::RBX,
                Register::RSP,
                Register::RBP,
                Register::RSI,
                Register::RDI,
                Register::R8,
                Register::R9,
                Register::R10,
                Register::R11,
                Register::R12,
                Register::R13,
                Register::R14,
                Register::R15,
            ];
            for (n, reg) in GPRS
                .iter()
                .enumerate()
                .take(if self.is_x86 { 8 } else { 16 })
            {
                if n != 4
                    && !(n == 1 && set_rcx.is_some())
                    && contract.abi.may_clobber.contains(n as u8)
                {
                    engine.reg_write(
                        *reg,
                        gpr_poison(self.is_x86, self.poison_base, index, n as u8),
                    );
                    self.log[index as usize].poisoned_gpr |= 1 << n;
                }
            }
            if let Some(value) = set_rcx {
                engine.reg_write(Register::RCX, value);
                self.model_value(value, index);
            }
        } else if let Some(value) = set_rcx {
            engine.reg_write(Register::RCX, value);
        }
        engine.reg_write(Register::RSP, sp);
        Ok(None)
    }
}
