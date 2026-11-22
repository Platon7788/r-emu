use crate::engine::ExecutionContext;
use crate::error::Result;
use crate::memory::MemoryTrait;
use crate::{Flags, HookManager};
use iced_x86::Instruction;

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Shared body for every CMOVcc.
    ///
    /// Intel SDM Vol. 2 "CMOVcc": the condition selects the result, not whether
    /// to read the source. A fault on a memory source leaves the destination
    /// untouched. After a successful read, a 32-bit destination in 64-bit mode
    /// zeroes bits 63:32 even when the condition is false.
    /// Skipping the write on a false condition leaves the old upper half in
    /// place, which is the wrong answer for the 32-bit form and easy to miss,
    /// because it only shows up when the register held something above 2^32
    /// beforehand.
    ///
    /// Writing the destination back to itself reproduces the architectural
    /// behaviour exactly, and is a no-op for the 16- and 64-bit forms.
    fn cmov(&mut self, inst: &Instruction, condition: bool) -> Result<()> {
        let source = self.read_operand(inst, 1)?;
        let value = if condition {
            source
        } else {
            self.read_operand(inst, 0)?
        };
        self.write_operand(inst, 0, value)
    }

    fn flag(&self, flag: Flags) -> bool {
        self.engine.cpu.rflags.contains(flag)
    }

    /// CMOVB / CMOVC / CMOVNAE: below (CF=1)
    pub(crate) fn execute_cmovb(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, self.flag(Flags::CF))
    }

    /// CMOVAE / CMOVNB / CMOVNC: above or equal (CF=0)
    pub(crate) fn execute_cmovae(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, !self.flag(Flags::CF))
    }

    /// CMOVE / CMOVZ: equal (ZF=1)
    pub(crate) fn execute_cmove(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, self.flag(Flags::ZF))
    }

    /// CMOVNE / CMOVNZ: not equal (ZF=0)
    pub(crate) fn execute_cmovne(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, !self.flag(Flags::ZF))
    }

    /// CMOVBE / CMOVNA: below or equal (CF=1 or ZF=1)
    pub(crate) fn execute_cmovbe(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, self.flag(Flags::CF) || self.flag(Flags::ZF))
    }

    /// CMOVA / CMOVNBE: above (CF=0 and ZF=0)
    pub(crate) fn execute_cmova(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, !self.flag(Flags::CF) && !self.flag(Flags::ZF))
    }

    /// CMOVS: sign (SF=1)
    pub(crate) fn execute_cmovs(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, self.flag(Flags::SF))
    }

    /// CMOVNS: not sign (SF=0)
    pub(crate) fn execute_cmovns(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, !self.flag(Flags::SF))
    }

    /// CMOVP / CMOVPE: parity even (PF=1)
    pub(crate) fn execute_cmovp(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, self.flag(Flags::PF))
    }

    /// CMOVNP / CMOVPO: parity odd (PF=0)
    pub(crate) fn execute_cmovnp(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, !self.flag(Flags::PF))
    }

    /// CMOVO: overflow (OF=1)
    pub(crate) fn execute_cmovo(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, self.flag(Flags::OF))
    }

    /// CMOVNO: not overflow (OF=0)
    pub(crate) fn execute_cmovno(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, !self.flag(Flags::OF))
    }

    /// CMOVL / CMOVNGE: less (SF != OF)
    pub(crate) fn execute_cmovl(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, self.flag(Flags::SF) != self.flag(Flags::OF))
    }

    /// CMOVGE / CMOVNL: greater or equal (SF == OF)
    pub(crate) fn execute_cmovge(&mut self, inst: &Instruction) -> Result<()> {
        self.cmov(inst, self.flag(Flags::SF) == self.flag(Flags::OF))
    }

    /// CMOVLE / CMOVNG: less or equal (ZF=1 or SF != OF)
    pub(crate) fn execute_cmovle(&mut self, inst: &Instruction) -> Result<()> {
        let cond = self.flag(Flags::ZF) || self.flag(Flags::SF) != self.flag(Flags::OF);
        self.cmov(inst, cond)
    }

    /// CMOVG / CMOVNLE: greater (ZF=0 and SF == OF)
    pub(crate) fn execute_cmovg(&mut self, inst: &Instruction) -> Result<()> {
        let cond = !self.flag(Flags::ZF) && self.flag(Flags::SF) == self.flag(Flags::OF);
        self.cmov(inst, cond)
    }
}
