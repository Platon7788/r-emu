//! Admission to host services is separate from guest instruction retirement.
use super::{Engine, Phase};
use crate::{BudgetResource, EmulatorError, error::Result, memory::MemoryTrait};

#[derive(Clone, Copy)]
pub(super) struct CallBudget {
    limit: u64,
    spent: u64,
}

impl<M: MemoryTrait<PS>, const PS: u64> Engine<M, PS> {
    /// Start a fresh serviced-call allowance, or disable it with `None`.
    /// Only allowed outside a run. Reconfiguration does not change the
    /// instruction budget. Nested runs and resumes spend the same allowance;
    /// a fork copies its current balance, and restoring CPU state does not.
    pub fn set_call_budget(&mut self, limit: Option<u64>) -> Result<()> {
        if self.work.phase != Phase::Idle {
            return Err(EmulatorError::InvalidArgument(
                "cannot replace call budget during execution".into(),
            ));
        }
        self.calls = limit.map(|limit| CallBudget { limit, spent: 0 });
        Ok(())
    }

    /// Current `(limit, admitted calls)`, or `None` if call accounting is disabled.
    pub fn call_budget(&self) -> Option<(u64, u64)> {
        self.calls.map(|b| (b.limit, b.spent))
    }

    /// Admit one host service. Embedders call this **before** entering the
    /// handler or performing its effects. On refusal nothing is charged.
    /// Once admitted, a service remains spent even if it returns an error:
    /// it may already have performed host work. An unserviced guest CALL or
    /// interrupt is not in itself a host service. This does not undo the
    /// guest instruction that transferred control to the hook.
    pub fn charge_call(&mut self) -> Result<()> {
        if let Some(b) = &mut self.calls {
            if b.spent == b.limit {
                return Err(EmulatorError::BudgetExhausted {
                    resource: BudgetResource::Calls,
                    limit: b.limit,
                    spent: b.spent,
                });
            }
            b.spent += 1;
        }
        Ok(())
    }
}
