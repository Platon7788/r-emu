// Synthetic engine-error inputs for the private, test-only admission matrix.
// Included by probe_assist's cfg(test) module; not a production constructor.
fn source_error_variants() -> [E; 18] {
    use remu64::{AccessKind, BudgetResource};
    [
        E::UnmappedMemory {
            address: 17,
            size: 29,
            kind: AccessKind::Fetch,
        },
        E::PermissionDenied {
            address: 31,
            size: 43,
            kind: AccessKind::Write,
        },
        E::InvalidInstruction(47),
        E::UnsupportedInstruction("Emms".into()),
        E::FaultsInUserMode("privileged".into()),
        E::InvalidRegister("XMM0".into()),
        E::EmulationStopped,
        E::HookError("consumer".into()),
        E::InvalidArgument("argument".into()),
        E::DivisionByZero,
        E::InvalidOperand,
        E::UnsupportedOperandType,
        E::InvalidOpcode,
        E::UnalignedMemoryAccess(53),
        E::InternalError("invariant".into()),
        far_transfer(Some(EngineMode::Mode64)),
        far_return(),
        E::BudgetExhausted {
            resource: BudgetResource::HostMemory,
            limit: 59,
            spent: 61,
        },
    ]
}
