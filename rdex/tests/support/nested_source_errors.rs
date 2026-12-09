// Synthetic engine-error inputs for the private, test-only admission matrix.
// Loaded by probe_assist as a cfg(test) module, not a production constructor.
use remu64::{
    AccessKind, BudgetResource, EmulatorError as E, EngineMode, FarReturnDetail, FarTransferDetail,
};

pub(super) fn far_transfer(width: Option<EngineMode>) -> E {
    E::FarTransferChangesCodeWidth(Box::new(FarTransferDetail {
        address: 0x1234,
        instruction: "Jmp_ptr1632".into(),
        from_selector: 0x23,
        to_selector: 0x33,
        target: 0xdead_beef,
        from_width: EngineMode::Mode32,
        to_width: width,
    }))
}

pub(super) fn far_return() -> E {
    E::FarReturnToOuterPrivilege(Box::new(FarReturnDetail {
        address: 0x5678,
        instruction: "Retfq_imm16".into(),
        from_selector: 0x10,
        to_selector: 0x33,
        target: 0xfedc_ba98_7654_3210,
    }))
}

pub(super) fn source_error_variants() -> [E; 18] {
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
        E::UnsupportedInstruction("Femms".into()),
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
