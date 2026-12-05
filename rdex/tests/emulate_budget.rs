//! Public EMU-2 budget contract on synthetic code in both guest widths.
#![cfg(feature = "emulate")]

mod pe_fixture;

use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::FunctionExecutor;
use rdex::facts::{
    Budget, BudgetResource, Call, EmulateLimits, EmulateOptions, EmulationEnvironment,
    EnvironmentCause, PeProcess, ProbeAbi, ProbeEnding, ProbeRefusal,
};

fn fixture(wide: bool) -> (PeProcess, Call) {
    let pe = if wide { Fixture::x64() } else { Fixture::x86() };
    // mov eax, 42; nop; ret
    let bytes = pe
        .section(Section::text(vec![0xb8, 42, 0, 0, 0, 0x90, 0xc3]))
        .build();
    let process = PeProcess::from_bytes("emulate-budget.exe", &bytes).unwrap();
    let entry = process.base() + u64::from(TEXT_RVA);
    let call = Call::new(
        entry,
        if wide {
            ProbeAbi::Win64
        } else {
            ProbeAbi::Cdecl
        },
    );
    (process, call)
}

#[test]
fn host_budget_is_installed_before_windows_setup() {
    for wide in [false, true] {
        let (process, call) = fixture(wide);
        let limit = {
            let mut executor = FunctionExecutor::new(&process).unwrap();
            let limit = executor.budget_spent().unwrap().host_bytes;
            // Exactly enough to adopt the already-built executor. The next
            // Windows materialization, not setting the budget, must fail.
            executor
                .set_budget(Budget {
                    host_bytes: Some(limit),
                    ..Budget::default()
                })
                .unwrap();
            limit
        };
        let limited = EmulateOptions::new().with_budget(Budget {
            host_bytes: Some(limit),
            ..Budget::default()
        });
        let refused = EmulationEnvironment::new(&process, process.image(), &limited).err();
        assert!(
            matches!(refused, Some(ProbeRefusal::EnvironmentNotReady(
            EnvironmentCause::BudgetExhausted { operation: "installing the Windows environment",
                resource: BudgetResource::HostMemory, limit: actual, spent, .. }
        )) if actual == limit && spent == limit),
            "{refused:?}"
        );

        let options = EmulateOptions::new().with_budget(Budget::default());
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let returned = env.call(&call, &options).unwrap();
        assert_eq!(returned.ending, ProbeEnding::Returned);
        assert_eq!(returned.result.unwrap().rax, 42);
    }
}

#[test]
fn exhausted_runtime_budget_is_typed_and_is_not_a_function_result() {
    for wide in [false, true] {
        let (process, call) = fixture(wide);
        let options = EmulateOptions::new().with_budget(Budget {
            instructions: Some(4),
            ..Budget::default()
        });
        let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
        let first = env.call(&call, &options).unwrap();
        assert_eq!(first.ending, ProbeEnding::Returned);
        assert_eq!(first.result.unwrap().rax, 42);
        let saved = env.save().unwrap();

        // The new call's options and its saved start must not replenish the
        // environment's cumulative instruction budget. It runs mov, not ret.
        let stopped = env
            .call(&call.clone().after(saved), &EmulateOptions::new())
            .unwrap();
        assert!(
            matches!(stopped.ending, ProbeEnding::BudgetExhausted {
            resource: BudgetResource::Instructions, limit: 4, spent: 4, at, ..
        } if at == call.entry_va + 5),
            "{:?}",
            stopped.ending
        );
        assert_eq!(stopped.result, None);
        assert_eq!(stopped.sp_delta, None);
        assert_eq!(env.save(), None);

        // A fresh run on the same environment is already exhausted at entry.
        let stopped = env.call(&call, &options).unwrap();
        assert!(
            matches!(stopped.ending, ProbeEnding::BudgetExhausted {
            resource: BudgetResource::Instructions, limit: 4, spent: 4, at, ..
        } if at == call.entry_va),
            "{:?}",
            stopped.ending
        );
    }
}

#[test]
fn a_per_call_step_stop_keeps_its_own_type_and_does_not_spend_engine_steps() {
    let (process, call) = fixture(true);
    let options = EmulateOptions::new().with_budget(Budget {
        instructions: Some(4),
        ..Budget::default()
    });
    let mut env = EmulationEnvironment::new(&process, process.image(), &options).unwrap();
    let mut limits = EmulateLimits::default();
    limits.max_steps = 0;
    let stopped = env.call(&call.clone().limits(limits), &options).unwrap();
    assert!(matches!(
        stopped.ending,
        ProbeEnding::StepLimit { steps: 0, .. }
    ));
    assert_eq!(stopped.result, None);
    assert_eq!(
        env.call(&call, &options).unwrap().ending,
        ProbeEnding::Returned
    );
}
