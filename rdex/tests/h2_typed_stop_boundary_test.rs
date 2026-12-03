//! H2 boundary falsifier only. This does not install or enforce a runtime budget.
//! All guest bytes are interpreted by remu64; no native guest execution or unsafe.
use rdex::{ExecutionController, FunctionCallOutcome};
use remu64::memory::MemoryTrait as _;
use remu64::{
    BudgetResource, EmulatorError, Engine, EngineMode, HookAction, HookManager, OwnedMemory,
    Permission, Register,
};

const CODE: u64 = 0x1000;
const BYTES: &[u8] = &[0x48, 0xff, 0xc0]; // INC RAX
const LIMIT: u64 = 3;
const SPENT: u64 = 3;
const RESOURCES: [BudgetResource; 4] = [
    BudgetResource::Instructions,
    BudgetResource::WallTime,
    BudgetResource::Calls,
    BudgetResource::HostMemory,
];

fn engine() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, BYTES).unwrap();
    engine.reg_write(Register::RAX, 9);
    engine
}

struct Inject {
    resource: BudgetResource,
    calls: usize,
}
impl HookManager<OwnedMemory> for Inject {
    fn on_code(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        assert_eq!((address, size), (CODE, BYTES.len()));
        self.calls += 1;
        Err(EmulatorError::BudgetExhausted {
            resource: self.resource,
            limit: LIMIT,
            spent: SPENT,
        })
    }
}

fn assert_payload(error: &EmulatorError, expected: BudgetResource) {
    match error {
        EmulatorError::BudgetExhausted {
            resource,
            limit,
            spent,
        } => {
            assert_eq!((*resource, *limit, *spent), (expected, LIMIT, SPENT));
        }
        other => panic!("wrong typed error: {other:?}"),
    }
}

#[test]
fn raw_engine_retains_each_injected_typed_budget_payload() {
    for resource in RESOURCES {
        let mut engine = engine();
        let mut hooks = Inject { resource, calls: 0 };
        let error = engine
            .emu_start_with_hooks(CODE, CODE + BYTES.len() as u64, 0, 1, &mut hooks)
            .unwrap_err();
        assert_eq!(hooks.calls, 1);
        assert_eq!(engine.reg_read(Register::RAX), 9);
        assert_payload(&error, resource);
        println!("RAW resource={resource:?} payload={error:?} RAX=9");
    }
}

#[test]
fn controller_ordinary_until_return_remains_successful() {
    let mut engine = engine();
    ExecutionController::execute_with_hooks_outcome(
        &mut engine,
        CODE,
        CODE + BYTES.len() as u64,
        &mut remu64::hooks::NoHooks,
    )
    .unwrap()
    .require_return()
    .unwrap();
    assert_eq!(engine.reg_read(Register::RAX), 10);
    assert_eq!(engine.reg_read(Register::RIP), CODE + BYTES.len() as u64);
    println!("UNTIL=Ok RAX=10 RIP={:#x}", engine.reg_read(Register::RIP));
}

struct Stop;
impl HookManager<OwnedMemory> for Stop {
    fn on_code(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<HookAction> {
        Ok(HookAction::Stop)
    }
}

/// The deprecated entry point's contract, kept as it was: a hook's clean stop
/// is `Ok(())`, indistinguishable from reaching the end. This is why it is
/// deprecated; the next test is the typed answer.
#[test]
#[allow(deprecated)]
fn controller_deliberate_hook_stop_remains_successful() {
    let mut engine = engine();
    ExecutionController::execute_with_hooks(
        &mut engine,
        CODE,
        CODE + BYTES.len() as u64,
        &mut Stop,
    )
    .unwrap();
    assert_eq!(engine.reg_read(Register::RAX), 9);
    println!("HOOK_STOP=Ok RAX=9");
}

/// A hook's clean stop through the typed entry point is a stop, not a
/// completed call: the outcome carries the RIP it stopped at and no value.
#[test]
fn controller_outcome_reports_a_hook_stop_as_stopped_early() {
    let mut stopped = engine();
    let outcome = ExecutionController::execute_with_hooks_outcome(
        &mut stopped,
        CODE,
        CODE + BYTES.len() as u64,
        &mut Stop,
    )
    .unwrap();
    assert_eq!(outcome, FunctionCallOutcome::StoppedEarly { rip: CODE });
    assert_eq!(
        outcome.require_return().map_err(|stopped| stopped.rip),
        Err(CODE),
        "a stopped run must not read as a returned call"
    );
    assert_eq!(stopped.reg_read(Register::RAX), 9);

    // With no end address there is no return to reach: a clean end is a stop.
    let mut unbounded = engine();
    let outcome =
        ExecutionController::execute_with_hooks_outcome(&mut unbounded, CODE, 0, &mut Stop)
            .unwrap();
    assert!(matches!(outcome, FunctionCallOutcome::StoppedEarly { .. }));
}

#[test]
fn injected_budget_is_not_a_windows_exception() {
    for resource in RESOURCES {
        let error = EmulatorError::BudgetExhausted {
            resource,
            limit: LIMIT,
            spent: SPENT,
        };
        assert!(rdex::winapi::exceptions::record_for_fault(&error, CODE, CODE + 3).is_none());
        println!("WINDOWS_EXCEPTION resource={resource:?} record=None");
    }
}

// The planned rdex::BudgetExhausted wrapper does not exist. This test uses the
// existing public EmulatorError as a typed cause witness, not a new API. A future
// prescribed typed wrapper can replace the downcast assertion without string matching.
fn controller_retains_typed_cause(resource: BudgetResource) {
    let mut engine = engine();
    let mut hooks = Inject { resource, calls: 0 };
    let error = ExecutionController::execute_with_hooks_outcome(
        &mut engine,
        CODE,
        CODE + BYTES.len() as u64,
        &mut hooks,
    )
    .unwrap_err();
    assert_eq!(hooks.calls, 1, "the injection must actually fire");
    assert_eq!(
        engine.reg_read(Register::RAX),
        9,
        "the instruction must not execute"
    );
    println!("CONTROLLER resource={resource:?} error={error:#}");
    println!(
        "CHAIN_TYPES_ENGINE_ERROR={}",
        error.downcast_ref::<EmulatorError>().is_some()
    );
    let typed = error.downcast_ref::<EmulatorError>().unwrap_or_else(|| {
        panic!("typed H2 budget cause lost after execute_with_hooks: resource={resource:?}; rendered={error:#}")
    });
    assert_payload(typed, resource);
    let expected = old_display(resource);
    let cause = expected.strip_prefix("Emulation error: ").unwrap();
    assert_eq!(format!("{error:#}"), format!("{expected}: {cause}"));
    println!("ALTERNATE_DISPLAY_HAS_TYPED_SOURCE resource={resource:?}");
}

#[test]
fn controller_instruction_budget_retains_typed_cause() {
    controller_retains_typed_cause(BudgetResource::Instructions);
}
#[test]
fn controller_wall_time_budget_retains_typed_cause() {
    controller_retains_typed_cause(BudgetResource::WallTime);
}
#[test]
fn controller_calls_budget_retains_typed_cause() {
    controller_retains_typed_cause(BudgetResource::Calls);
}
#[test]
fn controller_host_memory_budget_retains_typed_cause() {
    controller_retains_typed_cause(BudgetResource::HostMemory);
}

fn old_display(resource: BudgetResource) -> &'static str {
    match resource {
        BudgetResource::Instructions => {
            "Emulation error: Budget exhausted: the engine's instruction limit of 3 instructions was reached (3 instructions spent)"
        }
        BudgetResource::WallTime => {
            "Emulation error: Budget exhausted: the engine's wall time limit of 3 ms was reached (3 ms spent)"
        }
        BudgetResource::Calls => {
            "Emulation error: Budget exhausted: the engine's call limit of 3 calls was reached (3 calls spent)"
        }
        BudgetResource::HostMemory => {
            "Emulation error: Budget exhausted: the engine's host memory limit of 3 bytes was reached (3 bytes spent)"
        }
    }
}

#[test]
fn default_display_stays_byte_identical_for_all_four_resources() {
    for resource in RESOURCES {
        let mut engine = engine();
        let mut hooks = Inject { resource, calls: 0 };
        let error = ExecutionController::execute_with_hooks_outcome(
            &mut engine,
            CODE,
            CODE + BYTES.len() as u64,
            &mut hooks,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), old_display(resource));
        assert_eq!(hooks.calls, 1);
        assert_eq!(engine.reg_read(Register::RAX), 9);
        println!("DEFAULT_DISPLAY_EXACT resource={resource:?}");
    }
}
