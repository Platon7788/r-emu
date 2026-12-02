//! Public call_guest boundary witnesses, including real stack quota refusal.
//! Guest INC/RET bytes are interpreted by remu64. No unsafe or native guest call.
#[path = "common/frame_quota.rs"]
mod frame_quota;
#[path = "common/nested_completion.rs"]
mod nested_completion;
#[path = "common/rep_order.rs"]
mod rep_order;
#[path = "common/terminal_worker.rs"]
mod terminal_worker;

use std::sync::Arc;

use rdex::process_trait::VmMemory;
use rdex::winapi::exceptions::{CallOutcome, record_for_fault};
use rdex::{GuestEngine, WindowsEnvironment};
use remu64::memory::MemoryTrait as _;
use remu64::{
    BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, HookAction, HookManager,
    OwnedMemory, Permission, Register,
};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x8000;
const ENTRY_RSP: u64 = 0x8800;
const CALL_RSP: u64 = 0x87d8; // 32-byte shadow space, alignment, 8-byte return address.
const BODY: &[u8] = &[0x48, 0xff, 0xc0, 0xc3]; // INC RAX; RET.
const PURPOSE: &str = "the H2 nested witness";
const RESOURCES: [BudgetResource; 4] = [
    BudgetResource::Instructions,
    BudgetResource::WallTime,
    BudgetResource::Calls,
    BudgetResource::HostMemory,
];

fn setup() -> (GuestEngine, WindowsEnvironment) {
    let backing: VmMemory = Arc::new(OwnedMemory::new());
    let mut engine = Engine::new_memory(EngineMode::Mode64, CowMemory::new(backing));
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, BODY).unwrap();
    engine
        .memory
        .map(STACK, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, ENTRY_RSP);
    engine.reg_write(Register::RAX, 9);
    // No modeled API is needed: call_guest is public and owns its guest loop.
    // The normal-return control proves this deliberately minimal setup works.
    (engine, WindowsEnvironment::new(0))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    PreCode,
    Code,
}

struct Inject {
    at: At,
    resource: Option<BudgetResource>,
    views: Vec<(u64, u64, u64)>, // RIP, RSP, RAX at the exact body boundary.
}
impl Inject {
    fn new(at: At, resource: Option<BudgetResource>) -> Self {
        Self {
            at,
            resource,
            views: Vec::new(),
        }
    }
    fn fail(&mut self, engine: &GuestEngine, address: u64) -> remu64::Result<HookAction> {
        assert_eq!(address, CODE, "must reach the chosen guest body");
        self.views.push((
            engine.reg_read(Register::RIP),
            engine.reg_read(Register::RSP),
            engine.reg_read(Register::RAX),
        ));
        Err(match self.resource {
            Some(resource) => EmulatorError::BudgetExhausted {
                resource,
                limit: 3,
                spent: 3,
            },
            None => EmulatorError::HookError("deliberate stop".into()),
        })
    }
}
impl HookManager<CowMemory<VmMemory>> for Inject {
    fn on_pre_code(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
    ) -> remu64::Result<HookAction> {
        if self.at == At::PreCode {
            self.fail(engine, address)
        } else {
            Ok(HookAction::Continue)
        }
    }
    fn on_code(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        assert_eq!(size, 3, "the selected instruction must be INC RAX");
        self.fail(engine, address)
    }
}

fn payload(error: &EmulatorError, expected: BudgetResource) {
    match error {
        EmulatorError::BudgetExhausted {
            resource,
            limit,
            spent,
        } => assert_eq!((*resource, *limit, *spent), (expected, 3, 3)),
        other => panic!("nested typed budget erased: expected {expected:?}/3/3; actual={other:?}"),
    }
}
fn public_cleanup(environment: &WindowsEnvironment) {
    let state = &environment.state().exceptions;
    assert_eq!(state.depth(), 0);
    assert!(!state.has_pending_landing());
    assert!(state.last_unhandled().is_none());
}
fn boundary(engine: &GuestEngine, environment: &WindowsEnvironment, hooks: &Inject) {
    assert_eq!(hooks.views, [(CODE, CALL_RSP, 9)]);
    assert_eq!(engine.reg_read(Register::RIP), CODE);
    assert_eq!(
        engine.reg_read(Register::RSP),
        CALL_RSP,
        "error path is observed, not falsely called stack restoration"
    );
    assert_eq!(engine.reg_read(Register::RAX), 9, "INC did not execute");
    public_cleanup(environment);
    println!(
        "BODY_BOUNDARY at={:?} RIP={CODE:#x} RSP={CALL_RSP:#x} RAX=9 depth=0 landing=false unhandled=false return_slot={:#x}",
        hooks.at,
        engine.memory.read_u64(CALL_RSP).unwrap()
    );
}

#[test]
fn raw_engine_retains_all_four_payloads_at_both_boundaries() {
    for at in [At::PreCode, At::Code] {
        for resource in RESOURCES {
            let (mut engine, _) = setup();
            let mut hooks = Inject::new(at, Some(resource));
            let error = engine
                .emu_start_with_hooks(CODE, CODE + 3, 0, 1, &mut hooks)
                .unwrap_err();
            assert_eq!(hooks.views, [(CODE, ENTRY_RSP, 9)]);
            payload(&error, resource);
            println!("RAW_TYPED at={at:?} resource={resource:?} limit=3 spent=3");
        }
    }
}

#[test]
fn ordinary_public_call_returns_and_restores_the_entry_stack() {
    let (mut engine, mut environment) = setup();
    let result = environment
        .call_guest(
            &mut engine,
            &mut remu64::hooks::NoHooks,
            CODE,
            &[],
            PURPOSE,
            None,
        )
        .unwrap();
    assert_eq!(result, CallOutcome::Returned(10));
    assert_eq!(engine.reg_read(Register::RSP), ENTRY_RSP);
    public_cleanup(&environment);
    println!("NORMAL_RETURN=Returned(10) RSP={ENTRY_RSP:#x} depth=0 landing=false unhandled=false");
}

#[test]
fn legacy_hook_error_keeps_the_existing_public_message() {
    for at in [At::PreCode, At::Code] {
        let (mut engine, mut environment) = setup();
        let mut hooks = Inject::new(at, None);
        let error = environment
            .call_guest(&mut engine, &mut hooks, CODE, &[], PURPOSE, None)
            .unwrap_err();
        boundary(&engine, &environment, &hooks);
        assert_eq!(
            error.to_string(),
            "Hook error: the H2 nested witness (guest-call depth 1) failed: Hook error: deliberate stop"
        );
        println!("LEGACY_MESSAGE at={at:?} error={error}");
    }
}

#[test]
fn all_injected_budgets_remain_non_windows_exceptions() {
    for resource in RESOURCES {
        let error = EmulatorError::BudgetExhausted {
            resource,
            limit: 3,
            spent: 3,
        };
        assert!(record_for_fault(&error, CODE, CODE).is_none());
        println!("NO_WINDOWS_EXCEPTION resource={resource:?}");
    }
}

#[test]
fn restart_after_nested_stop_uses_the_recovery_policy_for_that_resource() {
    for at in [At::PreCode, At::Code] {
        for resource in RESOURCES {
            let (mut engine, mut environment) = setup();
            // Only the pre-call COW fork is intact after an external HostMemory refusal.
            let entry = engine.clone();
            let entry_slot = entry.memory.read_u64(CALL_RSP).unwrap();
            let mut hooks = Inject::new(at, Some(resource));
            let error = environment
                .call_guest(&mut engine, &mut hooks, CODE, &[], PURPOSE, None)
                .unwrap_err();
            payload(&error, resource);
            boundary(&engine, &environment, &hooks);
            if resource == BudgetResource::HostMemory {
                assert!(engine.requires_discard(), "{at:?}");
                assert_ne!(engine.memory.read_u64(CALL_RSP).unwrap(), entry_slot);
                assert!(matches!(
                    engine.emu_start(CODE, CODE + 3, 0, 1),
                    Err(EmulatorError::InvalidArgument(ref why)) if why.contains("discard this worker")
                ));
                assert_eq!(engine.reg_read(Register::RAX), 9, "INC must not retire");
                // Never clear or reuse the terminal worker. Restore CPU and memory together,
                // with a fresh environment (this fixture installs no services).
                engine = entry;
                environment = WindowsEnvironment::new(0);
                assert!(!engine.requires_discard());
                assert_eq!(engine.memory.read_u64(CALL_RSP).unwrap(), entry_slot);
                assert_eq!(engine.reg_read(Register::RSP), ENTRY_RSP);
                assert_eq!(engine.reg_read(Register::RAX), 9);
            } else {
                assert!(!engine.requires_discard(), "{at:?} {resource:?}");
                engine.reg_write(Register::RSP, ENTRY_RSP);
                engine.reg_write(Register::RAX, 9);
            }
            let result = environment
                .call_guest(
                    &mut engine,
                    &mut remu64::hooks::NoHooks,
                    CODE,
                    &[],
                    PURPOSE,
                    None,
                )
                .unwrap();
            assert_eq!(result, CallOutcome::Returned(10));
            assert_eq!(engine.reg_read(Register::RSP), ENTRY_RSP);
            public_cleanup(&environment);
            println!("FRESH_CALL at={at:?} resource={resource:?} returned=10; NOT_RESUME_PROOF");
        }
    }
}

fn typed_case(at: At, resource: BudgetResource) {
    let (mut engine, mut environment) = setup();
    let mut hooks = Inject::new(at, Some(resource));
    let error = environment
        .call_guest(&mut engine, &mut hooks, CODE, &[], PURPOSE, None)
        .unwrap_err();
    boundary(&engine, &environment, &hooks); // setup/body/cleanup checks precede the type assertion.
    println!("PUBLIC_CALL_GUEST at={at:?} resource={resource:?} actual={error:?}");
    payload(&error, resource);
}
macro_rules! typed {
    ($name:ident, $at:ident, $resource:ident) => {
        #[test]
        fn $name() {
            typed_case(At::$at, BudgetResource::$resource);
        }
    };
}
typed!(pre_code_instructions_stays_typed, PreCode, Instructions);
typed!(pre_code_wall_time_stays_typed, PreCode, WallTime);
typed!(pre_code_calls_stays_typed, PreCode, Calls);
typed!(pre_code_host_memory_stays_typed, PreCode, HostMemory);
typed!(on_code_instructions_stays_typed, Code, Instructions);
typed!(on_code_wall_time_stays_typed, Code, WallTime);
typed!(on_code_calls_stays_typed, Code, Calls);
typed!(on_code_host_memory_stays_typed, Code, HostMemory);
