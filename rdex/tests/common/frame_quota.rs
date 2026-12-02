//! Real COW quota during frame preparation, before any guest executes.

use rdex::address_space::AddressSpaceLayout;
use rdex::process_trait::{ProcessArchitecture, VmMemory};
use rdex::winapi::exceptions::{CallOutcome, nested_sentinel_32};
use rdex::{GuestEngine, WindowsEnvironment};
use remu64::memory::MemoryTrait as _;
use remu64::{
    BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, HookAction, HookManager,
    OwnedMemory, Permission, Register, Result, hooks::NoHooks,
};
use std::sync::Arc;

const CODE: u64 = 0x1000;
const INITIAL_IP: u64 = 0x1234;
const STACK: u64 = 0x8000;
const PAGE: u64 = 4096;
const BASENAME: &str = "the real COW frame witness";
const WIN32_ARGS: [u64; 4] = [0x1122_3301, 0x1122_3302, 0x1122_3303, 0x1122_3304];
const TOP32: u64 = 0x9010;
const SENTINEL32_AT: u64 = 0x8ffc;
const TOP64: u64 = 0x8800;
const SENTINEL64_AT: u64 = 0x87d8;
const SEED: u64 = 0x5a5a_5a5a_5a5a_5a5a;

fn setup(x86: bool) -> (GuestEngine, WindowsEnvironment) {
    let (arch, mode, body, top, materialize): (_, _, &[u8], _, _) = if x86 {
        (
            ProcessArchitecture::X86,
            EngineMode::Mode32,
            &[0xff, 0xc0, 0xc3],
            TOP32,
            TOP32 - 16,
        )
    } else {
        (
            ProcessArchitecture::X64,
            EngineMode::Mode64,
            &[0x48, 0xff, 0xc0, 0xc3],
            TOP64,
            SENTINEL64_AT,
        )
    };
    let mut image = OwnedMemory::new();
    image
        .map(CODE, PAGE as usize, Permission::READ | Permission::EXEC)
        .unwrap();
    image.write_code(CODE, body).unwrap();
    image
        .map(
            STACK,
            2 * PAGE as usize,
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
    let base: VmMemory = Arc::new(image);
    let mut e = Engine::new_memory(mode, CowMemory::new(base));
    // Code stays in immutable base. Only the selected stack page is retained
    // by this COW family, filling the host quota for the tests below.
    e.memory.write_u64(materialize, SEED).unwrap();
    e.set_host_byte_limit(Some(PAGE)).unwrap();
    e.set_instruction_budget(Some(6)).unwrap();
    e.reg_write(Register::RSP, top);
    e.reg_write(Register::RIP, INITIAL_IP);
    e.reg_write(Register::RAX, 9);
    assert_eq!(e.memory.host_byte_usage(), Some(PAGE));
    let layout = AddressSpaceLayout::for_architecture(arch).unwrap();
    (e, WindowsEnvironment::for_layout(0, &layout))
}

fn snapshot(e: &GuestEngine) -> Vec<u8> {
    let mut result = vec![0; 2 * PAGE as usize];
    e.memory.read(STACK, &mut result).unwrap();
    result
}

fn retained(e: &GuestEngine, env: &WindowsEnvironment, top: u64) {
    assert_eq!(e.reg_read(Register::RIP), INITIAL_IP);
    assert_eq!(e.reg_read(Register::RSP), top);
    assert_eq!(e.reg_read(Register::RAX), 9);
    assert_eq!(e.instruction_budget(), Some((6, 0)));
    assert_eq!(e.memory.host_byte_usage(), Some(PAGE));
    assert!(
        !e.requires_discard(),
        "an unchanged frame must remain reusable"
    );
    let s = &env.state().exceptions;
    assert_eq!(s.depth(), 0);
    assert!(!s.has_pending_landing());
    assert!(s.last_unhandled().is_none());
}

fn typed(result: Result<CallOutcome>) {
    assert!(
        matches!(
            result,
            Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::HostMemory,
                limit: PAGE,
                spent: PAGE
            })
        ),
        "expected typed HostMemory quota refusal, got {result:?}"
    );
}

#[test]
fn win64_shared_stack_refusal_preserves_type_and_a_reusable_checkpoint() {
    let (mut e, mut env) = setup(false);
    let sibling = e.clone();
    let initial = snapshot(&e);
    let result = env.call_guest(&mut e, &mut NoHooks, CODE, &[], BASENAME, None);
    retained(&e, &env, TOP64);
    assert_eq!(snapshot(&e), initial);
    assert_eq!(snapshot(&sibling), initial);
    typed(result);
    drop(sibling);
    assert_eq!(
        env.call_guest(&mut e, &mut NoHooks, CODE, &[], BASENAME, None)
            .unwrap(),
        CallOutcome::Returned(10)
    );
    assert_eq!(e.reg_read(Register::RSP), TOP64);
}

#[test]
fn win32_second_page_budget_refusal_keeps_the_resource_and_amounts() {
    let (mut e, mut env) = setup(true);
    let result = env.call_guest(&mut e, &mut NoHooks, CODE, &WIN32_ARGS, BASENAME, None);
    retained(&e, &env, TOP32);
    typed(result);
}

#[test]
fn win32_second_page_budget_refusal_does_not_publish_upper_argument_slots() {
    let (mut e, mut env) = setup(true);
    let initial = snapshot(&e);
    assert!(
        env.call_guest(&mut e, &mut NoHooks, CODE, &WIN32_ARGS, BASENAME, None)
            .is_err(),
        "the two-page frame cannot fit at this ceiling"
    );
    retained(&e, &env, TOP32);
    assert_eq!(
        e.memory.read_u64(TOP32 - 16).unwrap(),
        SEED,
        "a late frame refusal changed argument slots"
    );
    assert_eq!(snapshot(&e), initial);
    win32_success(&mut e, &mut env);
}

struct Arguments {
    entered: u32,
}

impl HookManager<CowMemory<VmMemory>> for Arguments {
    fn on_pre_code(&mut self, e: &mut GuestEngine, at: u64) -> Result<HookAction> {
        if at == CODE {
            self.entered += 1;
            let sp = e.reg_read(Register::RSP);
            assert_eq!(sp, SENTINEL32_AT);
            assert_eq!(u64::from(e.memory.read_u32(sp)?), nested_sentinel_32(1));
            for (i, &value) in WIN32_ARGS.iter().enumerate() {
                assert_eq!(u64::from(e.memory.read_u32(sp + 4 + 4 * i as u64)?), value);
            }
        }
        Ok(HookAction::Continue)
    }
}

fn win32_success(e: &mut GuestEngine, env: &mut WindowsEnvironment) {
    e.set_host_byte_limit(Some(2 * PAGE)).unwrap();
    let mut hooks = Arguments { entered: 0 };
    assert_eq!(
        env.call_guest(e, &mut hooks, CODE, &WIN32_ARGS, BASENAME, None)
            .unwrap(),
        CallOutcome::Returned(10)
    );
    assert_eq!(hooks.entered, 1);
    assert_eq!(e.reg_read(Register::RSP), TOP32);
    assert_eq!(e.instruction_budget(), Some((6, 2)));
}

#[test]
fn two_page_frame_with_room_keeps_exact_win32_argument_order() {
    let (mut e, mut env) = setup(true);
    win32_success(&mut e, &mut env);
}

#[test]
fn observe_an_ordinary_bulk_write_at_the_exact_two_page_ceiling() {
    let (mut e, _) = setup(true);
    e.set_host_byte_limit(Some(2 * PAGE)).unwrap();
    let initial = snapshot(&e);
    match e.memory.write(SENTINEL32_AT, &[0xa5; 20]) {
        Ok(()) => {
            let mut actual = [0; 20];
            e.memory.read(SENTINEL32_AT, &mut actual).unwrap();
            assert_eq!(actual, [0xa5; 20]);
            assert_eq!(e.memory.host_byte_usage(), Some(2 * PAGE));
            println!("BULK_AT_EXACT_QUOTA committed");
        }
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::HostMemory,
            limit,
            spent,
        }) => {
            assert_eq!(limit, 2 * PAGE);
            assert!(spent <= limit);
            assert_eq!(snapshot(&e), initial);
            assert_eq!(e.memory.host_byte_usage(), Some(PAGE));
            println!("BULK_AT_EXACT_QUOTA refused limit={limit} spent={spent}");
        }
        Err(error) => panic!("unexpected bulk control: {error:?}"),
    }
}
