//! Public Windows dispatcher REP event ordering on ordinary synthetic memory.

use rdex::address_space::AddressSpaceLayout;
use rdex::process_trait::{ProcessArchitecture, VmMemory};
use rdex::winapi::exceptions::CallOutcome;
use rdex::{GuestEngine, WindowsEnvironment};
use remu64::memory::MemoryTrait as _;
use remu64::{
    CowMemory, EmulatorError, Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission,
    Register, Result, RunStop,
};
use std::sync::Arc;

const CODE: u64 = 0x1000;
const REP_IP: u64 = CODE + 5;
const AFTER_REP: u64 = REP_IP + 2;
const DEST: u64 = 0x6000;
const STACK: u64 = 0x8000;
const SP: u64 = 0x8800;
const PURPOSE: &str = "the Windows REP event witness";

fn setup(x86: bool, count: u8) -> (GuestEngine, WindowsEnvironment) {
    let (arch, mode) = if x86 {
        (ProcessArchitecture::X86, EngineMode::Mode32)
    } else {
        (ProcessArchitecture::X64, EngineMode::Mode64)
    };
    let mut image = OwnedMemory::new();
    image
        .map(CODE, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    // mov ecx, count; rep stosb; ret
    image
        .write_code(CODE, &[0xb9, count, 0, 0, 0, 0xf3, 0xaa, 0xc3])
        .unwrap();
    for at in [DEST, STACK] {
        image
            .map(at, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
    }
    image.write(DEST, &[0x4e; 8]).unwrap();
    let base: VmMemory = Arc::new(image);
    let mut e = Engine::new_memory(mode, CowMemory::new(base));
    e.set_instruction_budget(Some(32)).unwrap();
    e.reg_write(Register::RSP, SP);
    e.reg_write(Register::RDI, DEST);
    e.reg_write(Register::RAX, 0x5a);
    let layout = AddressSpaceLayout::for_architecture(arch).unwrap();
    (e, WindowsEnvironment::for_layout(0, &layout))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Before,
    After,
}

#[derive(Default)]
struct Hooks {
    stop_with_three_left: bool,
    events: Vec<(Kind, u64, u64, u64)>,
}

impl HookManager<CowMemory<VmMemory>> for Hooks {
    fn on_rep_iteration(&mut self, e: &GuestEngine, ip: u64) -> Result<HookAction> {
        let count = e.reg_read(Register::RCX);
        self.events
            .push((Kind::Before, ip, count, e.reg_read(Register::RDI)));
        Ok(if self.stop_with_three_left && count == 3 {
            HookAction::Stop
        } else {
            HookAction::Continue
        })
    }

    fn on_rep_retired(&mut self, e: &GuestEngine, ip: u64) {
        self.events.push((
            Kind::After,
            ip,
            e.reg_read(Register::RCX),
            e.reg_read(Register::RDI),
        ));
    }
}

fn bytes(e: &GuestEngine) -> [u8; 8] {
    let mut actual = [0; 8];
    e.memory.read(DEST, &mut actual).unwrap();
    actual
}

fn check_prefix(e: &GuestEngine, h: &Hooks) {
    assert_eq!(
        h.events,
        [
            (Kind::Before, REP_IP, 5, DEST),
            (Kind::After, REP_IP, 4, DEST + 1),
            (Kind::Before, REP_IP, 4, DEST + 1),
            (Kind::After, REP_IP, 3, DEST + 2),
            (Kind::Before, REP_IP, 3, DEST + 2),
        ]
    );
    assert_eq!(e.reg_read(Register::RIP), REP_IP);
    assert_eq!(e.reg_read(Register::RCX), 3);
    assert_eq!(e.reg_read(Register::RDI), DEST + 2);
    assert_eq!(e.instruction_budget(), Some((32, 3))); // MOV and two elements
    assert_eq!(bytes(e), [0x5a, 0x5a, 0x4e, 0x4e, 0x4e, 0x4e, 0x4e, 0x4e]);
}

#[test]
fn nested_call_reports_the_rep_stop_instead_of_returning() {
    for x86 in [false, true] {
        let (mut e, mut env) = setup(x86, 5);
        let mut h = Hooks {
            stop_with_three_left: true,
            ..Hooks::default()
        };
        let result = env.call_guest(&mut e, &mut h, CODE, &[], PURPOSE, None);
        assert!(
            matches!(&result,Err(EmulatorError::HookError(msg)) if msg.contains("was stopped by a hook before it returned")),
            "{result:?}"
        );
        check_prefix(&e, &h);
        assert_eq!(env.state().exceptions.depth(), 0);
    }
}

#[test]
fn stopped_nested_call_leaves_rep_restart_state_for_the_core() {
    for x86 in [false, true] {
        let (mut e, mut env) = setup(x86, 5);
        let mut first = Hooks {
            stop_with_three_left: true,
            ..Hooks::default()
        };
        assert!(
            env.call_guest(&mut e, &mut first, CODE, &[], PURPOSE, None)
                .is_err()
        );
        check_prefix(&e, &first);
        // A host edit makes a replay of either already retired element observable.
        e.memory.write(DEST, &[0xc1, 0xc2]).unwrap();
        let ip = e.reg_read(Register::RIP);
        let mut rest = Hooks::default();
        // Run only the remaining instruction data effects, not a resumption
        // of the abandoned Windows metadata or guest call frame.
        assert_eq!(
            e.emu_start_with_reason(ip, AFTER_REP, 0, 0, &mut rest)
                .unwrap(),
            RunStop::Until
        );
        assert_eq!(
            rest.events,
            [
                (Kind::Before, REP_IP, 3, DEST + 2),
                (Kind::After, REP_IP, 2, DEST + 3),
                (Kind::Before, REP_IP, 2, DEST + 3),
                (Kind::After, REP_IP, 1, DEST + 4),
                (Kind::Before, REP_IP, 1, DEST + 4),
                (Kind::After, REP_IP, 0, DEST + 5),
            ]
        );
        assert_eq!(bytes(&e), [0xc1, 0xc2, 0x5a, 0x5a, 0x5a, 0x4e, 0x4e, 0x4e]);
        assert_eq!(e.reg_read(Register::RCX), 0);
        assert_eq!(e.reg_read(Register::RDI), DEST + 5);
        assert_eq!(e.instruction_budget(), Some((32, 6))); // MOV and five elements
    }
}

#[test]
fn a_zero_count_does_not_invent_rep_callbacks_or_work() {
    for x86 in [false, true] {
        let (mut e, mut env) = setup(x86, 0);
        let mut h = Hooks::default();
        assert_eq!(
            env.call_guest(&mut e, &mut h, CODE, &[], PURPOSE, None)
                .unwrap(),
            CallOutcome::Returned(0x5a)
        );
        assert!(h.events.is_empty());
        assert_eq!(bytes(&e), [0x4e; 8]);
        assert_eq!(e.instruction_budget(), Some((32, 2))); // MOV and RET
        assert_eq!(e.reg_read(Register::RSP), SP);
    }
}
