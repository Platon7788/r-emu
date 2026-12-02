//! Public Windows guest-call completion. Uses in-process arithmetic bytes.

use rdex::address_space::AddressSpaceLayout;
use rdex::process_trait::{ProcessArchitecture, VmMemory};
use rdex::winapi::exceptions::{CallOutcome, nested_sentinel, nested_sentinel_32};
use rdex::{GuestEngine, WindowsEnvironment};
use remu64::memory::MemoryTrait as _;
use remu64::{
    CowMemory, EmulatorError, Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission,
    Register, Result,
};
use std::sync::Arc;

const CODE: u64 = 0x1000;
const STACK: u64 = 0x8000;
const ENTRY_SP: u64 = 0x8800;
const PURPOSE: &str = "the nested completion witness";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Width {
    Win32,
    Win64,
}

fn setup(width: Width) -> (GuestEngine, WindowsEnvironment) {
    let (arch, mode, body): (_, _, &[u8]) = match width {
        Width::Win32 => (
            ProcessArchitecture::X86,
            EngineMode::Mode32,
            &[0xff, 0xc0, 0xc3],
        ),
        Width::Win64 => (
            ProcessArchitecture::X64,
            EngineMode::Mode64,
            &[0x48, 0xff, 0xc0, 0xc3],
        ),
    };
    let base: VmMemory = Arc::new(OwnedMemory::new());
    let mut engine = Engine::new_memory(mode, CowMemory::new(base));
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, body).unwrap();
    engine
        .memory
        .map(STACK, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, ENTRY_SP);
    engine.reg_write(Register::RAX, 9);
    let layout = AddressSpaceLayout::for_architecture(arch).unwrap();
    (engine, WindowsEnvironment::for_layout(0, &layout))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum At {
    PreCode,
    Code,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    Action,
    Flag,
    ActionAfterSelectingSentinel,
}

struct Halt {
    width: Width,
    at: At,
    stop: Stop,
    visits: usize,
    ip: u64,
}

impl Halt {
    fn halt(&mut self, e: &mut GuestEngine, addr: u64) -> Result<HookAction> {
        assert_eq!(addr, CODE);
        assert_eq!(e.reg_read(Register::RIP), CODE);
        assert_eq!(e.reg_read(Register::RAX), 9);
        let sp = e.reg_read(Register::RSP);
        assert_eq!(
            sp,
            if self.width == Width::Win32 {
                0x87fc
            } else {
                0x87d8
            }
        );
        self.visits += 1;
        self.ip = CODE;
        if self.stop == Stop::Flag {
            e.emu_stop();
            return Ok(HookAction::Continue);
        }
        if self.stop == Stop::ActionAfterSelectingSentinel {
            self.ip = match self.width {
                Width::Win32 => u64::from(e.memory.read_u32(sp)?),
                Width::Win64 => e.memory.read_u64(sp)?,
            };
            assert_eq!(
                self.ip,
                match self.width {
                    Width::Win32 => nested_sentinel_32(1),
                    Width::Win64 => nested_sentinel(1),
                }
            );
            e.reg_write(Register::RIP, self.ip);
        }
        Ok(HookAction::Stop)
    }
}

impl HookManager<CowMemory<VmMemory>> for Halt {
    fn on_pre_code(&mut self, e: &mut GuestEngine, addr: u64) -> Result<HookAction> {
        if self.at == At::PreCode {
            self.halt(e, addr)
        } else {
            Ok(HookAction::Continue)
        }
    }

    fn on_code(&mut self, e: &mut GuestEngine, addr: u64, size: usize) -> Result<HookAction> {
        assert!(
            self.at == At::Code,
            "pre-code stop must not reach decode callback"
        );
        assert_eq!(size, if self.width == Width::Win32 { 2 } else { 3 });
        self.halt(e, addr)
    }
}

fn clean(env: &WindowsEnvironment) {
    let state = &env.state().exceptions;
    assert_eq!(state.depth(), 0);
    assert!(!state.has_pending_landing());
    assert!(state.last_unhandled().is_none());
}

fn stopped(width: Width, at: At, stop: Stop) {
    let (mut e, mut env) = setup(width);
    let mut hooks = Halt {
        width,
        at,
        stop,
        visits: 0,
        ip: 0,
    };
    let result = env.call_guest(&mut e, &mut hooks, CODE, &[], PURPOSE, None);
    if stop == Stop::Flag {
        let error = result.expect_err("the existing explicit stop must be an error");
        let message = format!(
            "{PURPOSE} was stopped by a hook before it returned (a zero-page filler set to stop, or an emu_stop), which a handler call cannot continue past"
        );
        assert!(
            matches!(&error, EmulatorError::HookError(msg) if msg == &message),
            "{error:?}"
        );
        assert_eq!(error.to_string(), format!("Hook error: {message}"));
    } else {
        assert!(
            matches!(&result, Err(EmulatorError::HookError(msg))
            if msg.contains("was stopped by a hook before it returned")),
            "expected stopped-call error, got {result:?}"
        );
    }
    assert_eq!(hooks.visits, 1);
    assert_eq!(e.reg_read(Register::RIP), hooks.ip);
    assert_eq!(e.reg_read(Register::RAX), 9);
    assert_eq!(
        e.reg_read(Register::RSP),
        if width == Width::Win32 {
            0x87fc
        } else {
            0x87d8
        }
    );
    clean(&env);
}

macro_rules! stop_cases {
    ($width:ident, $before:ident, $after:ident, $sentinel:ident) => {
        #[test]
        fn $before() {
            stopped(Width::$width, At::PreCode, Stop::Action);
        }
        #[test]
        fn $after() {
            stopped(Width::$width, At::Code, Stop::Action);
        }
        #[test]
        fn $sentinel() {
            stopped(Width::$width, At::Code, Stop::ActionAfterSelectingSentinel);
        }
    };
}
stop_cases!(
    Win32,
    win32_pre_code_stop,
    win32_on_code_stop,
    win32_rip_at_sentinel_still_stops
);
stop_cases!(
    Win64,
    win64_pre_code_stop,
    win64_on_code_stop,
    win64_rip_at_sentinel_still_stops
);

#[test]
fn an_explicit_stop_flag_is_not_a_return() {
    for width in [Width::Win32, Width::Win64] {
        stopped(width, At::PreCode, Stop::Flag);
    }
}

#[test]
fn ordinary_returns_restore_the_callers_stack() {
    for width in [Width::Win32, Width::Win64] {
        let (mut e, mut env) = setup(width);
        assert_eq!(
            env.call_guest(
                &mut e,
                &mut remu64::hooks::NoHooks,
                CODE,
                &[],
                PURPOSE,
                None
            )
            .unwrap(),
            CallOutcome::Returned(10)
        );
        assert_eq!(e.reg_read(Register::RSP), ENTRY_SP);
        clean(&env);
    }
}
