use remu64::{
    Engine, EngineMode, HookAction, HookManager, MaskedSimdRunError, OwnedMemory, Permission,
    Register, Result as GuestResult, hooks::NoHooks, memory::MemoryTrait,
};
const IP: u64 = 0x1000;
fn vm() -> Engine<OwnedMemory> {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(IP, 4096, Permission::ALL).unwrap();
    e.memory.write(IP, &[0xff, 0xc0, 0x90]).unwrap();
    e
}
#[test]
fn scopes_guard_raw_resume_and_nested_starts_but_not_independent_workers() {
    let mut e = Engine::new_memory(
        EngineMode::Mode64,
        remu64::CowMemory::new(std::sync::Arc::new(vm().memory)),
    );
    e.cpu.mxcsr = 0;
    e.reg_write(Register::RIP, IP);
    let err = e
        .with_masked_simd_profile(|e| {
            let mut independent = e.clone();
            independent.emu_start(IP, IP + 2, 0, 1).unwrap();
            assert!(e.emu_resume_with_hooks(&mut NoHooks).is_err());
            e.cpu.mxcsr = 0x1f80;
            assert!(
                e.with_masked_simd_profile(|_| panic!("blocked scope re-entered"))
                    .is_err()
            );
            assert!(e.emu_start(IP, IP + 2, 0, 1).is_err());
        })
        .unwrap_err();
    assert!(matches!(
        err,
        MaskedSimdRunError::Unmasked { rip: IP, mxcsr: 0 }
    ));
    assert_eq!(e.reg_read(Register::EAX), 0);
    e.emu_start(IP, IP + 2, 0, 1).unwrap();
    assert_eq!(e.reg_read(Register::EAX), 1);
}
#[test]
fn explicit_bounds_win_and_panic_does_not_leave_a_scope_installed() {
    let mut e = vm();
    e.cpu.mxcsr = 0;
    e.with_masked_simd_profile(|e| e.emu_start(IP, IP, 0, 0))
        .unwrap()
        .unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = e.with_masked_simd_profile(|e| {
            assert!(e.emu_start(IP, 0, 0, 1).is_err());
            panic!("caller aborted")
        });
    }));
    assert!(result.is_err());
    e.emu_start(IP, IP + 2, 0, 1).unwrap();
}
#[test]
fn hook_changes_are_detected_before_fetch_or_dispatch() {
    struct Change {
        early: bool,
        code: usize,
        pre: usize,
    }
    impl HookManager<OwnedMemory> for Change {
        fn on_pre_code(&mut self, e: &mut Engine<OwnedMemory>, _: u64) -> GuestResult<HookAction> {
            self.pre += 1;
            if self.early {
                e.cpu.mxcsr = 0;
            }
            Ok(HookAction::Continue)
        }
        fn on_code(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            _: u64,
            _: usize,
        ) -> GuestResult<HookAction> {
            self.code += 1;
            e.cpu.mxcsr = 0;
            Ok(HookAction::Continue)
        }
    }
    for early in [false, true] {
        let mut e = vm();
        let ip = if early { 0x3000 } else { IP };
        let mut hooks = Change {
            early,
            pre: 0,
            code: 0,
        };
        let err = e
            .emu_start_checked_mxcsr(ip, 0, 0, 1, &mut hooks)
            .unwrap_err();
        assert!(matches!(err,MaskedSimdRunError::Unmasked{rip,mxcsr:0} if rip==ip));
        assert_eq!(
            (hooks.pre, hooks.code, e.reg_read(Register::EAX)),
            (1, usize::from(!early), 0)
        );
    }
}
