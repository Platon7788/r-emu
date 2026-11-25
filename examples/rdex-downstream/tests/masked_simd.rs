//! Ordinary rdex-only caller. LDMXCSR changes guest state, not the host MXCSR.
#[path = "../../../rdex/tests/pe_fixture/mod.rs"]
mod pe_fixture;
use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{FunctionExecutor, PeProcess};

fn program(bits: u8) -> PeProcess {
    let mut text = Vec::new();
    for mxcsr in [0x1f00u32, 0x1fbf] {
        // MOV EAX,41; PUSH imm32; LDMXCSR [SP]; POP DX (guest-width); INC EAX; RET.
        let at = text.len();
        text.extend([0xb8, 41, 0, 0, 0, 0x68]);
        text.extend(mxcsr.to_le_bytes());
        text.extend([0x0f, 0xae, 0x14, 0x24, 0x5a, 0xff, 0xc0, 0xc3]);
        text.resize(at + 32, 0x90)
    }
    text.extend([0x0f, 0x77, 0xc3]); // EMMS: an ordinary unsupported-instruction error.
    let f = if bits == 32 {
        Fixture::x86()
    } else {
        Fixture::x64()
    };
    PeProcess::from_bytes(
        "checked-profile.bin",
        &f.section(Section::text(text)).build(),
    )
    .unwrap()
}
#[test]
fn ordinary_calls_preserve_the_existing_unchecked_policy() {
    for bits in [32, 64] {
        let pe = program(bits);
        let start = pe.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&pe).unwrap();
        e.enable_tracing(false);
        e.execute_function(start, vec![]).unwrap();
        assert_eq!(
            (e.get_return_value(), e.vm_context.engine.cpu.mxcsr),
            (42, 0x1f00)
        );
        println!("legacy bits={bits} returned=42 mxcsr=0x1f00");
    }
}

#[test]
fn checked_refusal_keeps_the_exact_boundary_and_other_errors_keep_their_type() {
    for bits in [32, 64] {
        for installed in [false, true] {
            let pe = program(bits);
            let start = pe.base() + u64::from(TEXT_RVA);
            let mut e = FunctionExecutor::new(&pe).unwrap();
            e.enable_tracing(false);
            if installed {
                e.install_windows_environment().unwrap();
            }
            assert!(!e.requires_masked_simd());
            e.set_require_masked_simd(true);
            assert!(e.requires_masked_simd());
            let err = e.execute_function(start, vec![]).unwrap_err();
            assert!(
                matches!(err.downcast_ref::<rdex::MaskedSimdRunError>(),Some(rdex::MaskedSimdRunError::Unmasked{rip,mxcsr:0x1f00}) if *rip==start+14),
                "{err:#}"
            );
            assert_eq!(
                (
                    e.get_return_value(),
                    e.vm_context.engine.cpu.mxcsr,
                    e.budget_spent().unwrap().instructions
                ),
                (41, 0x1f00, 3)
            );
            e.reset_call_stack();
            let next = e.execute_function(start + 32, vec![]).unwrap_err();
            assert!(
                matches!(next.downcast_ref::<rdex::MaskedSimdRunError>(),Some(rdex::MaskedSimdRunError::Unmasked{rip,..}) if *rip==start+32)
            );
            assert_eq!(e.budget_spent().unwrap().instructions, 3);
            e.vm_context.engine.cpu.mxcsr = 0x1f80;
            e.reset_call_stack();
            e.execute_function(start + 32, vec![]).unwrap();
            assert_eq!(e.get_return_value(), 42);
            let other = e.execute_function(start + 64, vec![]).unwrap_err();
            assert!(
                matches!(
                    other.downcast_ref::<rdex::EmulatorError>(),
                    Some(rdex::EmulatorError::UnsupportedInstruction(_))
                ),
                "{other:#}"
            );
            assert!(other.downcast_ref::<rdex::MaskedSimdRunError>().is_none());
            e.set_require_masked_simd(false);
            e.reset_call_stack();
            e.execute_function(start, vec![]).unwrap();
            assert_eq!(e.get_return_value(), 42);
        }
    }
}
#[test]
fn nested_shim_cannot_swallow_a_real_profile_refusal_and_report_success() {
    use std::{cell::Cell, rc::Rc};
    let pe = program(64);
    let start = pe.base() + u64::from(TEXT_RVA);
    let mut x = FunctionExecutor::new(&pe).unwrap();
    x.enable_tracing(false);
    x.install_windows_environment().unwrap();
    let seen = Rc::new(Cell::new(0));
    let report = Rc::clone(&seen);
    let slot = x
        .environment
        .as_mut()
        .unwrap()
        .register(
            "OwnedFiniteChild",
            rdex::winapi::ShimAbi::X64Only,
            move |call| {
                let engine = call.engine();
                let saved = engine.context_save();
                // An ordinary child start, not the explicitly checked core entry.
                let child = engine.emu_start(start, start + 17, 0, 5);
                report.set(if child.is_err() { 1 } else { 2 });
                engine.context_restore(&saved); // including a fully masked MXCSR
                if child.is_err() {
                    // Catching it and restoring registers cannot admit another guest instruction.
                    assert!(engine.emu_start(start, start + 5, 0, 1).is_err());
                }
                Ok(73)
            },
        )
        .unwrap();
    x.set_require_masked_simd(true);
    let error = x.execute_function(slot, vec![]).unwrap_err();
    assert!(
        matches!(error.downcast_ref::<rdex::MaskedSimdRunError>(),Some(rdex::MaskedSimdRunError::Unmasked{rip,mxcsr:0x1f00}) if *rip==start+14),
        "{error:#}"
    );
    assert_eq!(seen.get(), 1);
    x.reset_call_stack();
    x.set_require_masked_simd(false);
    x.execute_function(slot, vec![]).unwrap();
    assert_eq!((seen.get(), x.get_return_value()), (2, 73));
}
