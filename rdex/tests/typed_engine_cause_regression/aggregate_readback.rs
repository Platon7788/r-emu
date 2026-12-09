//! Public readback contract; only the synthetic PE builder is shared with the workspace.
use super::pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{Abi, AccessKind, EmulatorError, FunctionExecutor, PeProcess, ReturnKind};
fn program(x86: bool) -> PeProcess {
    let mut text = Vec::new();
    for mark in [42u8, 73] {
        // The guest returns its hidden pointer in (E)AX and writes two nonadjacent bytes.
        if x86 {
            text.extend([0x8b, 0x44, 0x24, 4]);
        } else {
            text.extend([0x48, 0x89, 0xc8]);
        }
        text.extend([0xc6, 0, mark, 0xc6, 0x40, 16, mark + 1, 0xc3]);
        text.resize(text.len().next_multiple_of(32), 0x90);
    }
    text.extend([0x0f, 0x0e, 0xc3]); // FEMMS: the documented unsupported control (EMMS computes since MMX)
    text.resize(96, 0x90);
    text.push(0xc3); // no-touch return, including a zero-length aggregate
    let f = if x86 { Fixture::x86() } else { Fixture::x64() };
    PeProcess::from_bytes("readback.bin", &f.section(Section::text(text)).build()).unwrap()
}
fn call(e: &mut FunctionExecutor<'_>, ip: u64, x86: bool, kind: ReturnKind) -> bool {
    if x86 {
        e.execute_win32_function(ip, Abi::Cdecl32, vec![], kind)
            .is_ok()
    } else {
        e.execute_function_with_return(ip, vec![], kind).is_ok()
    }
}
#[test]
fn same_buffer_receives_current_bytes_on_both_abis() {
    for x86 in [true, false] {
        let p = program(x86);
        let start = p.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&p).unwrap();
        e.enable_tracing(false);
        let mut frame = [0xb6; 19];
        for (offset, mark) in [(0, 42), (32, 73)] {
            e.reset_call_stack();
            assert!(call(
                &mut e,
                start + offset,
                x86,
                ReturnKind::ViaHiddenPointer { size: 17 }
            ));
            e.read_return_struct_into(&mut frame[1..18]).unwrap();
            let mut expected = [0; 17];
            expected[0] = mark;
            expected[16] = mark + 1;
            assert_eq!(&frame[1..18], &expected);
            assert_eq!((frame[0], frame[18]), (0xb6, 0xb6));
            assert_eq!(e.read_return_struct().unwrap(), expected);
        }
        e.reset_call_stack();
        assert!(call(
            &mut e,
            start + 96,
            x86,
            ReturnKind::ViaHiddenPointer { size: 0 }
        ));
        e.read_return_struct_into(&mut []).unwrap();
        assert!(e.read_return_struct().unwrap().is_empty());
    }
}
#[test]
fn missing_stale_and_wrong_size_do_not_touch_the_destination() {
    for x86 in [true, false] {
        let p = program(x86);
        let start = p.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&p).unwrap();
        e.enable_tracing(false);
        let mut out = [0x8a; 18];
        assert!(e.read_return_struct_into(&mut out[..17]).is_err());
        assert!(e.read_return_struct_into(&mut []).is_err());
        assert!(call(
            &mut e,
            start,
            x86,
            ReturnKind::ViaHiddenPointer { size: 17 }
        ));
        for len in [16, 18] {
            let err = e.read_return_struct_into(&mut out[..len]).unwrap_err();
            assert!(err.to_string().contains("17"), "{err:#}");
        }
        e.reset_call_stack();
        assert!(!call(
            &mut e,
            start + 64,
            x86,
            ReturnKind::ViaHiddenPointer { size: 17 }
        ));
        assert!(e.read_return_struct_into(&mut out[..17]).is_err());
        assert_eq!(out, [0x8a; 18]);
        e.reset_call_stack();
        assert!(call(
            &mut e,
            start + 32,
            x86,
            ReturnKind::ViaHiddenPointer { size: 17 }
        ));
        e.reset_for_reuse().unwrap();
        assert!(e.read_return_struct_into(&mut out[..17]).is_err());
        assert_eq!(out, [0x8a; 18]);
    }
}
#[test]
fn read_fault_has_the_same_typed_cause_as_owned_readback() {
    for x86 in [true, false] {
        let p = program(x86);
        let start = p.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&p).unwrap();
        e.enable_tracing(false);
        assert!(call(
            &mut e,
            start,
            x86,
            ReturnKind::ViaHiddenPointer { size: 17 }
        ));
        let slot = e.return_slot().unwrap();
        // Discard the scratch mapping directly, leaving the published descriptor available.
        e.vm_context.engine.memory.reset_to_base();
        let mut out = [0x57; 17];
        let wrong = e.read_return_struct_into(&mut out[..16]).unwrap_err();
        assert!(wrong.downcast_ref::<EmulatorError>().is_none());
        assert_eq!(out, [0x57; 17]);
        for error in [
            e.read_return_struct_into(&mut out).unwrap_err(),
            e.read_return_struct().unwrap_err(),
        ] {
            assert!(
                matches!(error.downcast_ref::<EmulatorError>(),Some(EmulatorError::UnmappedMemory{address,kind:AccessKind::Read,..}) if *address==slot),
                "{error:#}"
            );
        }
    }
}
