//! Benign, bounded structure-return frames through the public executor.
mod pe_fixture;
use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{Abi, FunctionExecutor, PeProcess, ReturnKind};
use remu64::{Permission, Register, memory::MemoryTrait};
const P: usize = 4096;
const AREA: u64 = 0x1500_0000;
fn fixture(bits: u8) -> PeProcess {
    let (f, code) = if bits == 32 {
        (
            Fixture::x86(),
            vec![0x8b, 0x44, 0x24, 4, 0xc6, 0x00, 42, 0xc3],
        )
    } else {
        (Fixture::x64(), vec![0x48, 0x89, 0xc8, 0xc6, 0x00, 42, 0xc3])
    };
    PeProcess::from_bytes("aggregate.bin", &f.section(Section::text(code)).build()).unwrap()
}
fn call(x: &mut FunctionExecutor<'_>, bits: u8, ip: u64, size: usize) -> anyhow::Result<()> {
    let ret = ReturnKind::ViaHiddenPointer { size };
    if bits == 32 {
        x.execute_win32_function(ip, Abi::Cdecl32, vec![], ret)
            .map(|_| ())
    } else {
        x.execute_function_with_return(ip, vec![], ret)
    }
}
#[test]
fn both_abis_zero_the_entire_result_and_padding_and_recover_after_refusal() {
    for bits in [32, 64] {
        let pe = fixture(bits);
        let ip = pe.base() + u64::from(TEXT_RVA);
        let mut x = FunctionExecutor::new(&pe).unwrap();
        x.enable_tracing(false);
        let top = AREA + 3 * P as u64;
        let size = P + 1;
        let slot = top - (P + 16) as u64;
        x.vm_context
            .engine
            .memory
            .map(AREA, 4 * P, Permission::ALL)
            .unwrap();
        x.vm_context
            .engine
            .memory
            .write(AREA, &[0xa7; 4 * P])
            .unwrap();
        x.vm_context.engine.reg_write(Register::RSP, top);
        call(&mut x, bits, ip, size).unwrap();
        assert_eq!(x.return_slot(), Some(slot));
        let result = x.read_return_struct().unwrap();
        assert_eq!(result.len(), size);
        assert_eq!(result[0], 42);
        assert!(result[1..].iter().all(|&v| v == 0));
        let mut pad = [0xa7; 15];
        x.vm_context
            .engine
            .memory
            .read(slot + size as u64, &mut pad)
            .unwrap();
        assert_eq!(pad, [0; 15]);
        assert_eq!(x.vm_context.engine.memory.read_u8(top).unwrap(), 0xa7);
        x.vm_context.engine.reg_write(Register::RSP, top);
        x.vm_context.engine.memory.write(slot, &[0x64; 16]).unwrap();
        x.vm_context
            .engine
            .memory
            .protect(top - P as u64, P, Permission::READ)
            .unwrap();
        let retired = x.budget_spent().unwrap().instructions;
        let error = call(&mut x, bits, ip, size).unwrap_err();
        assert!(
            matches!(error.downcast_ref::<rdex::EmulatorError>(),Some(rdex::EmulatorError::PermissionDenied{address,..}) if *address==top-P as u64),
            "{error:#}"
        );
        assert_eq!(x.vm_context.engine.reg_read(Register::RSP), top);
        assert_eq!(x.budget_spent().unwrap().instructions, retired);
        let mut prefix = [0; 16];
        x.vm_context.engine.memory.read(slot, &mut prefix).unwrap();
        assert_eq!(prefix, [0x64; 16]);
        assert!(x.return_slot().is_none());
        assert!(x.read_return_struct().is_err());
        x.reset_call_stack();
        call(&mut x, bits, ip, 17).unwrap();
        assert_eq!(x.read_return_struct().unwrap()[0], 42);
    }
}
#[test]
fn stack_blob_exact_fit_and_small_address_refusals_are_fallible() {
    for bits in [32, 64] {
        let pe = fixture(bits);
        let mut x = FunctionExecutor::new(&pe).unwrap();
        let vm = &mut x.vm_context;
        vm.engine.memory.map(0, P, Permission::ALL).unwrap();
        vm.engine.reg_write(Register::RSP, 16);
        assert_eq!(vm.push_bytes_to_stack(&[8; 16]).unwrap(), 0);
        assert!(vm.push_bytes_to_stack(&[7]).is_err());
        assert_eq!(vm.engine.reg_read(Register::RSP), 0);
        assert_eq!(vm.engine.memory.read_u8(0).unwrap(), 8);
        // A zero-size result takes no address space, but the actual ABI frame still needs room.
        assert!(call(&mut x, bits, pe.base() + u64::from(TEXT_RVA), 0).is_err());
        assert!(x.return_slot().is_none());
    }
}
