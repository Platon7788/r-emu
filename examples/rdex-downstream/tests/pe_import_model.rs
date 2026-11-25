//! A normal rdex dependency must distinguish a missing model from a guest return,
//! discard its import bindings on reset, then be able to bind and call again.
#[path = "../../../rdex/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use pe_fixture::*;
use rdex::{
    FunctionExecutor, PeProcess, execution_controller::GuestCallFailed, facts::MemoryTrait,
};

#[test]
fn a_declared_import_without_a_model_has_a_typed_refusal_and_rebinds() {
    let missing = "FixtureMissingModel";
    let known = "GetCurrentThreadId";
    let imports = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name(known), Wanted::Name(missing)],
        )],
    );
    let entry = TEXT_RVA;
    let refused = entry + 0x40;
    let call = |at, slot| {
        let mut code = Asm::at(at);
        code.sub_rsp(0x28).call_indirect(slot).add_rsp(0x28).ret();
        code.finish()
    };
    let mut text = call(entry, imports.slot_of(known));
    assert!(text.len() < (refused - entry) as usize);
    text.resize((refused - entry) as usize, 0xcc);
    text.extend(call(refused, imports.slot_of(missing)));
    let file = Fixture::x64()
        .section(Section::text(text))
        .imports(&imports)
        .build();
    let p = PeProcess::from_bytes("model-contract.dll", &file).unwrap();
    let mut e = FunctionExecutor::new(&p).unwrap();
    let slot = p.base() + u64::from(imports.slot_of(missing));
    let slot_at = |e: &FunctionExecutor<'_>| e.vm_context.engine.memory.read_u64(slot).unwrap();
    let pristine = slot_at(&e);
    let bind = |e: &mut FunctionExecutor<'_>| {
        e.install_windows_environment().unwrap();
        e.bind_pe_imports(p.image()).unwrap();
    };
    bind(&mut e);
    let bound = slot_at(&e);
    assert_ne!(bound, pristine);
    let success = |e: &mut FunctionExecutor<'_>| {
        e.execute_function(p.base() + u64::from(entry), vec![])
            .unwrap();
        e.get_return_value()
    };
    let before = success(&mut e);
    let error = e
        .execute_function(p.base() + u64::from(refused), vec![])
        .unwrap_err();
    let typed = error
        .downcast_ref::<GuestCallFailed>()
        .expect("typed no-model refusal")
        .no_model();
    assert_eq!(typed.name, missing);
    assert_eq!(typed.libraries.len(), 1);
    assert!(typed.libraries[0].eq_ignore_ascii_case("kernel32.dll"));
    assert_eq!(typed.site, bound);
    assert_ne!(typed.entry_rsp, 0);
    let cause = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<rdex::winapi::NoModel>())
        .expect("typed source in the error chain");
    assert_eq!(cause, typed);
    e.reset_for_reuse().unwrap();
    let reset = slot_at(&e);
    assert_eq!(reset, pristine);
    bind(&mut e);
    let rebound = slot_at(&e);
    assert_ne!(rebound, pristine);
    let after = success(&mut e);
    assert_eq!((before, after), (0x1004, 0x1004));
    // Short authored PE only; the offline verifier hashes the actual bytes from
    // this process, not an asserted digest supplied by the consumer.
    let hex: String = file.iter().map(|b| format!("{b:02x}")).collect();
    println!("import-fixture {hex}");
    println!(
        "import-call before={before} name={} library={} typed_site={:#x} bound={bound:#x} entry_rsp={:#x} pristine={pristine:#x} reset={reset:#x} rebound={rebound:#x} after={after}",
        typed.name, typed.libraries[0], typed.site, typed.entry_rsp
    );
}
