//! A normal rdex-only consumer: two different reasons to stop, with different recovery rules.
#[path = "../../../rdex/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use pe_fixture::{DATA_RVA, Fixture, Section, TEXT_RVA};
use rdex::{Budget, BudgetResource, EmulatorError, FunctionExecutor, PeProcess};
use std::{fmt::Write, time::Duration};

fn image() -> (Vec<u8>, usize, usize) {
    let mut text = vec![0x90, 0xc3]; // NOP; RET
    let store = text.len();
    text.extend([0xff, 0xc0]); // INC EAX: visible retirement before the store
    text.extend([0xc6, 0x05]); // MOV byte ptr [RIP+disp32], 42
    let disp = DATA_RVA - (TEXT_RVA + text.len() as u32 + 5);
    text.extend(disp.to_le_bytes());
    text.extend([42, 0xc3]);
    let read = text.len();
    text.extend([0x0f, 0xb6, 0x05]); // MOVZX EAX, byte ptr [RIP+disp32]
    let disp = DATA_RVA - (TEXT_RVA + text.len() as u32 + 4);
    text.extend(disp.to_le_bytes());
    text.push(0xc3);
    (
        Fixture::x64()
            .section(Section::text(text))
            .section(Section::data(vec![7]))
            .build(),
        store,
        read,
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (bytes, store, read) = image();
    let pe = PeProcess::from_bytes("rdex-resource-budget.bin", &bytes)?;
    let entry = pe.base() + u64::from(TEXT_RVA);
    let mut hex = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(hex, "{byte:02x}")?;
    }
    println!("fixture.hex={hex}");

    let mut e = FunctionExecutor::new(&pe)?;
    e.enable_tracing(false);
    assert_eq!(e.budget(), Budget::default());
    let start = e.budget_spent()?;
    assert_eq!(start.instructions, 0);
    assert!(start.host_bytes > 0);
    let policy = Budget {
        instructions: Some(1),
        calls: Some(2),
        wall_time: Some(Duration::from_secs(180)),
        host_bytes: Some(start.host_bytes + 65536),
    };
    e.set_budget(policy)?;
    let err = e.execute_function(entry, vec![]).unwrap_err();
    let Some(EmulatorError::BudgetExhausted {
        resource: BudgetResource::Instructions,
        limit,
        spent,
    }) = err.downcast_ref::<EmulatorError>()
    else {
        return Err(err.into());
    };
    let before = e.budget_spent()?;
    assert_eq!((*limit, *spent, before.instructions), (1, 1, 1));
    let ready = !e.requires_discard();
    assert!(ready);
    let invalid = Budget {
        instructions: Some(900),
        calls: Some(90),
        wall_time: None,
        host_bytes: Some(0),
    };
    let refused = e.set_budget(invalid).unwrap_err();
    assert!(
        matches!(refused.downcast_ref::<EmulatorError>(),Some(EmulatorError::BudgetExhausted {resource:BudgetResource::HostMemory,limit:0,spent}) if *spent==before.host_bytes)
    );
    let atomic = e.budget() == policy && e.budget_spent()? == before;
    assert!(atomic);
    e.set_budget(Budget {
        instructions: Some(3),
        ..policy
    })?;
    e.execute_function(entry, vec![])?;
    let raised = e.budget_spent()?.instructions;
    e.clear_budget()?;
    assert_eq!(e.budget(), Budget::default());
    let cleared = e.budget_spent()?.instructions;
    e.execute_function(entry, vec![])?;
    let final_spent = e.budget_spent()?.instructions;
    assert_eq!((raised, cleared, final_spent), (3, 3, 5));
    println!(
        "instructions limit={limit} spent={spent} ready={ready} atomic={atomic} raised={raised} cleared={cleared} final={final_spent}"
    );

    let mut x = FunctionExecutor::new(&pe)?;
    x.enable_tracing(false);
    let reader = entry + read as u64;
    let writer = entry + store as u64;
    x.execute_function(reader, vec![])?;
    let pristine = x.get_return_value();
    assert_eq!(pristine, 7);
    let warm = x.budget_spent()?;
    x.set_budget(Budget {
        host_bytes: Some(warm.host_bytes),
        ..Default::default()
    })?;
    let err = x.execute_function(writer, vec![]).unwrap_err();
    let Some(EmulatorError::BudgetExhausted {
        resource: BudgetResource::HostMemory,
        limit,
        spent,
    }) = err.downcast_ref::<EmulatorError>()
    else {
        return Err(err.into());
    };
    assert_eq!((*limit, *spent), (warm.host_bytes, warm.host_bytes));
    let after = x.budget_spent()?;
    assert_eq!(after.host_bytes, warm.host_bytes);
    let prefix = after.instructions - warm.instructions;
    assert_eq!(prefix, 1);
    let terminal = x.requires_discard();
    assert!(terminal);
    x.reset_call_stack();
    let retry = x.execute_function(reader, vec![]).unwrap_err();
    let reset_refused = matches!(
        retry.downcast_ref::<EmulatorError>(),
        Some(EmulatorError::InvalidArgument(_))
    );
    assert!(reset_refused && x.requires_discard());
    let mut fresh = FunctionExecutor::new(&pe)?;
    fresh.enable_tracing(false);
    fresh.execute_function(reader, vec![])?;
    let initial = fresh.get_return_value();
    fresh.execute_function(writer, vec![])?;
    fresh.execute_function(reader, vec![])?;
    let written = fresh.get_return_value();
    assert_eq!((initial, written), (pristine, 42));
    println!(
        "host limit={limit} spent={spent} retired_prefix={prefix} terminal={terminal} reset_refused={reset_refused} fresh={initial} written={written}"
    );
    Ok(())
}
