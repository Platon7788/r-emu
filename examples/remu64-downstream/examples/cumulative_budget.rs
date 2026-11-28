use remu64::{
    Budget, BudgetResource, EmulatorError, Engine, EngineMode, Permission, Register, RunStop,
    hooks::NoHooks, memory::MemoryTrait as _,
};

fn main() -> remu64::Result<()> {
    let base = 0x1000;
    // mov eax, 40; add eax, 1; add eax, 1
    let code = [0xb8, 40, 0, 0, 0, 0x83, 0xc0, 1, 0x83, 0xc0, 1];
    let end = base + code.len() as u64;
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e = Engine::new(mode);
        e.memory
            .map(base, 4096, Permission::READ | Permission::EXEC)?;
        e.memory.write_code(base, &code)?;
        let policy = Budget {
            instructions: Some(2),
            ..Budget::default()
        };
        e.set_budget(policy)?;
        // Cooperative slice: successful return, not yet the requested end.
        assert_eq!(
            e.emu_start_with_reason(base, end, 0, 1, &mut NoHooks)?,
            RunStop::InstructionLimit
        );
        assert_eq!(e.reg_read(Register::RIP), base + 5);
        // The next start does not refill the cumulative two-instruction limit.
        let ip = e.reg_read(Register::RIP);
        assert!(matches!(
            e.emu_start_with_reason(ip, end, 0, 8, &mut NoHooks),
            Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::Instructions,
                limit: 2,
                spent: 2,
            })
        ));
        let resume = e.reg_read(Register::RIP);
        assert_eq!((resume, e.reg_read(Register::RAX)), (base + 8, 41));
        // Extend the absolute ceiling, keeping the two retired instructions.
        e.set_budget(Budget {
            instructions: Some(3),
            ..policy
        })?;
        assert_eq!(
            e.emu_start_with_reason(resume, end, 0, 8, &mut NoHooks)?,
            RunStop::Until
        );
        assert_eq!(
            (
                e.reg_read(Register::RIP),
                e.reg_read(Register::RAX),
                e.budget_spent()?.instructions
            ),
            (end, 42, 3)
        );
        println!("{mode:?}: slice -> budget(2/2) -> until; eax=42 retired=3");
    }
    Ok(())
}
