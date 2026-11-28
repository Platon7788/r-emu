use remu64::{
    Engine, EngineMode, Permission, Register, RunStop, hooks::NoHooks, memory::MemoryTrait as _,
};

fn main() -> remu64::Result<()> {
    const START: u64 = 0x1000;
    // mov eax, 0x1337; mov ebx, 0x42; add eax, ebx
    let code = [0xb8, 0x37, 0x13, 0, 0, 0xbb, 0x42, 0, 0, 0, 0x01, 0xd8];
    let end = START + code.len() as u64;
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(START, 4096, Permission::READ | Permission::EXEC)?;
    engine.memory.write_code(START, &code)?;

    // A successful API call need not mean that the guest reached its end.
    let first = engine.emu_start_with_reason(START, end, 0, 2, &mut NoHooks)?;
    let resume = engine.reg_read(Register::RIP);
    assert_eq!(first, RunStop::InstructionLimit);
    assert_eq!(resume, START + 10);
    assert_eq!(engine.reg_read(Register::RAX), 0x1337);

    let second = engine.emu_start_with_reason(resume, end, 0, 2, &mut NoHooks)?;
    assert_eq!(second, RunStop::Until);
    assert_eq!(engine.reg_read(Register::RIP), end);
    let sum = engine.reg_read(Register::RAX);
    assert_eq!(sum, 0x1379);
    println!("stops={first:?},{second:?}; RAX={sum:#x}");
    Ok(())
}
