// Only data crosses the process boundary. This fixture executes SALC, not input bytes.
use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, Register, RunStop, hooks::NoHooks,
    memory::MemoryTrait,
};
use std::io::{self, BufRead};

fn main() {
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    let ip = 0x1000;
    e.memory
        .map(ip, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory.write_code(ip, &[0xd6]).unwrap();
    for (index, line) in io::stdin().lock().lines().enumerate() {
        let values: Vec<u32> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [i, eax, flags] = values[..] else {
            panic!("expected index, EAX, flags")
        };
        assert!(index == i as usize && flags & !0xcd5 == 0);
        e.reg_write(Register::EAX, eax.into());
        e.reg_write(Register::RFLAGS, u64::from(0x202 | flags));
        assert_eq!(
            e.emu_start_with_reason(ip, ip + 1, 0, 1, &mut NoHooks)
                .unwrap(),
            RunStop::Until
        );
        assert_eq!(e.cpu.rip, ip + 1);
        println!(
            "{i} {} {}",
            e.reg_read(Register::EAX),
            e.reg_read(Register::RFLAGS) & 0xcd5
        );
    }
}
