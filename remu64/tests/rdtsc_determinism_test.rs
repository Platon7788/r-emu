use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

/// RDTSC must read an emulated counter, not the host clock. It used to
/// return `SystemTime::now()` in nanoseconds, so a trace that branches on
/// the TSC took a different path every run — one VMProtect sample's entry
/// reported 26, 18 and 6 handlers across three runs with the emulator
/// otherwise held constant.
fn read_tsc(code: &[u8], steps: usize) -> Vec<u64> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(0x1000, code).unwrap();
    let mut seen = Vec::new();
    let mut ip = 0x1000u64;
    for _ in 0..steps {
        engine.emu_start(ip, 0, 0, 1).unwrap();
        ip = engine.reg_read(Register::RIP);
        let lo = engine.reg_read(Register::RAX) & 0xFFFF_FFFF;
        let hi = engine.reg_read(Register::RDX) & 0xFFFF_FFFF;
        seen.push((hi << 32) | lo);
    }
    seen
}

#[test]
fn rdtsc_is_reproducible_across_engines() {
    // rdtsc ; rdtsc ; rdtsc
    let code = [0x0F, 0x31, 0x0F, 0x31, 0x0F, 0x31];
    let first = read_tsc(&code, 3);
    let second = read_tsc(&code, 3);
    assert_eq!(
        first, second,
        "two fresh engines must observe the same TSC sequence"
    );
}

#[test]
fn rdtsc_strictly_increases() {
    let code = [0x0F, 0x31, 0x0F, 0x31, 0x0F, 0x31];
    let seen = read_tsc(&code, 3);
    assert!(
        seen.windows(2).all(|w| w[1] > w[0]),
        "consecutive reads must strictly increase so a spin-until-changed loop terminates, got {seen:?}"
    );
}

#[test]
fn rdtsc_delta_stays_small_enough_for_a_timing_check() {
    let code = [0x0F, 0x31, 0x0F, 0x31];
    let seen = read_tsc(&code, 2);
    let delta = seen[1] - seen[0];
    // The wall-clock implementation reported deltas in the millions of
    // nanoseconds between adjacent reads; anti-debug checks read that as
    // single-stepping.
    assert!(delta < 10_000, "delta between adjacent reads was {delta}");
}

#[test]
fn rdtscp_shares_the_counter_and_zeroes_ecx() {
    // rdtsc ; rdtscp
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.reg_write(Register::RCX, 0xDEAD_BEEF_DEAD_BEEF);
    engine
        .memory
        .write(0x1000, &[0x0F, 0x31, 0x0F, 0x01, 0xF9])
        .unwrap();

    engine.emu_start(0x1000, 0, 0, 1).unwrap();
    let first = engine.reg_read(Register::RAX) & 0xFFFF_FFFF;
    engine
        .emu_start(engine.reg_read(Register::RIP), 0, 0, 1)
        .unwrap();
    let second = engine.reg_read(Register::RAX) & 0xFFFF_FFFF;

    assert!(
        second > first,
        "RDTSCP must advance the same counter RDTSC does"
    );
    assert_eq!(
        engine.reg_read(Register::RCX) & 0xFFFF_FFFF,
        0,
        "processor id"
    );
}

/// In 64-bit mode, writing EAX/EDX/ECX (32-bit register names) architecturally
/// zero-extends into the full 64-bit RAX/RDX/RCX — it does not merge into
/// whatever was already sitting in the upper 32 bits. RDTSC writes EAX/EDX and
/// RDTSCP additionally writes ECX; poison the upper halves of RAX/RDX/RCX
/// before each and check the *full* 64-bit register comes back clean, not
/// just the low 32 bits the other tests above already mask down to.
#[test]
fn rdtsc_and_rdtscp_zero_extend_their_destination_registers() {
    const POISON: u64 = 0xFFFF_FFFF_0000_0000;

    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    // rdtsc ; rdtscp
    engine
        .memory
        .write(0x1000, &[0x0F, 0x31, 0x0F, 0x01, 0xF9])
        .unwrap();

    engine.reg_write(Register::RAX, POISON | 0x1111_1111);
    engine.reg_write(Register::RDX, POISON | 0x2222_2222);
    engine.reg_write(Register::RCX, POISON | 0x3333_3333);
    engine.emu_start(0x1000, 0, 0, 1).unwrap();
    assert_eq!(
        engine.reg_read(Register::RAX) >> 32,
        0,
        "RDTSC must zero-extend EAX into RAX, not preserve the old upper half"
    );
    assert_eq!(
        engine.reg_read(Register::RDX) >> 32,
        0,
        "RDTSC must zero-extend EDX into RDX, not preserve the old upper half"
    );

    engine.reg_write(Register::RAX, POISON | 0x1111_1111);
    engine.reg_write(Register::RDX, POISON | 0x2222_2222);
    engine.reg_write(Register::RCX, POISON | 0x3333_3333);
    engine
        .emu_start(engine.reg_read(Register::RIP), 0, 0, 1)
        .unwrap();
    assert_eq!(
        engine.reg_read(Register::RAX) >> 32,
        0,
        "RDTSCP must zero-extend EAX into RAX, not preserve the old upper half"
    );
    assert_eq!(
        engine.reg_read(Register::RDX) >> 32,
        0,
        "RDTSCP must zero-extend EDX into RDX, not preserve the old upper half"
    );
    assert_eq!(
        engine.reg_read(Register::RCX) >> 32,
        0,
        "RDTSCP must zero-extend ECX into RCX, not preserve the old upper half"
    );
}
