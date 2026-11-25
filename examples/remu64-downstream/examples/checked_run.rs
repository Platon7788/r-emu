//! A client that rejects unsupported SIMD controls instead of consuming a
//! partial result. All code and data are synthetic; no host MXCSR is changed.
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, MaskedSimdRunError, OwnedMemory, Permission,
    Register, RunStop, hooks::NoHooks, memory::MemoryTrait as _,
};

const START: u64 = 0x1000;
const CONTROLS: u64 = 0x3000;
const END: u64 = START + 6;

fn guest(mxcsr: u32) -> remu64::Result<Engine<OwnedMemory>> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(START, 4096, Permission::READ | Permission::EXEC)?;
    // LDMXCSR [rdi]; ADD eax,1. An unsupported profile refuses even the ADD.
    engine
        .memory
        .write_code(START, &[0x0f, 0xae, 0x17, 0x83, 0xc0, 1])?;
    engine
        .memory
        .map(CONTROLS, 4096, Permission::READ | Permission::WRITE)?;
    engine.memory.write_u32(CONTROLS, mxcsr)?;
    engine.reg_write(Register::RDI, CONTROLS);
    engine.reg_write(Register::EAX, 41);
    Ok(engine)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Treat a completed run, a refusal at a boundary, and a real engine error
    // separately. Do not mask a caller's exception bits to force completion.
    for (start, controls) in [(START, 0x1f80), (START, 0x1f00), (0x2000, 0x1f80)] {
        let mut e = guest(controls)?;
        match e.emu_start_checked_mxcsr(start, END, 0, 2, &mut NoHooks) {
            Ok(RunStop::Until) => println!("completed eax={}", e.reg_read(Register::EAX)),
            Err(MaskedSimdRunError::Unmasked { rip, mxcsr }) => {
                println!(
                    "declined rip={rip:#x} mxcsr={mxcsr:#x} prior_eax={}",
                    e.reg_read(Register::EAX)
                );
            }
            Err(MaskedSimdRunError::Emulation(EmulatorError::UnmappedMemory {
                address,
                kind: AccessKind::Fetch,
                ..
            })) => println!("unmapped fetch at {address:#x}"),
            Ok(other) => return Err(format!("incomplete run: {other:?}").into()),
            Err(other) => return Err(other.into()),
        }
    }
    Ok(())
}
