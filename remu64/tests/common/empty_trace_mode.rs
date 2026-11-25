use remu64::{
    CowMemory, EmulatorError, Engine, EngineMode, OwnedMemory, Register, RunStop,
    memory::MemoryTrait,
    trace::{DeltaRecorder, Trace},
};
use std::sync::Arc;

fn check_empty<M: MemoryTrait>(mode: EngineMode, memory: M, before_fetch_fault: bool) {
    let mut engine = Engine::new_memory(mode, memory);
    engine.reg_write(Register::RAX, 0x1234);
    let ip = 0x1000;
    let mut recorder = DeltaRecorder::new();
    let result = engine.emu_start_with_reason(
        ip,
        if before_fetch_fault { 0 } else { ip },
        0,
        1,
        &mut recorder,
    );
    if before_fetch_fault {
        assert!(
            matches!(result, Err(EmulatorError::UnmappedMemory { address, .. }) if address == ip)
        );
    } else {
        assert_eq!(result.unwrap(), RunStop::Until);
    }
    let trace = recorder.finish_for_engine(&engine);
    let parsed = Trace::from_bytes(&trace.to_bytes().unwrap()).unwrap();
    assert_eq!(parsed.mode, mode, "wrong wire mode for an empty run");
    assert!(parsed.deltas.is_empty());
    assert_eq!(
        (parsed.unattributed_accesses, parsed.access_count()),
        (0, 0)
    );
    let replayed = parsed.replay();
    assert_eq!(replayed.rip, ip);
    assert!(remu64::trace::diff(&engine.cpu, &replayed).is_empty());
}

#[test]
fn empty_address_stop_keeps_mode_on_owned_and_cow() {
    for mode in [EngineMode::Mode16, EngineMode::Mode32, EngineMode::Mode64] {
        check_empty(mode, OwnedMemory::default(), false);
        check_empty(
            mode,
            CowMemory::new(Arc::new(OwnedMemory::default())),
            false,
        );
    }
}

#[test]
fn empty_fetch_fault_keeps_mode_on_owned_and_cow() {
    for mode in [EngineMode::Mode32, EngineMode::Mode16, EngineMode::Mode64] {
        check_empty(mode, OwnedMemory::default(), true);
        check_empty(mode, CowMemory::new(Arc::new(OwnedMemory::default())), true);
    }
}
