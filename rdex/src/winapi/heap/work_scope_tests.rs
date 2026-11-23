//! Supplemental real-allocator regressions: ownership, not byte rollback.
use super::*;
use crate::winapi::probe_work::{Scope, Stop, Work};
use remu64::memory::{CowMemory, OwnedMemory};
use remu64::{Engine, EngineMode};
use std::sync::Arc;

const BASE: u64 = 0x40_0000;
const SIZE: u64 = 0x1_0000;

fn setup() -> (GuestEngine, HeapAllocator) {
    let backing: crate::process_trait::VmMemory = Arc::new(OwnedMemory::new());
    let mut engine = Engine::new_memory(EngineMode::Mode64, CowMemory::new(backing));
    let mut heap = HeapAllocator::new(BASE, SIZE);
    heap.install(&mut engine).unwrap();
    (engine, heap)
}

type HeapState = (u64, Vec<(u64, u64, u64)>, Vec<(u64, u64)>);

fn state(heap: &HeapAllocator) -> HeapState {
    let mut live: Vec<_> = heap
        .live
        .iter()
        .map(|(&address, b)| (address, b.requested, b.committed))
        .collect();
    live.sort_unstable();
    (heap.brk, live, heap.free.clone())
}

fn bytes(engine: &GuestEngine, address: u64, size: usize) -> Vec<u8> {
    let mut data = vec![0; size];
    engine.memory.read(address, &mut data).unwrap();
    data
}

fn stopped(result: remu64::Result<Option<u64>>) {
    assert!(
        matches!(result, Err(EmulatorError::HookError(_))),
        "expected Work stop, got {result:?}"
    );
}

// Catches advancing brk/publishing live ownership before a partial zero-fill stop.
#[test]
fn partial_zero_bump_byte_budget_preserves_ownership_and_next_address() {
    let (mut engine, mut heap) = setup();
    engine.memory.write(BASE + 0x10, &[0xaa; 8192]).unwrap();
    let before = state(&heap);
    let work = Work::new(4096, u64::MAX, None);
    {
        let _scope = Scope::enter(work.clone());
        stopped(heap.allocate(&mut engine, 8192, true));
    }
    assert_eq!(work.bytes.get(), 4096);
    assert!(matches!(
        work.stop.get(),
        Some(Stop::Bytes { count: 4097, .. })
    ));
    assert_eq!(bytes(&engine, BASE + 0x10, 4096), [0; 4096]);
    assert_eq!(bytes(&engine, BASE + 0x1010, 4096), [0xaa; 4096]);
    println!(
        "BUMP bytes=4096 accesses={} stop=Bytes(4097) partial-zero-proven",
        work.accesses.get()
    );
    assert_eq!(state(&heap), before, "failed Work fill changed ownership");
    assert_eq!(
        heap.allocate(&mut engine, 16, false).unwrap(),
        Some(BASE + 0x10)
    );
}

// Catches removing/splitting a nonzero-index, nonlast free entry before success.
#[test]
fn partial_zero_middle_free_block_retains_first_fit_and_swap_remove_order() {
    let (mut engine, mut heap) = setup();
    let a = heap.allocate(&mut engine, 32, false).unwrap().unwrap();
    let _gap = heap.allocate(&mut engine, 16, false).unwrap().unwrap();
    let b = heap.allocate(&mut engine, 8192, false).unwrap().unwrap();
    let c = heap.allocate(&mut engine, 64, false).unwrap().unwrap();
    assert_eq!((a, b, c), (BASE + 0x10, BASE + 0x40, BASE + 0x2040));
    engine.memory.write(b, &[0x6d; 8192]).unwrap();
    assert!(heap.free(a));
    assert!(heap.free(b));
    assert!(heap.free(c));
    let before = state(&heap);
    let work = Work::new(128, u64::MAX, None);
    {
        let _scope = Scope::enter(work.clone());
        stopped(heap.allocate(&mut engine, 4096, true));
    }
    assert_eq!(work.bytes.get(), 128);
    assert!(matches!(
        work.stop.get(),
        Some(Stop::Bytes { count: 129, .. })
    ));
    assert_eq!(bytes(&engine, b, 128), [0; 128]);
    assert_eq!(bytes(&engine, b + 128, 128), [0x6d; 128]);
    println!("REUSE index=1 of=3 bytes=128 stop=Bytes(129) partial-zero-proven");
    assert_eq!(
        state(&heap),
        before,
        "failed reused fill changed ownership/free order"
    );
    assert_eq!(
        heap.allocate(&mut engine, 16, false).unwrap(),
        Some(BASE + 0x10)
    );
    assert_eq!(
        heap.allocate(&mut engine, 64, false).unwrap(),
        Some(BASE + 0x2040)
    );
    assert_eq!(
        heap.allocate(&mut engine, 4096, false).unwrap(),
        Some(BASE + 0x40)
    );
    assert_eq!(
        heap.allocate(&mut engine, 4096, false).unwrap(),
        Some(BASE + 0x1040)
    );
}

// Catches publishing the moved destination after a successful copy but before zeroing.
#[test]
fn moved_copy_then_byte_budget_stop_retains_old_owner_and_unowned_destination() {
    let (mut engine, mut heap) = setup();
    let old = heap.allocate(&mut engine, 32, false).unwrap().unwrap();
    engine.memory.write(old, &[0x73; 32]).unwrap();
    let before = state(&heap);
    let work = Work::new(32, u64::MAX, None);
    {
        let _scope = Scope::enter(work.clone());
        stopped(heap.reallocate(&mut engine, old, 256, true, false));
    }
    assert_eq!(work.bytes.get(), 32);
    assert!(matches!(
        work.stop.get(),
        Some(Stop::Bytes { count: 33, .. })
    ));
    assert_eq!(bytes(&engine, BASE + 0x30, 32), [0x73; 32]);
    assert_eq!(bytes(&engine, old, 32), [0x73; 32]);
    println!("MOVE bytes=32 stop=Bytes(33) destination-copy-proven old-prefix-unchanged");
    assert_eq!(
        state(&heap),
        before,
        "late Work zero stop leaked replacement ownership"
    );
    assert_eq!(heap.block_size(old), Some(32));
    assert_eq!(
        heap.allocate(&mut engine, 256, false).unwrap(),
        Some(BASE + 0x30)
    );
}

// Catches ownership publication before the deterministic 4096-access cancel checkpoint.
#[test]
fn cancelled_partial_zero_fill_keeps_ownership_and_next_address() {
    let (mut engine, mut heap) = setup();
    engine.memory.write(BASE + 0x10, &[0x55; 8192]).unwrap();
    let before = state(&heap);
    let work = Work::new(u64::MAX, u64::MAX, Some(Arc::new(|| true)));
    {
        let _scope = Scope::enter(work.clone());
        stopped(heap.allocate(&mut engine, 8192, true));
    }
    assert_eq!(work.bytes.get(), 4095);
    assert_eq!(work.accesses.get(), 4096);
    assert!(matches!(work.stop.get(), Some(Stop::Cancelled)));
    assert_eq!(bytes(&engine, BASE + 0x10, 4095), [0; 4095]);
    assert_eq!(bytes(&engine, BASE + 0x100f, 4097), [0x55; 4097]);
    println!("CANCEL bytes=4095 accesses=4096 stop=Cancelled partial-zero-proven");
    assert_eq!(state(&heap), before, "cancelled fill changed ownership");
    assert_eq!(
        heap.allocate(&mut engine, 16, false).unwrap(),
        Some(BASE + 0x10)
    );
}

// Diagnostic control: neither version promises whole-memory rollback on in-place errors.
#[test]
fn partial_in_place_zero_growth_preserves_size_but_not_unrequested_tail_bytes() {
    let (mut engine, mut heap) = setup();
    let address = heap.allocate(&mut engine, 1, false).unwrap().unwrap();
    engine.memory.write(address, &[0x47; 16]).unwrap();
    let before = state(&heap);
    let work = Work::new(7, u64::MAX, None);
    {
        let _scope = Scope::enter(work.clone());
        stopped(heap.reallocate(&mut engine, address, 16, true, true));
    }
    assert_eq!(work.bytes.get(), 7);
    assert!(matches!(
        work.stop.get(),
        Some(Stop::Bytes { count: 8, .. })
    ));
    assert_eq!(
        bytes(&engine, address, 16),
        [
            0x47, 0, 0, 0, 0, 0, 0, 0, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47
        ]
    );
    assert_eq!(state(&heap), before);
    assert_eq!(heap.block_size(address), Some(1));
    println!("INPLACE-CONTROL bytes=7 stop=Bytes(8) size=1 partial-tail-zero-visible");
}
