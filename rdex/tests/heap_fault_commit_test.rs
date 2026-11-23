#![forbid(unsafe_code)]

#[cfg(test)]
mod allocation_refusals {
    use rdex::process_trait::VmMemory;
    use rdex::syscall::GuestEngine;
    use rdex::winapi::heap::HeapAllocator;
    use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory};
    use remu64::{AccessKind, EmulatorError, Engine, EngineMode, Permission};
    use std::sync::Arc;

    const BASE: u64 = 0x40_0000;
    const SIZE: u64 = 0x1_0000;

    fn setup() -> (GuestEngine, HeapAllocator) {
        let base: VmMemory = Arc::new(OwnedMemory::new());
        let mut engine = Engine::new_memory(EngineMode::Mode64, CowMemory::new(base));
        let mut heap = HeapAllocator::new(BASE, SIZE);
        heap.install(&mut engine).unwrap();
        (engine, heap)
    }

    fn make_read_only(engine: &mut GuestEngine) -> CowMemory<VmMemory> {
        engine
            .memory
            .protect(BASE, SIZE as usize, Permission::READ)
            .unwrap();
        engine.memory.clone()
    }

    fn expect_write_refusal(result: remu64::Result<Option<u64>>) {
        assert!(
            matches!(
                result,
                Err(EmulatorError::PermissionDenied {
                    kind: AccessKind::Write,
                    ..
                })
            ),
            "expected the ordinary permission-checked write refusal, got {result:?}"
        );
    }

    fn expected_future_addresses(
        heap: &mut HeapAllocator,
        engine: &mut GuestEngine,
        offsets: [u64; 5],
    ) {
        for (request, offset) in [16, 32, 128, 256, 4096].into_iter().zip(offsets) {
            let got = heap.allocate(engine, request, false).unwrap();
            assert_eq!(
                got,
                Some(BASE + offset),
                "failed operation changed allocation sequence for request {request}"
            );
            assert_eq!(heap.block_size(BASE + offset), Some(request));
            assert_eq!(heap.committed_size(BASE + offset), Some(request));
        }
    }

    #[test]
    fn refused_zeroed_bump_allocation_does_not_publish_a_live_block_or_advance_break() {
        let (mut engine, mut heap) = setup();
        let address = BASE + 0x10;
        let witness = make_read_only(&mut engine);
        expect_write_refusal(heap.allocate(&mut engine, 32, true));
        assert!(
            !heap.is_live(address),
            "refused allocation published a ghost live block"
        );
        expected_future_addresses(&mut heap, &mut engine, [0x10, 0x20, 0x40, 0xc0, 0x1c0]);
        assert_eq!(witness.read_u8(address).unwrap(), 0);
    }

    #[test]
    fn refused_zeroed_reuse_preserves_the_unsplit_free_block() {
        let (mut engine, mut heap) = setup();
        let address = heap.allocate(&mut engine, 128, false).unwrap().unwrap();
        engine.memory.write(address, &[0x6d; 128]).unwrap();
        assert!(heap.free(address));
        let witness = make_read_only(&mut engine);
        expect_write_refusal(heap.allocate(&mut engine, 32, true));
        assert!(
            !heap.is_live(address),
            "refused reused allocation published ownership"
        );
        expected_future_addresses(&mut heap, &mut engine, [0x10, 0x20, 0x90, 0x110, 0x210]);
        let mut bytes = [0; 128];
        engine.memory.read(address, &mut bytes).unwrap();
        assert_eq!(bytes, [0x6d; 128]);
        witness.read(address, &mut bytes).unwrap();
        assert_eq!(bytes, [0x6d; 128]);
    }

    #[test]
    fn refused_moving_reallocation_keeps_old_block_and_does_not_leak_new_block() {
        let (mut engine, mut heap) = setup();
        let old = heap.allocate(&mut engine, 32, false).unwrap().unwrap();
        engine.memory.write(old, &[0x73; 32]).unwrap();
        let moved = BASE + 0x30;
        let witness = make_read_only(&mut engine);
        expect_write_refusal(heap.reallocate(&mut engine, old, 256, false, false));
        assert!(heap.is_live(old));
        assert_eq!(heap.block_size(old), Some(32));
        assert!(
            !heap.is_live(moved),
            "failed realloc leaked its replacement allocation"
        );
        expected_future_addresses(&mut heap, &mut engine, [0x30, 0x40, 0x60, 0xe0, 0x1e0]);
        let mut bytes = [0; 32];
        engine.memory.read(old, &mut bytes).unwrap();
        assert_eq!(bytes, [0x73; 32]);
        witness.read(old, &mut bytes).unwrap();
        assert_eq!(bytes, [0x73; 32]);
    }

    #[test]
    fn refused_in_place_zero_growth_keeps_existing_requested_size() {
        let (mut engine, mut heap) = setup();
        let address = heap.allocate(&mut engine, 1, false).unwrap().unwrap();
        engine.memory.write(address, &[0x47; 16]).unwrap();
        let witness = make_read_only(&mut engine);
        expect_write_refusal(heap.reallocate(&mut engine, address, 2, true, true));
        assert_eq!(heap.block_size(address), Some(1));
        assert_eq!(heap.committed_size(address), Some(16));
        let mut bytes = [0; 16];
        engine.memory.read(address, &mut bytes).unwrap();
        assert_eq!(bytes, [0x47; 16]);
        witness.read(address, &mut bytes).unwrap();
        assert_eq!(bytes, [0x47; 16]);
    }

    #[test]
    fn overflow_refusal_preserves_the_first_metadata_only_allocation() {
        let (mut engine, mut heap) = setup();
        let witness = make_read_only(&mut engine);
        assert_eq!(heap.allocate(&mut engine, u64::MAX, true).unwrap(), None);
        let address = heap.allocate(&mut engine, 32, false).unwrap().unwrap();
        assert_eq!(address, BASE + 0x10);
        assert!(heap.is_live(address));
        assert_eq!(witness.read_u8(address).unwrap(), 0);
    }
}

#[cfg(test)]
mod copy_and_reuse {
    use rdex::process_trait::VmMemory;
    use rdex::syscall::GuestEngine;
    use rdex::winapi::heap::HeapAllocator;
    use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory};
    use remu64::{AccessKind, EmulatorError, Engine, EngineMode, Permission};
    use std::sync::Arc;

    const BASE: u64 = 0x50_0000;
    const SIZE: u64 = 0x4000;

    fn setup() -> (GuestEngine, HeapAllocator) {
        let base: VmMemory = Arc::new(OwnedMemory::new());
        let mut engine = Engine::new_memory(EngineMode::Mode64, CowMemory::new(base));
        let mut heap = HeapAllocator::new(BASE, SIZE);
        heap.install(&mut engine).unwrap();
        assert_eq!(heap.handle(), BASE);
        (engine, heap)
    }

    fn bytes(engine: &GuestEngine, address: u64, size: usize) -> Vec<u8> {
        let mut output = vec![0xff; size];
        engine.memory.read(address, &mut output).unwrap();
        output
    }

    fn expect_fault(
        result: remu64::Result<Option<u64>>,
        address: u64,
        size: usize,
        kind: AccessKind,
    ) {
        match result {
            Err(EmulatorError::PermissionDenied {
                address: got,
                size: got_size,
                kind: got_kind,
            }) => {
                println!("observed fault: address={got:#x} size={got_size} kind={got_kind:?}");
                assert_eq!((got, got_size, got_kind), (address, size, kind));
            }
            other => panic!("expected ordinary permission refusal at {address:#x}, got {other:?}"),
        }
    }

    #[test]
    fn refused_source_read_never_copies_or_consumes_the_bump_destination() {
        let (mut engine, mut heap) = setup();
        assert_eq!(
            heap.allocate(&mut engine, 32, false).unwrap(),
            Some(BASE + 0x10)
        );
        assert_eq!(
            heap.allocate(&mut engine, 0xfd0, false).unwrap(),
            Some(BASE + 0x30)
        );
        engine.memory.write(BASE + 0x10, &[0x26; 32]).unwrap();
        engine.memory.write(BASE + 0x1000, &[0xd7; 64]).unwrap();
        engine
            .memory
            .protect(BASE, 0x1000, Permission::WRITE)
            .unwrap();

        expect_fault(
            heap.reallocate(&mut engine, BASE + 0x10, 64, false, false),
            BASE + 0x10,
            32,
            AccessKind::Read,
        );
        assert_eq!(
            bytes(&engine, BASE + 0x1000, 64),
            [0xd7; 64],
            "a source-read refusal must precede destination writes"
        );
        assert_eq!(heap.block_size(BASE + 0x10), Some(32));
        assert_eq!(heap.committed_size(BASE + 0x10), Some(32));
        assert!(
            !heap.is_live(BASE + 0x1000),
            "source-read refusal published a ghost destination"
        );
        engine
            .memory
            .protect(BASE, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        assert_eq!(bytes(&engine, BASE + 0x10, 32), [0x26; 32]);
        assert_eq!(
            heap.allocate(&mut engine, 64, false).unwrap(),
            Some(BASE + 0x1000)
        );
        assert_eq!(
            heap.allocate(&mut engine, 16, false).unwrap(),
            Some(BASE + 0x1040)
        );
        assert!(heap.free(BASE + 0x10));
        assert_eq!(
            heap.allocate(&mut engine, 32, false).unwrap(),
            Some(BASE + 0x10)
        );
        println!(
            "source-read refusal: old=0x500010/32, destination untouched, future=0x501000,0x501040,0x500010"
        );
    }

    #[test]
    fn refused_tail_zero_after_successful_copy_retains_old_owner_and_destination_capacity() {
        let (mut engine, mut heap) = setup();
        assert_eq!(
            heap.allocate(&mut engine, 32, false).unwrap(),
            Some(BASE + 0x10)
        );
        assert_eq!(
            heap.allocate(&mut engine, 0xfb0, false).unwrap(),
            Some(BASE + 0x30)
        );
        engine.memory.write(BASE + 0x10, &[0x4b; 32]).unwrap();
        engine.memory.write(BASE + 0xfe0, &[0xe3; 128]).unwrap();
        engine
            .memory
            .protect(BASE + 0x1000, 0x1000, Permission::READ)
            .unwrap();

        expect_fault(
            heap.reallocate(&mut engine, BASE + 0x10, 128, true, false),
            BASE + 0x1000,
            96,
            AccessKind::Write,
        );
        assert_eq!(
            bytes(&engine, BASE + 0xfe0, 32),
            [0x4b; 32],
            "the destination copy must really have succeeded before tail-zero refusal"
        );
        assert_eq!(bytes(&engine, BASE + 0x1000, 96), [0xe3; 96]);
        assert_eq!(bytes(&engine, BASE + 0x10, 32), [0x4b; 32]);
        assert_eq!(heap.block_size(BASE + 0x10), Some(32));
        assert_eq!(heap.committed_size(BASE + 0x10), Some(32));
        assert!(
            !heap.is_live(BASE + 0xfe0),
            "late zero refusal published a ghost destination"
        );
        assert_eq!(
            heap.allocate(&mut engine, 128, false).unwrap(),
            Some(BASE + 0xfe0)
        );
        assert_eq!(
            heap.allocate(&mut engine, 16, false).unwrap(),
            Some(BASE + 0x1060)
        );
        assert!(heap.free(BASE + 0x10));
        assert_eq!(
            heap.allocate(&mut engine, 32, false).unwrap(),
            Some(BASE + 0x10)
        );
        println!(
            "late-zero refusal: copy=32 bytes, old=0x500010/32, future=0x500fe0,0x501060,0x500010; unowned copied prefix intentionally persists"
        );
    }

    #[test]
    fn refused_zero_reuse_preserves_both_sides_of_the_split_threshold() {
        // Literal geometry: 48-32=16 keeps all 48; 64-32=32 returns a 32-byte tail.
        for (free_size, expected_committed, next_address) in
            [(48, 48, BASE + 0x40), (64, 32, BASE + 0x30)]
        {
            let (mut engine, mut heap) = setup();
            assert_eq!(
                heap.allocate(&mut engine, free_size, false).unwrap(),
                Some(BASE + 0x10)
            );
            engine
                .memory
                .write(BASE + 0x10, &vec![0x7a; free_size as usize])
                .unwrap();
            assert!(heap.free(BASE + 0x10));
            engine
                .memory
                .protect(BASE, 0x1000, Permission::READ)
                .unwrap();
            expect_fault(
                heap.allocate(&mut engine, 32, true),
                BASE + 0x10,
                expected_committed as usize,
                AccessKind::Write,
            );
            assert_eq!(
                bytes(&engine, BASE + 0x10, free_size as usize),
                vec![0x7a; free_size as usize]
            );
            assert!(
                !heap.is_live(BASE + 0x10),
                "failed zero-reuse consumed the free block"
            );
            assert_eq!(
                heap.allocate(&mut engine, 32, false).unwrap(),
                Some(BASE + 0x10)
            );
            assert_eq!(heap.block_size(BASE + 0x10), Some(32));
            assert_eq!(heap.committed_size(BASE + 0x10), Some(expected_committed));
            assert_eq!(
                heap.allocate(&mut engine, 16, false).unwrap(),
                Some(next_address)
            );
            assert_eq!(
                heap.committed_size(next_address),
                Some(if free_size == 64 { 32 } else { 16 })
            );
            assert!(heap.free(BASE + 0x10));
            assert_eq!(
                heap.allocate(&mut engine, expected_committed, false)
                    .unwrap(),
                Some(BASE + 0x10)
            );
            println!(
                "threshold: free={free_size} refused; reused=0x500010 committed={expected_committed}; next={next_address:#x}; full committed extent reusable"
            );
        }
    }

    #[test]
    fn successful_move_preserves_requested_prefix_zeros_growth_and_recycles_old_extent() {
        let (mut engine, mut heap) = setup();
        assert_eq!(
            heap.allocate(&mut engine, 17, false).unwrap(),
            Some(BASE + 0x10)
        );
        assert_eq!(
            heap.allocate(&mut engine, 32, false).unwrap(),
            Some(BASE + 0x30)
        );
        engine.memory.write(BASE + 0x10, &[0x31; 17]).unwrap();
        engine.memory.write(BASE + 0x21, &[0xcc; 15]).unwrap();
        engine.memory.write(BASE + 0x30, &[0xd1; 32]).unwrap();
        engine.memory.write(BASE + 0x50, &[0xa9; 64]).unwrap();

        assert_eq!(
            heap.reallocate(&mut engine, BASE + 0x10, 49, true, false)
                .unwrap(),
            Some(BASE + 0x50)
        );
        assert_eq!(bytes(&engine, BASE + 0x50, 17), [0x31; 17]);
        assert_eq!(
            bytes(&engine, BASE + 0x61, 32),
            [0; 32],
            "zeroing starts at old request 17, not committed extent 32"
        );
        assert_eq!(bytes(&engine, BASE + 0x30, 32), [0xd1; 32]);
        assert_eq!(bytes(&engine, BASE + 0x10, 17), [0x31; 17]);
        assert_eq!(bytes(&engine, BASE + 0x21, 15), [0xcc; 15]);
        assert_eq!(heap.block_size(BASE + 0x50), Some(49));
        assert_eq!(heap.committed_size(BASE + 0x50), Some(64));
        assert!(!heap.is_live(BASE + 0x10));
        assert!(
            !heap.free(BASE + 0x10),
            "the moved old owner is already free, not double-freed"
        );
        assert_eq!(
            heap.allocate(&mut engine, 16, false).unwrap(),
            Some(BASE + 0x10)
        );
        assert_eq!(heap.committed_size(BASE + 0x10), Some(32));
        assert_eq!(
            heap.allocate(&mut engine, 16, false).unwrap(),
            Some(BASE + 0x90)
        );
        println!(
            "move success: new=0x500050 requested=49 committed=64; prefix17=0x31 growth32=zero guard32=0xd1; future=0x500010,0x500090"
        );
    }
}
