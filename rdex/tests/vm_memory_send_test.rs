//! `VmMemory` is `Arc<dyn MemoryTrait + Send + Sync>` so an engine over a process
//! memory can live in a salsa input or run on a worker thread. These are
//! compile-time pins: the test binary does not build if a backing stops being
//! `Send + Sync` or the engine stops being `Send`.
//!
//! Why it matters: VectRE's core is salsa, whose inputs and results must be
//! `Send + Sync`, and its MCP server runs on tokio. With an `Rc` here the only
//! way to get a dump into that database was to copy every captured range into
//! a `Vec<u8>`; with an `Arc` the dump's memory, and an `Engine` over it, cross
//! into the database and onto a worker thread as they are.
use rdex::process_trait::VmMemory;
use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory};
use remu64::{Engine, EngineMode, Permission};

fn assert_send<T: Send>() {}
fn assert_sync<T: Sync>() {}

#[test]
fn a_vm_memory_and_an_engine_over_it_cross_threads() {
    assert_send::<VmMemory>();
    assert_sync::<VmMemory>();
    assert_send::<Engine<CowMemory<VmMemory>>>();
    // `Sync` holds too: the engine's own state is plain data, `CowMemory`'s
    // region hint is an `AtomicU64`, and the backing is `Sync` by the alias.
    assert_sync::<Engine<CowMemory<VmMemory>>>();

    // And the runtime version of the same claim, so the pin is not only a
    // type: an engine over a shared backing is built on this thread, handed to
    // another, and reads the backing's bytes there.
    let mut owned = OwnedMemory::new();
    owned
        .map(0x1000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    owned.write(0x1000, &[0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
    let backing: VmMemory = std::sync::Arc::new(owned);
    let engine = Engine::<CowMemory<VmMemory>>::new_memory(
        EngineMode::Mode64,
        CowMemory::new(std::sync::Arc::clone(&backing)),
    );
    let read_on_the_other_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4];
        engine.memory.read(0x1000, &mut buf).unwrap();
        buf
    })
    .join()
    .unwrap();
    assert_eq!(read_on_the_other_thread, [0xAA, 0xBB, 0xCC, 0xDD]);
    // The backing this thread kept is the same allocation the engine read
    // through, not a copy: two holders while the engine lived, one now.
    assert_eq!(
        std::sync::Arc::strong_count(&backing),
        1,
        "the engine's clone was dropped with it"
    );
}
