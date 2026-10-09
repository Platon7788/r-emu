//! `Census` is `Send + Sync` (task FACTS20): a census, its objects and the
//! index `object_at` searches can live in a salsa result or be shared by a
//! worker pool as they are. A compile-time pin: this test binary does not
//! build if a field of the census stops being `Send` or `Sync` (a `Cell`, an
//! `Rc`, a raw pointer). The pattern is `vm_memory_send_test.rs`'s.
use rdex::facts::{Census, CensusInput, DumpHeaps, ObjectExtent, Prepared, ReportedObject};
use remu64::memory::OwnedMemory;

const fn assert_send_sync<T: Send + Sync>() {}

// Evaluated by the compiler, whether or not the test runs.
const _: () = {
    assert_send_sync::<Census>();
    assert_send_sync::<ReportedObject>();
    assert_send_sync::<ObjectExtent>();
};

#[test]
fn a_census_crosses_threads_and_answers_on_each() {
    assert_send_sync::<Census>();

    // And the runtime form: one census, shared, asked on another thread.
    let heaps = DumpHeaps::default();
    let prepared = Prepared::default();
    let code = OwnedMemory::new();
    let census = std::sync::Arc::new(rdex::facts::census(&CensusInput::new(
        &[],
        &heaps,
        &prepared,
        &[],
        &code,
    )));
    let shared = std::sync::Arc::clone(&census);
    let answered = std::thread::spawn(move || {
        (
            shared.objects.len(),
            shared.object_at(0x1000).map(|o| o.start),
        )
    })
    .join()
    .unwrap();
    assert_eq!(answered, (0, None), "an empty census answers nothing");
    assert_eq!(std::sync::Arc::strong_count(&census), 1);
}
