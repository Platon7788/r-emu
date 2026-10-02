//! `VirtualCallIndex: Send + Sync` (VectRE sign-off of the P4 facade,
//! addition 7): built once per image or process and shared cheaply through
//! an `Arc` — into a salsa input, onto tokio's workers. A compile-time pin:
//! this test binary does not build if the index, or anything a query or an
//! answer carries, stops being `Send + Sync`; and the runtime version of the
//! same claim, an index built here and queried on four threads at once.

use std::sync::Arc;

use rdex::evidence::{ProofStep, Tier};
use rdex::virtual_calls::{
    ClassKey, PersistableClassKey, Receiver, SlotRef, VirtualCallAnswer, VirtualCallIndex,
    VirtualCallQuery,
};

fn assert_send_sync<T: Send + Sync + 'static>() {}

#[test]
fn the_index_and_what_it_answers_cross_threads() {
    assert_send_sync::<VirtualCallIndex>();
    assert_send_sync::<Arc<VirtualCallIndex>>();
    assert_send_sync::<VirtualCallQuery>();
    assert_send_sync::<VirtualCallAnswer>();
    assert_send_sync::<ClassKey>();
    assert_send_sync::<PersistableClassKey>();
    assert_send_sync::<Tier>();
    assert_send_sync::<ProofStep>();

    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/class_witness/bin/witness-x64-gr-o2.bin"),
    )
    .expect("the pinned witness");
    let image = rdex::pe_image::PeImage::load(&bytes).expect("loads");
    let types = rdex::rtti::recover_types(&image, None).expect("types");
    let index = Arc::new(VirtualCallIndex::build(&types));
    let query = VirtualCallQuery::new(
        Receiver::Class(ClassKey::RttiName(".?AUShape@cw@@".into())),
        SlotRef::Primary { index: 1 },
    );
    let here = index.resolve(&query);
    assert!(!here.candidates.is_empty());
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let index = Arc::clone(&index);
            let query = query.clone();
            std::thread::spawn(move || index.resolve(&query))
        })
        .collect();
    for thread in threads {
        assert_eq!(thread.join().expect("the query thread"), here);
    }
}
