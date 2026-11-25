use remu64::{
    CowMemory, Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _,
};
use std::sync::Arc;
type Store = CowMemory<Arc<OwnedMemory<64>>, 64>;
const A: u64 = 0x2000;
#[test]
fn coverage_matches_a_byte_model_across_subpage_and_word_boundaries() {
    let mut m = Store::new(Arc::new(OwnedMemory::new()));
    m.map(A, 4096, Permission::ALL).unwrap();
    m.begin_write_watch(A).unwrap();
    let mut known = [false; 4096];
    for (offset, len) in [
        (0, 1),
        (63, 2),
        (127, 3),
        (191, 130),
        (320, 1),
        (4094, 2),
        (0, 0),
        (8, 56),
    ] {
        m.write_zero_padded(A + offset as u64, &[], len).unwrap();
        known[offset..offset + len].fill(true);
        for (i, &expected) in known.iter().enumerate() {
            assert_eq!(m.has_witnessed_write(A + i as u64), expected, "{i}");
        }
    }
    assert!(!m.has_witnessed_write(A - 1) && !m.has_witnessed_write(A + 4096));
    let mut fork = m.clone();
    fork.write_code(A + 3, &[0]).unwrap();
    assert!(!m.has_witnessed_write(A + 3) && fork.has_witnessed_write(A + 3));
    fork.unmap(A + 64, 64).unwrap();
    fork.map(A + 64, 64, Permission::ALL).unwrap();
    assert!(
        !fork.has_witnessed_write(A + 64)
            && fork.has_witnessed_write(A + 63)
            && m.has_witnessed_write(A + 64)
    );
    m.reset_to_base();
    assert!(!m.has_witnessed_write(A));
    assert!(fork.has_witnessed_write(A));
    m.map(A, 64, Permission::ALL).unwrap();
    m.write_u8(A, 0).unwrap();
    assert!(m.has_witnessed_write(A));
    assert!(m.begin_write_watch(A + 1).is_err());
    assert!(m.has_witnessed_write(A));
}
#[test]
fn refused_stores_do_not_mark_bytes_and_raw_views_are_not_witnesses() {
    for budget in [None, Some(1024)] {
        let mut m = Store::new(Arc::new(OwnedMemory::new()));
        m.set_host_byte_limit(budget).unwrap();
        m.map(A, 64, Permission::ALL).unwrap();
        m.begin_write_watch(A).unwrap();
        assert!(m.write(A + 63, &[1, 2]).is_err());
        assert!(!m.has_witnessed_write(A + 63));
        assert_eq!(m.read_u8(A + 63).unwrap(), 0);
        // A borrowed raw region gives no information about which bytes were stored.
        m.find_region_mut(A).unwrap().data[0] = 7;
        assert!(!m.has_witnessed_write(A));
        let result = m.write_code(A + 63, &[3, 4]);
        assert!(result.is_err());
        // The unmetered patch API may commit a prefix; provenance follows
        // actual bytes. The metered patch is atomic.
        assert_eq!(
            m.has_witnessed_write(A + 63),
            m.read_u8(A + 63).unwrap() == 3
        );
    }
}
#[test]
fn cpu_undo_restores_the_write_witness_alongside_the_bytes() {
    let mut base = OwnedMemory::<64>::new();
    let ip = 0x1000;
    base.map(ip, 64, Permission::ALL).unwrap();
    base.write(ip, &[0xc8, 0, 0, 1]).unwrap();
    base.map(A, 3 * 64, Permission::ALL).unwrap();
    let mut m = Store::new(Arc::new(base));
    m.begin_write_watch(A).unwrap();
    let mut e = Engine::new_memory(EngineMode::Mode64, m);
    e.set_host_byte_limit(Some(64)).unwrap();
    e.reg_write(Register::RSP, A + 72);
    e.reg_write(Register::RBP, 85);
    assert!(e.emu_start(ip, ip + 4, 0, 1).is_err());
    for i in 56..72 {
        assert!(!e.memory.has_witnessed_write(A + i));
    }
    e.set_host_byte_limit(Some(128)).unwrap();
    e.emu_start(ip, ip + 4, 0, 1).unwrap();
    for i in 56..72 {
        assert!(e.memory.has_witnessed_write(A + i));
    }
}
