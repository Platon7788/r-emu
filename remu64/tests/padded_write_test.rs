//! Small public consumer cases; each guest page is only 64 bytes.
use remu64::{
    BudgetResource, CowMemory, EmulatorError, OwnedMemory, Permission, memory::MemoryTrait,
};
use std::sync::Arc;
type M = CowMemory<Arc<OwnedMemory<64>>, 64>;
fn memory(metered: bool) -> M {
    let mut m = M::new(Arc::new(OwnedMemory::new()));
    if metered {
        m.set_host_byte_limit(Some(1024)).unwrap();
    }
    for addr in [64, 128] {
        m.map(addr, 64, Permission::ALL).unwrap();
        m.write(addr, &[0xa7; 64]).unwrap();
    }
    m
}
fn bytes(m: &M) -> [u8; 128] {
    let mut b = [0; 128];
    m.read(64, &mut b).unwrap();
    b
}
#[test]
fn data_and_zero_tail_cross_regions_without_touching_neighbors() {
    for metered in [false, true] {
        for (at, data, zeros) in [
            (123, &[1, 2, 3][..], 7),
            (126, &[1, 2, 3][..], 3),
            (128, &[][..], 64),
            (64, &[][..], 0),
            (128, &[8][..], 0),
        ] {
            let mut m = memory(metered);
            let mut exp = bytes(&m);
            let i = at as usize - 64;
            exp[i..i + data.len()].copy_from_slice(data);
            exp[i + data.len()..i + data.len() + zeros].fill(0);
            m.write_zero_padded(at, data, zeros).unwrap();
            assert_eq!(bytes(&m), exp);
        }
    }
}
#[test]
fn refusing_the_tail_preserves_the_prefix() {
    for metered in [false, true] {
        let mut m = memory(metered);
        m.protect(128, 64, Permission::READ).unwrap();
        let before = bytes(&m);
        assert!(matches!(
            m.write_zero_padded(124, &[2, 3], 6),
            Err(EmulatorError::PermissionDenied { address: 128, .. })
        ));
        assert_eq!(bytes(&m), before);
    }
}
#[test]
fn a_denied_fork_copy_leaks_no_bytes_or_budget() {
    let mut m = memory(true);
    m.set_host_byte_limit(Some(192)).unwrap();
    let mut child = m.clone();
    let before = bytes(&m);
    assert!(matches!(
        child.write_zero_padded(124, &[2], 7),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::HostMemory,
            ..
        })
    ));
    assert_eq!(bytes(&m), before);
    assert_eq!(bytes(&child), before);
    assert_eq!(m.host_byte_usage(), Some(128));
}
