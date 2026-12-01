//! A failed range edit must not acquire guest payload on the untouched prefix.
use remu64::{
    AccessKind, CowMemory, EmulatorError, OwnedMemory, Permission, memory::MemoryTrait as _,
};
use std::sync::Arc;

#[test]
fn refused_protect_preserves_an_unrelated_overlay_and_the_payload_gauge() {
    const PS: u64 = 64;
    let mut backing = OwnedMemory::<PS>::new();
    backing.map(0, 3 * PS as usize, Permission::ALL).unwrap();
    backing.write(0, &[17]).unwrap();
    backing.write(PS, &[34]).unwrap();
    backing
        .protect(2 * PS, PS as usize, Permission::NONE)
        .unwrap();
    let backing = Arc::new(backing);
    for metered in [true, false] {
        let mut cow = CowMemory::new(Arc::clone(&backing));
        if metered {
            cow.set_host_byte_limit(Some(32 * PS)).unwrap();
        }
        cow.write(0, &[85]).unwrap();
        let sibling = cow.clone();
        let before = cow.host_byte_usage().unwrap();
        let err = cow
            .protect(PS, 2 * PS as usize, Permission::READ)
            .unwrap_err();
        assert!(
            matches!(err,EmulatorError::PermissionDenied{address,kind:AccessKind::Read,..} if address==2*PS),
            "{err:?}"
        );
        assert_eq!(cow.permissions(PS).unwrap().bits(), Permission::ALL.bits());
        assert_eq!(cow.read_u8(0).unwrap(), 85);
        assert_eq!(sibling.read_u8(PS).unwrap(), 34);
        assert_eq!(
            cow.host_byte_usage().unwrap(),
            before,
            "failed protect retained a copied prefix (metered={metered})"
        );

        // A later successful edit must protect both the pre-existing overlay
        // and the newly captured page without touching the sibling or base.
        cow.protect(0, 2 * PS as usize, Permission::READ).unwrap();
        for at in [0, PS] {
            assert_eq!(cow.permissions(at).unwrap().bits(), Permission::READ.bits());
            assert_eq!(
                sibling.permissions(at).unwrap().bits(),
                Permission::ALL.bits()
            );
        }
        assert_eq!(cow.read_u8(0).unwrap(), 85);
        assert_eq!(cow.read_u8(PS).unwrap(), 34);
    }

    // With no prior overlay a rejected edit must not consume the capacity a
    // consumer is about to set, even when the requested ceiling is zero.
    let mut empty = CowMemory::new(backing);
    empty
        .protect(PS, 2 * PS as usize, Permission::READ)
        .unwrap_err();
    empty.set_host_byte_limit(Some(0)).unwrap();
}
