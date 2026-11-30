use super::*;
use crate::OwnedMemory;

#[test]
fn a_subpage_gap_is_not_the_mapped_tail_of_the_same_cow_page() {
    // A nested CoW can expose a ragged overlay. This is the same run
    // representation copy_page publishes after materializing fragments.
    let mut base = CowMemory::new(OwnedMemory::<16>::new());
    base.put_payload(MemoryRegion::new(8, 8, Permission::ALL), None);
    base.bloom_insert(0);
    let mut cow = CowMemory::new(base);
    cow.set_host_byte_limit(Some(0)).unwrap();
    let gap = cow.write(6, &[1, 2, 3, 4]);
    assert!(
        matches!(
            gap,
            Err(EmulatorError::UnmappedMemory {
                address: 6,
                size: 4,
                kind: AccessKind::Write
            })
        ),
        "{gap:?}"
    );
    let mapped = cow.write(9, &[1]);
    assert!(
        matches!(
            mapped,
            Err(EmulatorError::BudgetExhausted {
                resource: crate::BudgetResource::HostMemory,
                ..
            })
        ),
        "{mapped:?}"
    );
}

#[test]
fn quota_at_a_proven_gap_preserves_the_exact_guest_write_fault() {
    for seed in [false, true] {
        let mut base = OwnedMemory::<16>::new();
        base.map(0, 16, Permission::ALL).unwrap();
        base.write(14, &[7, 8]).unwrap();
        let mut cow = CowMemory::new(base);
        // One page fits, so only the absent tail would exhaust the quota.
        cow.set_host_byte_limit(Some(16)).unwrap();
        let result = if seed {
            cow.write_code(14, &[1, 2, 3, 4])
        } else {
            cow.write(14, &[1, 2, 3, 4])
        };
        assert!(
            matches!(
                result,
                Err(EmulatorError::UnmappedMemory {
                    address: 16,
                    size: 2,
                    kind: AccessKind::Write
                })
            ),
            "{result:?}"
        );
        let mut near = [0; 2];
        cow.read(14, &mut near).unwrap();
        assert_eq!(near, [7, 8]);
        assert_eq!(cow.overlay_regions().count(), 0);
        assert_eq!(cow.host_byte_usage(), Some(0));
    }
}

#[test]
fn quota_distinguishes_guest_holes_from_mapped_stores_in_both_guest_modes() {
    use crate::{BudgetResource, Engine, EngineMode, Register};
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut base = OwnedMemory::<64>::new();
        base.map(0x1000, 64, Permission::ALL).unwrap();
        base.write(0x1000, &[0x89, 0x07]).unwrap(); // mov [edi/rdi],eax
        base.map(0x3000, 64, Permission::ALL).unwrap();
        let mut e = Engine::new_memory(mode, CowMemory::new(base));
        e.set_host_byte_limit(Some(0)).unwrap();
        e.reg_write(Register::EAX, 0x1234);
        e.reg_write(Register::EDI, 0x2011);
        let result = e.emu_start(0x1000, 0x1002, 0, 1);
        assert!(
            matches!(
                result,
                Err(EmulatorError::UnmappedMemory {
                    address: 0x2011,
                    size: 4,
                    kind: AccessKind::Write
                })
            ),
            "{result:?}"
        );
        e.reg_write(Register::EDI, 0x3011);
        let result = e.emu_start(0x1000, 0x1002, 0, 1);
        assert!(
            matches!(
                result,
                Err(EmulatorError::BudgetExhausted {
                    resource: BudgetResource::HostMemory,
                    ..
                })
            ),
            "{result:?}"
        );
        assert_eq!(e.reg_read(Register::RIP), 0x1000);
        assert_eq!(e.memory.host_byte_usage(), Some(0));
        assert_eq!(e.memory.read_u32(0x3011).unwrap(), 0);
        e.set_host_byte_limit(Some(64)).unwrap();
        e.emu_start(0x1000, 0x1002, 0, 1).unwrap();
        assert_eq!(e.memory.read_u32(0x3011).unwrap(), 0x1234);
        assert_eq!(e.reg_read(Register::RIP), 0x1002);
    }
}
