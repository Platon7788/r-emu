use remu64::{
    BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Result,
    memory::MemoryTrait,
};
use std::{rc::Rc, sync::Arc};
const P: usize = 64;
const A: u64 = 0x1000;
type Mem = OwnedMemory<64>;
fn refused<T: std::fmt::Debug>(r: Result<T>, limit: usize, spent: usize) {
    assert!(
        matches!(r,Err(EmulatorError::BudgetExhausted{resource:BudgetResource::HostMemory,limit:l,spent:s}) if l==limit as u64 && s==spent as u64),
        "{r:?}"
    );
}
fn actual(m: &Mem) -> u64 {
    m.regions().map(|r| r.data.capacity() as u64).sum()
}
fn state(m: &Mem) -> Vec<(u64, usize, u32, Vec<u8>)> {
    m.regions()
        .map(|r| {
            (
                r.address,
                r.data.capacity(),
                r.permissions.bits(),
                r.data.clone(),
            )
        })
        .collect()
}
fn usage(m: &Mem, n: usize) {
    assert_eq!(m.host_byte_usage(), Some(n as u64));
    assert_eq!(actual(m), n as u64);
}
#[test]
fn quota_precedes_mapping_and_rejected_reconfiguration_preserves_the_old_limit() {
    let mut e = Engine::new_memory(EngineMode::Mode64, Mem::new());
    e.set_host_byte_limit(Some(0)).unwrap();
    refused(e.memory.map(A, P, Permission::ALL), 0, 0);
    assert!(e.memory.find_region(A).is_none());
    e.set_host_byte_limit(Some(128)).unwrap();
    e.memory.map(A, 2 * P, Permission::ALL).unwrap();
    usage(&e.memory, 2 * P);
    refused(e.set_host_byte_limit(Some(127)), 127, 128);
    assert_eq!(e.memory.host_byte_limit(), Some(128));
    let before = state(&e.memory);
    refused(e.memory.map(A + 128, P, Permission::ALL), 128, 128);
    assert_eq!(state(&e.memory), before);
    assert!(matches!(
        e.memory.map(A, P, Permission::ALL),
        Err(EmulatorError::InvalidArgument(_))
    ));
    e.memory.unmap(A, 128).unwrap();
    usage(&e.memory, 0);
    e.memory.map(A + 128, P, Permission::READ).unwrap();
    usage(&e.memory, P);
}
#[test]
fn partial_protect_accounts_for_all_split_buffers_and_preserves_bytes() {
    let mut m = Mem::new();
    m.map(A, 3 * P, Permission::ALL).unwrap();
    let bytes: Vec<_> = (0..3 * P).map(|x| x as u8).collect();
    m.write(A, &bytes).unwrap();
    m.set_host_byte_limit(Some(319)).unwrap();
    let before = state(&m);
    refused(m.protect(A + 64, P, Permission::READ), 319, 192);
    assert_eq!(state(&m), before);
    m.set_host_byte_limit(Some(320)).unwrap();
    m.protect(A + 64, P, Permission::READ).unwrap();
    usage(&m, 320);
    let mut got = vec![0; 3 * P];
    m.read(A, &mut got).unwrap();
    assert_eq!(got, bytes);
    assert_eq!(
        m.permissions(A + 64).unwrap().bits(),
        Permission::READ.bits()
    );
    assert_eq!(
        m.permissions(A + 128).unwrap().bits(),
        Permission::ALL.bits()
    );
    let before = state(&m);
    m.protect(A + 64, P, Permission::READ).unwrap();
    assert_eq!(state(&m), before);
}
#[test]
fn a_late_region_refusal_changes_no_earlier_permissions_or_capacities() {
    let mut m = Mem::new();
    for a in [A, A + 128] {
        m.map(a, 2 * P, Permission::ALL).unwrap();
        m.write(a, &[22; 128]).unwrap();
    }
    m.set_host_byte_limit(Some(320)).unwrap();
    let before = state(&m);
    refused(m.protect(A + 64, 128, Permission::READ), 320, 256);
    assert_eq!(state(&m), before);
    usage(&m, 256);
}
#[test]
fn partial_unmap_distinguishes_retained_capacity_from_guest_extent() {
    let mut m = Mem::new();
    m.map(A, 3 * P, Permission::ALL).unwrap();
    m.write(A + 64, &[42; 64]).unwrap();
    m.unmap(A + 128, P).unwrap();
    assert_eq!(m.regions().next().unwrap().data.len(), 128);
    usage(&m, 192);
    refused(m.set_host_byte_limit(Some(128)), 128, 192);
    assert_eq!(m.host_byte_limit(), None);
    m.set_host_byte_limit(Some(192)).unwrap();
    m.unmap(A, 64).unwrap();
    usage(&m, 192);
    assert_eq!(m.read_u8(A + 64).unwrap(), 42);
    m.unmap(A + 64, 64).unwrap();
    usage(&m, 0);
    m.map(A, 3 * P, Permission::ALL).unwrap();
    m.set_host_byte_limit(Some(320)).unwrap();
    m.unmap(A + 64, P).unwrap();
    usage(&m, 128);
    assert!(m.find_region(A + 64).is_none());
}
#[test]
fn shared_wrappers_report_the_inner_limit_but_do_not_mutate_an_alias() {
    let mut m = Mem::new();
    m.set_host_byte_limit(Some(64)).unwrap();
    let mut b: Box<dyn MemoryTrait<64>> = Box::new(m);
    b.map(A, P, Permission::ALL).unwrap();
    refused(b.map(A + 64, P, Permission::ALL), 64, 64);
    let mut shared: Arc<dyn MemoryTrait<64> + Send + Sync> = Arc::new(Mem::new());
    shared.set_host_byte_limit(Some(0)).unwrap();
    let alias = Arc::clone(&shared);
    assert!(shared.set_host_byte_limit(None).is_err());
    assert_eq!(alias.host_byte_limit(), Some(0));
    drop(alias);
    shared.set_host_byte_limit(None).unwrap();
    let mut rc = Rc::new(Mem::new());
    let weak = Rc::downgrade(&rc);
    assert!(rc.set_host_byte_limit(Some(0)).is_err());
    drop(weak);
    rc.set_host_byte_limit(Some(0)).unwrap();
}
#[test]
fn an_already_shared_unmetered_overlay_reports_local_capacity_but_refuses_adoption() {
    let mut base = Mem::new();
    base.map(A, P, Permission::ALL).unwrap();
    let mut cow = CowMemory::new(Arc::new(base));
    assert_eq!(cow.host_byte_usage(), Some(0));
    cow.map(A + 64, 2 * P, Permission::ALL).unwrap();
    let sibling = cow.clone();
    let addr = |m: &CowMemory<Arc<Mem>, 64>| m.overlay_regions().next().unwrap().data.as_ptr();
    assert_eq!(addr(&cow), addr(&sibling));
    assert_eq!(cow.host_byte_usage(), Some(128));
    assert!(matches!(
        cow.set_host_byte_limit(Some(128)),
        Err(EmulatorError::InvalidArgument(_))
    ));
    assert_eq!(addr(&cow), addr(&sibling));
    let _borrow = cow.find_region_mut(A + 64).unwrap();
    assert_ne!(addr(&cow), addr(&sibling));
    assert_eq!(cow.host_byte_usage(), Some(128));
    assert_eq!(sibling.host_byte_usage(), Some(128));
    cow.reset_to_base();
    assert_eq!(cow.host_byte_usage(), Some(0));
    assert_eq!(sibling.host_byte_usage(), Some(128));
}

/// Compare guest-visible bytes and permissions to an unmetered backing. Region
/// partitioning and retained capacities may legitimately differ between them.
#[test]
fn mixed_operations_match_the_unlimited_backing_after_each_admission() {
    let (mut metered, mut reference) = (Mem::new(), Mem::new());
    let mut seed = 0x7687c1a9u32;
    let mut counts = [0; 3]; // admitted, quota refused, ordinary error
    for step in 0..800 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let addr = A + u64::from((seed >> 12) % 8) * P as u64;
        let size = (1 + (seed >> 6) as usize % 3) * P;
        let limit = actual(&metered) + u64::from((seed >> 19) % 4) * 64;
        metered.set_host_byte_limit(Some(limit)).unwrap();
        let before = state(&metered);
        let apply = |m: &mut Mem| match seed >> 30 {
            0 => m.map(addr, size, Permission::ALL),
            1 => m.unmap(addr, size),
            2 => m.protect(
                addr,
                size,
                if seed & 1 == 0 {
                    Permission::READ
                } else {
                    Permission::ALL
                },
            ),
            _ => m.write_u8(addr + 17, step as u8),
        };
        match apply(&mut metered) {
            Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::HostMemory,
                spent,
                limit: l,
            }) => {
                assert_eq!(state(&metered), before);
                assert_eq!((spent, l), (actual(&metered), limit));
                counts[1] += 1;
            }
            result => {
                let expected = apply(&mut reference);
                assert_eq!(
                    result.as_ref().err().map(std::mem::discriminant),
                    expected.as_ref().err().map(std::mem::discriminant),
                    "step {step}"
                );
                counts[if result.is_ok() { 0 } else { 2 }] += 1;
            }
        }
        assert_eq!(metered.host_byte_usage(), Some(actual(&metered)));
        assert!(actual(&metered) <= limit);
        for a in A..A + 10 * P as u64 {
            let value = |m: &Mem| {
                m.find_region(a)
                    .map(|r| (r.permissions.bits(), r.data[(a - r.address) as usize]))
            };
            assert_eq!(
                value(&metered),
                value(&reference),
                "step {step}, address {a:#x}"
            );
        }
    }
    assert!(counts.into_iter().all(|n| n > 0));
}
