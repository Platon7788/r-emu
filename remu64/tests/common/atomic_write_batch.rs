use remu64::memory::MemoryTrait as _;
use remu64::{BudgetResource, CowMemory, EmulatorError, OwnedMemory, Permission};
use std::sync::Arc;

const PAGE: u64 = 4096;
const START: u64 = 0x8000;
const SEAM: u64 = START + PAGE;
const AT: u64 = SEAM - 4;
const BEFORE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const AFTER: [u8; 8] = [11, 12, 13, 14, 15, 16, 17, 18];
const RW: Permission = Permission::READ.union(Permission::WRITE);
type Store = CowMemory<Arc<OwnedMemory<PAGE>>, PAGE>;

fn base(upper: Permission) -> OwnedMemory<PAGE> {
    let mut base = OwnedMemory::<PAGE>::new();
    base.map(START, PAGE as usize, RW).unwrap();
    base.map(SEAM, PAGE as usize, upper).unwrap();
    base.write_code(AT, &BEFORE).unwrap();
    base
}

fn fixture(upper: Permission) -> Store {
    let mut m = Store::new(Arc::new(base(upper)));
    m.set_host_byte_limit(Some(PAGE)).unwrap();
    m.write(AT, &BEFORE[..4]).unwrap(); // materialize only the lower page
    m.begin_write_watch(START).unwrap();
    m
}

fn bytes(m: &Store) -> [u8; 8] {
    let mut actual = [0; 8];
    m.read(AT, &mut actual).unwrap();
    actual
}

fn lower_payload(m: &Store) -> *const u8 {
    m.find_region(AT).unwrap().data.as_ptr()
}

fn assert_no_write(m: &Store) {
    assert_eq!(bytes(m), BEFORE);
    assert_eq!(m.host_byte_usage(), Some(PAGE));
    assert!(!(AT..SEAM).any(|p| m.has_witnessed_write(p)));
}

#[test]
fn atomic_store_recovers_private_prefix_and_watches_then_fits_exact_quota() {
    let mut m = fixture(RW);
    let lower = lower_payload(&m);
    // Keep an unrelated existing mark, to distinguish rollback from clearing
    // the whole write-watch window.
    m.write_u8(START + 7, 0).unwrap();
    assert!(matches!(
        m.write_atomic(AT, &AFTER),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::HostMemory,
            limit: PAGE,
            spent: PAGE,
        })
    ));
    assert_no_write(&m);
    assert!(m.has_witnessed_write(START + 7));
    assert_eq!(lower_payload(&m), lower);

    m.set_host_byte_limit(Some(2 * PAGE)).unwrap();
    m.write_atomic(AT, &AFTER).unwrap();
    assert_eq!(bytes(&m), AFTER);
    assert_eq!(m.host_byte_usage(), Some(2 * PAGE));
    assert_eq!(lower_payload(&m), lower);
    assert!((AT..SEAM).all(|p| m.has_witnessed_write(p)));
}

#[test]
fn atomic_store_restores_shared_prefix_and_releases_the_copy_charge() {
    let mut m = fixture(RW);
    m.set_host_byte_limit(Some(2 * PAGE)).unwrap();
    let sibling = m.clone();
    let lower = lower_payload(&sibling);
    let limit = 2 * PAGE;
    assert!(
        matches!(m.write_atomic(AT, &AFTER), Err(EmulatorError::BudgetExhausted {
        resource: BudgetResource::HostMemory, limit: l, spent: s,
    }) if (l, s) == (limit, limit))
    );
    assert_no_write(&m);
    assert_no_write(&sibling);
    assert_eq!(lower_payload(&m), lower);
    assert_eq!(lower_payload(&sibling), lower);

    drop(sibling);
    m.write_atomic(AT, &AFTER).unwrap();
    assert_eq!(bytes(&m), AFTER);
    assert_eq!(m.host_byte_usage(), Some(limit));
}

#[test]
fn atomic_store_discards_newly_materialized_prefix_on_quota_refusal() {
    let mut m = Store::new(Arc::new(base(RW)));
    m.set_host_byte_limit(Some(PAGE)).unwrap();
    m.begin_write_watch(START).unwrap();
    assert!(matches!(
        m.write_atomic(AT, &AFTER),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::HostMemory,
            limit: PAGE,
            spent: PAGE,
        })
    ));
    assert_eq!(m.host_byte_usage(), Some(0));
    assert_eq!(bytes(&m), BEFORE);
    // `find_region` deliberately sees only the overlay; read falls back to
    // the base once the newly materialized lower page has been removed.
    assert!(m.find_region(AT).is_none());
    assert_eq!(m.overlay_regions().count(), 0);
    assert!(!(AT..SEAM).any(|p| m.has_witnessed_write(p)));

    m.write_atomic(SEAM, &AFTER[4..]).unwrap();
    assert_eq!(m.host_byte_usage(), Some(PAGE));
    assert!(m.find_region(SEAM).is_some());
    assert!(m.find_region(AT).is_none());
}

#[test]
fn atomic_store_preserves_the_later_permission_fault_and_private_prefix() {
    let mut m = fixture(Permission::READ);
    m.set_host_byte_limit(Some(2 * PAGE)).unwrap();
    let lower = lower_payload(&m);
    assert!(matches!(
        m.write_atomic(AT, &AFTER),
        Err(EmulatorError::PermissionDenied {
            address: SEAM,
            size: 4,
            ..
        })
    ));
    assert_no_write(&m);
    assert_eq!(lower_payload(&m), lower);
}
