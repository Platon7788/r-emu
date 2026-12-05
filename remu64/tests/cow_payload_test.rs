#[path = "cow_payload/gap_client.rs"]
mod gap_client;
#[path = "cow_payload/protect_range.rs"]
mod protect_range;

use remu64::{
    BudgetResource, CowMemory, EmulatorError, OwnedMemory, Permission, Result, memory::MemoryTrait,
};
use std::sync::{Arc, Barrier};
const P: usize = 64;
type M = OwnedMemory<64>;
type C = CowMemory<Arc<M>, 64>;
fn empty() -> C {
    CowMemory::new(Arc::new(M::new()))
}
fn refusal(v: Result<()>, limit: u64) {
    assert!(
        matches!(v,Err(EmulatorError::BudgetExhausted{resource:BudgetResource::HostMemory,limit:l,..}) if l==limit),
        "{v:?}"
    );
}
fn ptr(c: &C) -> *const u8 {
    c.overlay_regions().next().unwrap().data.as_ptr()
}
#[test]
fn forks_charge_one_buffer_until_a_write_detaches_it() {
    let mut a = empty();
    a.set_host_byte_limit(Some(128)).unwrap();
    a.map(0, P, Permission::ALL).unwrap();
    let mut b = a.clone();
    assert_eq!(ptr(&a), ptr(&b));
    assert_eq!(b.host_byte_usage(), Some(64));
    assert!(b.find_region_mut(0).is_none());
    assert_eq!(ptr(&a), ptr(&b));
    assert!(b.set_host_byte_limit(None).is_err());
    b.write_u8(0, 9).unwrap();
    assert_ne!(ptr(&a), ptr(&b));
    assert_eq!(a.host_byte_usage(), Some(128));
    assert_eq!(a.read_u8(0).unwrap(), 0);
    b.write_u8(1, 7).unwrap();
    assert_eq!(b.host_byte_usage(), Some(128));
    refusal(a.map(128, P, Permission::ALL), 128);
    a.reset_to_base();
    assert_eq!(a.host_byte_usage(), Some(64));
    drop(b);
    assert_eq!(a.host_byte_usage(), Some(0));
    a.set_host_byte_limit(None).unwrap();
    assert_eq!(a.host_byte_limit(), None);
}
#[test]
fn an_unmetered_shared_payload_cannot_be_retroactively_adopted() {
    let mut a = empty();
    a.map(0, 2 * P, Permission::READ).unwrap();
    let b = a.clone();
    assert!(a.set_host_byte_limit(Some(256)).is_err());
    drop(b);
    refusal(a.set_host_byte_limit(Some(127)), 127);
    a.set_host_byte_limit(Some(128)).unwrap();
    assert_eq!(a.host_byte_usage(), Some(128));
    a.unmap(0, 2 * P).unwrap();
    assert_eq!(a.host_byte_usage(), Some(0));
}
#[test]
fn late_page_refusal_restores_the_overlay_for_each_writer_and_protect() {
    let mut m = M::new();
    m.map(0, 2 * P, Permission::ALL).unwrap();
    let mut a = CowMemory::new(Arc::new(m));
    a.set_host_byte_limit(Some(127)).unwrap();
    refusal(a.write(63, &[8, 9]), 127);
    refusal(a.write_code(63, &[3, 4]), 127);
    refusal(a.protect(0, 2 * P, Permission::READ), 127);
    assert_eq!(a.host_byte_usage(), Some(0));
    assert_eq!(a.overlay_regions().count(), 0);
    assert_eq!(a.read_u8(63).unwrap(), 0);
    assert!(a.permissions(0).unwrap().contains(Permission::WRITE));
    a.set_host_byte_limit(Some(128)).unwrap();
    a.write(63, &[8, 9]).unwrap();
    assert_eq!(a.host_byte_usage(), Some(128));
    assert_eq!(a.read_u8(64).unwrap(), 9);
}
#[test]
fn carve_and_fork_release_only_bytes_no_longer_retained() {
    let mut a = empty();
    a.map(0, 3 * P, Permission::ALL).unwrap();
    a.set_host_byte_limit(Some(320)).unwrap();
    let b = a.clone();
    a.write_code(0, &[]).unwrap();
    refusal(a.protect(64, P, Permission::READ), 320);
    assert_eq!(ptr(&a), ptr(&b));
    assert_eq!(a.host_byte_usage(), Some(192));
    a.unmap(64, P).unwrap();
    assert_eq!(a.host_byte_usage(), Some(320));
    assert_eq!(b.overlay_regions().count(), 1);
    drop(b);
    assert_eq!(a.host_byte_usage(), Some(128));
    assert!(a.find_region(64).is_none());
    a.protect(0, P, Permission::READ).unwrap();
    assert_eq!(a.host_byte_usage(), Some(128));
    assert!(a.write_u8(0, 9).is_err());
    a.write_code(0, &[5]).unwrap();
    assert_eq!(a.read_u8(0).unwrap(), 5);
}
#[test]
fn concurrent_siblings_cannot_both_take_the_last_payload() {
    let mut a = empty();
    a.set_host_byte_limit(Some(64)).unwrap();
    let sync = Arc::new(Barrier::new(3));
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let sync = sync.clone();
                let mut f = a.clone();
                s.spawn(move || {
                    sync.wait();
                    let result = f.map(0, P, Permission::ALL);
                    sync.wait();
                    sync.wait();
                    result
                })
            })
            .collect();
        sync.wait();
        sync.wait();
        assert_eq!(a.host_byte_usage(), Some(64));
        sync.wait();
        let mut results = handles
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|v| v.is_ok()).count(), 1);
        refusal(
            results.swap_remove(results.iter().position(Result::is_err).unwrap()),
            64,
        );
    });
    assert_eq!(a.host_byte_usage(), Some(0));
}

#[test]
fn a_full_family_can_edit_wholly_private_regions_without_copying() {
    let mut a = empty();
    a.set_host_byte_limit(Some(128)).unwrap();
    for at in [0, 64] {
        a.map(at, P, Permission::ALL).unwrap();
    }
    a.write(63, &[1, 2]).unwrap();
    a.protect(0, 2 * P, Permission::READ).unwrap();
    assert!(a.write(63, &[9, 9]).is_err());
    a.write_code(63, &[3, 4]).unwrap();
    assert_eq!((a.read_u8(63).unwrap(), a.read_u8(64).unwrap()), (3, 4));
    assert_eq!(a.host_byte_usage(), Some(128));
}
struct Source {
    calls: std::sync::atomic::AtomicUsize,
    panic_at: Option<u64>,
}
impl MemoryTrait<64> for Source {
    fn permissions(&self, at: u64) -> Result<Permission> {
        if (self.panic_at == Some(64) && at < 64) || at % 64 >= 32 {
            return Err(EmulatorError::UnmappedMemory {
                address: at,
                size: 1,
                kind: remu64::AccessKind::Read,
            });
        }
        Ok(if at % 64 < 16 {
            Permission::ALL
        } else {
            Permission::READ
        })
    }
    fn find_region(&self, _: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
        None
    }
    fn find_region_mut(&mut self, _: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        None
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        unreachable!()
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        unreachable!()
    }
    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        unreachable!()
    }
    fn materialize_run(&self, at: u64, dst: &mut [u8]) -> Result<remu64::memory::MaterializedRun> {
        use remu64::memory::MaterializedRun as R;
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_ne!(Some(at), self.panic_at, "authored source panic");
        let n = dst.len().min(16 - (at % 16) as usize);
        let len = std::num::NonZeroUsize::new(n).unwrap();
        if (self.panic_at == Some(64) && at < 64) || at % 64 >= 32 {
            return Ok(R::Unmapped { len });
        }
        dst[..n].fill(42);
        Ok(R::Mapped {
            len,
            permissions: if at % 64 < 16 {
                Permission::ALL
            } else {
                Permission::READ
            },
        })
    }
}
#[test]
fn fragmented_pages_charge_scratch_and_all_live_copies_before_publish() {
    let base = Arc::new(Source {
        calls: 0.into(),
        panic_at: None,
    });
    let mut c = CowMemory::new(base.clone());
    c.set_host_byte_limit(Some(63)).unwrap();
    refusal(c.write(0, &[1]), 63);
    assert_eq!(base.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    c.set_host_byte_limit(Some(95)).unwrap();
    refusal(c.write(0, &[1]), 95);
    assert_eq!(c.host_byte_usage(), Some(0));
    assert_eq!(c.overlay_regions().count(), 0);
    c.set_host_byte_limit(Some(96)).unwrap();
    c.write(0, &[1]).unwrap();
    assert_eq!(c.host_byte_usage(), Some(32));
    assert_eq!(c.overlay_regions().count(), 2);
    assert_eq!(c.read_u8(16).unwrap(), 42);
    assert!(c.write_u8(16, 3).is_err());
}
#[test]
fn unwinding_from_a_base_callback_restores_tickets_and_old_bytes() {
    let mut a = CowMemory::new(Arc::new(Source {
        calls: 0.into(),
        panic_at: Some(64),
    }));
    a.set_host_byte_limit(Some(192)).unwrap();
    a.map(0, P, Permission::ALL).unwrap();
    a.write_u8(63, 7).unwrap();
    let stopped =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| a.write_code(63, &[1, 2])));
    assert!(stopped.is_err());
    assert_eq!(a.host_byte_usage(), Some(64));
    assert_eq!(a.read_u8(63).unwrap(), 7);
    assert_eq!(a.overlay_regions().count(), 1);
}

/// A failed multi-store instruction is not an instruction-level checkpoint.
/// A downstream client can discard the failed CPU *and* COW overlay. Hooks
/// with external side effects are outside this recovery test.
#[test]
fn discard_a_failed_worker_then_retry_from_the_intact_engine_checkpoint() {
    use remu64::{Engine, EngineMode, Register};
    let mut b = M::new();
    b.map(0x1000, P, Permission::ALL).unwrap();
    b.write(0x1000, &[0xc8, 0, 0, 1]).unwrap();
    b.map(0x2000, 2 * P, Permission::ALL).unwrap();
    let base: Arc<dyn MemoryTrait<64> + Send + Sync> = Arc::new(b);
    let mut saved = Engine::new_memory(EngineMode::Mode64, CowMemory::new(base));
    saved.reg_write(Register::RIP, 0x1000);
    saved.reg_write(Register::RSP, 0x2048);
    saved.reg_write(Register::RBP, 0x55);
    saved.set_host_byte_limit(Some(64)).unwrap();
    let mut worker = saved.clone();
    assert!(matches!(
        worker.emu_start(0x1000, 0x1004, 0, 1),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::HostMemory,
            ..
        })
    ));
    drop(worker);
    assert_eq!(saved.memory.host_byte_usage(), Some(0));
    assert_eq!(saved.reg_read(Register::RIP), 0x1000);
    assert_eq!(saved.reg_read(Register::RSP), 0x2048);
    assert_eq!(saved.memory.read_u64(0x2040).unwrap(), 0);
    saved.set_host_byte_limit(Some(128)).unwrap();
    saved.emu_start(0x1000, 0x1004, 0, 1).unwrap();
    assert_eq!(saved.reg_read(Register::RIP), 0x1004);
    assert_eq!(saved.reg_read(Register::RSP), 0x2038);
    assert_eq!(saved.memory.read_u64(0x2040).unwrap(), 0x55);
    assert_eq!(saved.memory.read_u64(0x2038).unwrap(), 0x2040);
}

/// Detaching one page buys private access only to that page. A distant page
/// still belongs to both snapshots, even though the first write succeeded.
#[test]
fn detaching_one_page_does_not_buy_mutable_access_to_another() {
    let mut parent = empty();
    let pages = 256;
    let size = P as u64;
    let limit = (pages + 1) * size;
    let far = (pages - 1) * size;
    parent.set_host_byte_limit(Some(limit)).unwrap();
    for i in 0..pages {
        parent
            .map(i * size, P, Permission::READ | Permission::WRITE)
            .unwrap();
    }

    let mut child = parent.clone();
    child.write_u8(0, 11).unwrap();
    assert_eq!(parent.host_byte_usage(), Some(limit));
    assert!(child.find_region_mut(far).is_none());
    refusal(child.write_u8(far, 22), limit);
    // A write to the already-private page is still legal at the same limit.
    child.write_u8(1, 33).unwrap();
    assert_eq!(child.host_byte_usage(), Some(limit));
    assert_eq!(child.read_u8(0).unwrap(), 11);
    assert_eq!(child.read_u8(1).unwrap(), 33);
    assert_eq!(child.read_u8(far).unwrap(), 0);
    assert_eq!(parent.read_u8(0).unwrap(), 0);
    assert_eq!(parent.read_u8(1).unwrap(), 0);
    assert_eq!(parent.read_u8(far).unwrap(), 0);

    drop(child);
    assert_eq!(parent.host_byte_usage(), Some(pages * size));
    assert!(parent.find_region_mut(far).is_some());
    parent.write_u8(far, 22).unwrap();
    assert_eq!(parent.read_u8(far).unwrap(), 22);
    assert_eq!(parent.host_byte_usage(), Some(pages * size));
}

/// When a scalar write fault was *declined*, retry this known non-committing
/// store using its decoded address, not the engine's post-decode RIP.
/// The same public fixture ships in the standalone SDK's cow_payload target.
#[test]
fn an_external_client_can_retry_a_declined_scalar_store() {
    use remu64::{AccessKind, Engine, EngineMode, FaultOutcome, HookAction, HookManager, Register};
    #[derive(Default)]
    struct Site(Option<(u64, usize)>);
    impl HookManager<C, 64> for Site {
        fn on_code(&mut self, _: &mut Engine<C, 64>, ip: u64, size: usize) -> Result<HookAction> {
            self.0 = Some((ip, size));
            Ok(HookAction::Continue)
        }
        fn on_mem_fault(
            &mut self,
            _: &mut Engine<C, 64>,
            _: AccessKind,
            _: u64,
            _: usize,
        ) -> Result<FaultOutcome> {
            Ok(FaultOutcome::Declined)
        }
    }

    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for (pc, dst, first_missing, left) in
            [(0x1005, 0x3011, 0x3011, 4), (0x101a, 0x2ffe, 0x3000, 2)]
        {
            let mut b = M::new();
            b.map(0x1000, P, Permission::READ | Permission::EXEC)
                .unwrap();
            b.write_code(pc, &[0x89, 0x11]).unwrap(); // mov [ecx/rcx],edx
            b.map(0x3000 - P as u64, P, Permission::ALL).unwrap();
            b.write(0x2ffc, &[0xa5; 4]).unwrap();
            let mut e = Engine::new_memory(mode, CowMemory::new(Arc::new(b)));
            e.set_host_byte_limit(Some(128)).unwrap();
            e.reg_write(Register::ECX, dst);
            e.reg_write(Register::EDX, 0x12345678);
            let mut site = Site::default();
            let r = e.emu_start_with_hooks(pc, pc + 2, 0, 1, &mut site);
            assert!(
                matches!(r, Err(EmulatorError::UnmappedMemory{address,size,kind:AccessKind::Write}) if address==first_missing && size==left),
                "{r:?}"
            );
            assert_eq!(site.0, Some((pc, 2)));
            assert_eq!(e.memory.read_u32(0x2ffc).unwrap(), 0xa5a5a5a5);
            e.memory.map(0x3000, P, Permission::ALL).unwrap();
            // RIP is on the store, so resuming from it issues the store. When
            // it was past it, the same resume returned success without one.
            let fault_ip = e.reg_read(Register::RIP);
            assert_eq!(fault_ip, pc);
            // Allow the two-page transaction to detach any shared page.
            e.set_host_byte_limit(Some(4 * P as u64)).unwrap();
            e.emu_start(fault_ip, pc + 2, 0, 1).unwrap();
            assert_eq!(e.memory.read_u32(dst).unwrap(), 0x12345678);
            assert_eq!(e.reg_read(Register::RIP), pc + 2);
        }
    }
}

#[test]
fn denied_guest_stores_do_not_require_a_host_page() {
    use remu64::AccessKind;
    for bits in 0..8 {
        let rights = Permission::from_bits_retain(bits);
        for budget in [0, 63, 64] {
            for code in [false, true] {
                let mut base = M::new();
                base.map(128, P, rights).unwrap();
                let mut cow = CowMemory::new(base);
                cow.set_host_byte_limit(Some(budget)).unwrap();
                let result = if code {
                    cow.write_code(135, &[1, 2, 3])
                } else {
                    cow.write(135, &[1, 2, 3])
                };
                let denied = (!code && !rights.contains(Permission::WRITE))
                    || (budget >= 64 && !rights.contains(Permission::READ));
                if denied {
                    assert!(
                        matches!(
                            result,
                            Err(EmulatorError::PermissionDenied {
                                address: 135,
                                size: 3,
                                kind: AccessKind::Write
                            })
                        ),
                        "bits={bits} budget={budget} host={code}: {result:?}"
                    );
                } else if budget < 64 {
                    refusal(result, budget);
                } else {
                    result.unwrap();
                    let mut bytes = [0; 3];
                    cow.read(135, &mut bytes).unwrap();
                    assert_eq!(bytes, [1, 2, 3]);
                }
                let committed = !denied && budget >= 64;
                assert_eq!(cow.host_byte_usage(), Some(if committed { 64 } else { 0 }));
                assert_eq!(cow.overlay_regions().count(), usize::from(committed));
            }
        }
    }
}

#[test]
fn a_denied_second_page_leaves_the_writable_prefix_and_quota_untouched() {
    use remu64::AccessKind;
    let mut base = M::new();
    base.map(0, P, Permission::ALL).unwrap();
    base.map(64, P, Permission::READ).unwrap();
    base.write(62, &[0xaa, 0xbb]).unwrap();
    let mut cow = CowMemory::new(base);
    cow.set_host_byte_limit(Some(64)).unwrap();
    let result = cow.write(62, &[1, 2, 3, 4]);
    assert!(
        matches!(
            result,
            Err(EmulatorError::PermissionDenied {
                address: 64,
                size: 2,
                kind: AccessKind::Write
            })
        ),
        "{result:?}"
    );
    let mut bytes = [0; 4];
    cow.read(62, &mut bytes).unwrap();
    assert_eq!(bytes, [0xaa, 0xbb, 0, 0]);
    assert_eq!(cow.host_byte_usage(), Some(0));
    assert_eq!(cow.overlay_regions().count(), 0);
    refusal(cow.write_code(62, &[1, 2, 3, 4]), 64);
    cow.set_host_byte_limit(Some(128)).unwrap();
    cow.write_code(62, &[1, 2, 3, 4]).unwrap();
    cow.read(62, &mut bytes).unwrap();
    assert_eq!(bytes, [1, 2, 3, 4]);
}

#[test]
fn layered_checkpoint_and_all_its_writers_share_one_payload_ceiling() {
    let mut source = empty();
    source.set_host_byte_limit(Some(192)).unwrap();
    source.map(0, P, Permission::ALL).unwrap();
    let mut layer = source.layer_with_shared_budget(Arc::new);
    assert_eq!(layer.host_byte_limit(), Some(192));
    assert_eq!(layer.host_byte_usage(), Some(64));
    assert_eq!(layer.overlay_regions().count(), 0);
    assert!(layer.set_host_byte_limit(None).is_err());

    layer.write_u8(0, 9).unwrap();
    assert_eq!(source.read_u8(0).unwrap(), 0);
    assert_eq!(source.host_byte_usage(), Some(128));
    let saved = layer.clone();
    layer.reset_to_base();
    assert_eq!(layer.read_u8(0).unwrap(), 0);
    assert_eq!(saved.read_u8(0).unwrap(), 9);
    assert_eq!(layer.host_byte_usage(), Some(128));
    refusal(layer.map(P as u64, 2 * P, Permission::ALL), 192);
    assert!(!layer.is_mapped(P as u64));
    drop(saved);
    assert_eq!(source.host_byte_usage(), Some(64));
    layer.map(P as u64, 2 * P, Permission::ALL).unwrap();
    assert_eq!(source.host_byte_usage(), Some(192));
}

#[test]
fn layering_an_unmetered_checkpoint_does_not_create_a_ceiling() {
    let mut source = empty();
    source.map(0, P, Permission::ALL).unwrap();
    let mut layer = source.layer_with_shared_budget(Arc::new);
    assert_eq!(layer.host_byte_limit(), None);
    assert_eq!(layer.host_byte_usage(), Some(0));
    layer.write_u8(1, 9).unwrap();
    assert_eq!(source.read_u8(1).unwrap(), 0);
    assert_eq!(layer.read_u8(1).unwrap(), 9);
}
