use remu64::{
    AccessKind, BudgetResource, CowMemory, EmulatorError, OwnedMemory, Permission,
    memory::MemoryTrait,
};

#[test]
fn a_proven_guest_hole_does_not_consume_host_payload() {
    let mut base = OwnedMemory::<64>::new();
    base.map(128, 64, Permission::ALL).unwrap();
    let mut cow = CowMemory::new(base);
    cow.set_host_byte_limit(Some(0)).unwrap();
    for seed in [false, true] {
        let result = if seed {
            cow.write_code(71, &[1, 2, 3])
        } else {
            cow.write(71, &[1, 2, 3])
        };
        assert!(
            matches!(
                result,
                Err(EmulatorError::UnmappedMemory {
                    address: 71,
                    size: 3,
                    kind: AccessKind::Write
                })
            ),
            "write_code={seed}: {result:?}"
        );
        let mapped = if seed {
            cow.write_code(130, &[8])
        } else {
            cow.write(130, &[8])
        };
        assert!(
            matches!(
                mapped,
                Err(EmulatorError::BudgetExhausted {
                    resource: BudgetResource::HostMemory,
                    ..
                })
            ),
            "{mapped:?}"
        );
        assert_eq!(cow.host_byte_usage(), Some(0));
        assert_eq!(cow.overlay_regions().count(), 0);
    }
}
struct Gap {
    proof: Option<u64>,
    reads: std::cell::Cell<u32>,
}
impl MemoryTrait<64> for Gap {
    fn permissions(&self, address: u64) -> remu64::Result<Permission> {
        Err(EmulatorError::UnmappedMemory {
            address,
            size: 1,
            kind: AccessKind::Read,
        })
    }
    fn find_region(&self, _: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
        None
    }
    fn find_region_mut(&mut self, _: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        None
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> remu64::Result<()> {
        unreachable!()
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> remu64::Result<()> {
        unreachable!()
    }
    fn unmap(&mut self, _: u64, _: usize) -> remu64::Result<()> {
        unreachable!()
    }
    fn permission_span(&self, _: u64) -> remu64::memory::PermissionSpan {
        self.proof
            .map_or(remu64::memory::PermissionSpan::Unknown, |end| {
                remu64::memory::PermissionSpan::Unmapped { end }
            })
    }
    fn materialize_run(
        &self,
        _: u64,
        dst: &mut [u8],
    ) -> remu64::Result<remu64::memory::MaterializedRun> {
        self.reads.set(self.reads.get() + 1);
        Ok(remu64::memory::MaterializedRun::Unmapped {
            len: std::num::NonZeroUsize::new(dst.len()).unwrap(),
        })
    }
}
#[test]
fn only_a_progressing_gap_proof_can_preempt_a_copy() {
    for proof in [None, Some(0), Some(7), Some(8), Some(256)] {
        for limit in [0, 64] {
            let mut m = CowMemory::new(Gap {
                proof,
                reads: 0.into(),
            });
            m.set_host_byte_limit(Some(limit)).unwrap();
            let r = m.write(7, &[1]);
            let proven = proof.is_some_and(|end| end > 7);
            if !proven && limit == 0 {
                assert!(
                    matches!(
                        r,
                        Err(EmulatorError::BudgetExhausted {
                            resource: BudgetResource::HostMemory,
                            ..
                        })
                    ),
                    "{r:?}"
                );
            } else {
                assert!(
                    matches!(
                        r,
                        Err(EmulatorError::UnmappedMemory {
                            address: 7,
                            size: 1,
                            ..
                        })
                    ),
                    "{r:?}"
                );
            }
            assert_eq!(
                m.base().reads.get(),
                u32::from(!proven && limit >= 64),
                "proof={proof:?} limit={limit}"
            );
        }
    }
}
#[test]
fn repair_is_dispatched_once_for_guest_fault_but_never_for_real_host_exhaustion() {
    use remu64::{Engine, EngineMode, FaultOutcome, HookManager, Register};
    type M = CowMemory<OwnedMemory<64>, 64>;
    struct Repair(u32);
    impl HookManager<M, 64> for Repair {
        fn on_mem_fault(
            &mut self,
            e: &mut Engine<M, 64>,
            kind: AccessKind,
            addr: u64,
            n: usize,
        ) -> remu64::Result<FaultOutcome> {
            assert_eq!((kind, addr, n), (AccessKind::Write, 0x2011, 4));
            self.0 += 1;
            e.memory.unmap(0x4000, 64)?;
            e.memory.map(0x2000, 64, Permission::ALL)?;
            Ok(FaultOutcome::Handled)
        }
    }
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut base = OwnedMemory::<64>::new();
        base.map(0x1000, 64, Permission::ALL).unwrap();
        base.write(0x1000, &[0x89, 7]).unwrap();
        base.map(0x3000, 64, Permission::ALL).unwrap();
        let mut e = Engine::new_memory(mode, M::new(base));
        e.set_host_byte_limit(Some(64)).unwrap();
        e.memory.map(0x4000, 64, Permission::ALL).unwrap();
        e.reg_write(Register::EAX, 0x12345678);
        e.reg_write(Register::EDI, 0x2011);
        let mut hook = Repair(0);
        e.emu_start_with_hooks(0x1000, 0x1002, 0, 1, &mut hook)
            .unwrap();
        assert_eq!(hook.0, 1);
        assert_eq!(e.reg_read(Register::RIP), 0x1002);
        assert_eq!(e.memory.read_u32(0x2011).unwrap(), 0x12345678);
        e.reg_write(Register::EDI, 0x3011);
        let result = e.emu_start_with_hooks(0x1000, 0x1002, 0, 1, &mut hook);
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
        assert_eq!(hook.0, 1);
        assert_eq!(e.memory.read_u32(0x3011).unwrap(), 0);
    }
}
