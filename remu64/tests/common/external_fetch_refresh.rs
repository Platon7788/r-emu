//! External backing with point permissions and deliberately no borrowed region.
//!
//! A private host fixture expires one backing page just after its first read.
//! The instruction data and observations are entirely synthetic.

use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, HookManager, Permission, Register,
    Result,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

const PS: u64 = 2;
const RX: Permission = Permission::READ.union(Permission::EXEC);

#[derive(Clone, Copy, Debug)]
enum Expiry {
    Missing,
    NoExecute,
}

#[derive(Clone, Copy)]
struct Page {
    bytes: [u8; 2],
    rights: Permission,
}

struct Backing {
    pages: RefCell<BTreeMap<u64, Page>>,
    expiry: Cell<Option<(u64, Expiry)>>,
    reads: RefCell<Vec<(u64, usize)>>,
}

fn fixture_mutation_error() -> EmulatorError {
    EmulatorError::InvalidArgument("fixture mapping changes use the host adapter".into())
}

impl MemoryTrait<PS> for Backing {
    fn host_byte_usage(&self) -> Option<u64> {
        Some(self.pages.borrow().len() as u64 * PS)
    }

    fn find_region(&self, _: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }

    fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, at: u64) -> Result<Permission> {
        self.pages
            .borrow()
            .get(&(at & !(PS - 1)))
            .map(|page| page.rights)
            .ok_or(EmulatorError::UnmappedMemory {
                address: at,
                size: 1,
                kind: AccessKind::Read,
            })
    }

    fn read(&self, at: u64, buf: &mut [u8]) -> Result<()> {
        self.reads.borrow_mut().push((at, buf.len()));
        let page_base = at & !(PS - 1);
        let mut pages = self.pages.borrow_mut();
        let page = pages.get(&page_base).ok_or(EmulatorError::UnmappedMemory {
            address: at,
            size: buf.len(),
            kind: AccessKind::Read,
        })?;
        if !page.rights.contains(Permission::READ) {
            return Err(EmulatorError::PermissionDenied {
                address: at,
                size: buf.len(),
                kind: AccessKind::Read,
            });
        }
        let start = (at - page_base) as usize;
        // The fixed test geometry requires a separate backing read per chunk.
        buf.copy_from_slice(&page.bytes[start..start + buf.len()]);
        if let Some((affected, expiry)) = self.expiry.get()
            && affected == page_base
        {
            self.expiry.set(None);
            match expiry {
                Expiry::Missing => {
                    pages.remove(&page_base);
                }
                Expiry::NoExecute => pages.get_mut(&page_base).unwrap().rights = Permission::READ,
            }
        }
        Ok(())
    }

    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(fixture_mutation_error())
    }
    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        Err(fixture_mutation_error())
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(fixture_mutation_error())
    }
}

struct Layout {
    mode: EngineMode,
    entry: u64,
    next: u64,
    affected: u64,
    pages: &'static [(u64, [u8; 2])],
    chunks: &'static [(u64, usize)],
    initial_eax: u64,
    repaired_eax: u64,
}

const LINEAR: Layout = Layout {
    mode: EngineMode::Mode64,
    entry: 0x2001,
    next: 0x2006,
    affected: 0x2004,
    pages: &[
        (0x2000, [0x90, 0xb8]),
        (0x2002, [7, 0x11]),
        (0x2004, [0x22, 0x33]),
    ],
    chunks: &[(0x2001, 1), (0x2002, 2), (0x2004, 2)],
    initial_eax: 0x3322_1107,
    repaired_eax: 0x6655_1107,
};

const WRAPPED: Layout = Layout {
    mode: EngineMode::Mode16,
    entry: 0x1_fffd,
    next: 3,
    affected: 0,
    // Both discontinuities: the first chunk uses the literal host IP, and
    // the continuation first truncates it and then wraps sequential IP.
    pages: &[
        (0x1_fffc, [0x90, 0x66]),
        (0xfffe, [0xb8, 7]),
        (0, [0x11, 0x22]),
        (2, [0x33, 0x90]),
    ],
    chunks: &[(0x1_fffd, 1), (0xfffe, 2), (0, 2), (2, 2)],
    initial_eax: 0x3322_1107,
    repaired_eax: 0x3366_5507,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Repair {
    Replace,
    Stop,
    ReplaceAndStop,
    RemoveRead,
}

struct Observer {
    repair: Repair,
    fetches: Vec<(u64, usize)>,
    faults: Vec<(bool, AccessKind, u64, usize)>,
}

impl Observer {
    fn fault(
        &mut self,
        e: &mut Engine<Backing, PS>,
        mapping: bool,
        kind: AccessKind,
        at: u64,
        n: usize,
    ) -> Result<FaultOutcome> {
        self.faults.push((mapping, kind, at, n));
        if self.repair == Repair::Stop {
            return Ok(FaultOutcome::Stop);
        }
        e.memory.pages.get_mut().insert(
            at,
            Page {
                bytes: [0x55, 0x66],
                rights: if self.repair == Repair::RemoveRead {
                    Permission::EXEC
                } else {
                    RX
                },
            },
        );
        if self.repair == Repair::ReplaceAndStop {
            e.emu_stop();
        }
        Ok(FaultOutcome::Handled)
    }
}

impl HookManager<Backing, PS> for Observer {
    fn on_fetch(&mut self, _: &mut Engine<Backing, PS>, at: u64, n: usize) -> Result<()> {
        self.fetches.push((at, n));
        Ok(())
    }

    fn on_mem_fault(
        &mut self,
        e: &mut Engine<Backing, PS>,
        kind: AccessKind,
        at: u64,
        n: usize,
    ) -> Result<FaultOutcome> {
        self.fault(e, true, kind, at, n)
    }

    fn on_prot_fault(
        &mut self,
        e: &mut Engine<Backing, PS>,
        kind: AccessKind,
        at: u64,
        n: usize,
    ) -> Result<FaultOutcome> {
        self.fault(e, false, kind, at, n)
    }
}

fn test_paths(layout: &Layout, expiry: Expiry, repair: Repair) {
    let label = format!("{:#x} {expiry:?} {repair:?}", layout.entry);
    let backing = Backing {
        pages: RefCell::new(
            layout
                .pages
                .iter()
                .map(|&(at, bytes)| (at, Page { bytes, rights: RX }))
                .collect(),
        ),
        expiry: Cell::new(None),
        reads: RefCell::new(Vec::new()),
    };
    let mut e = Engine::<Backing, PS>::new_memory(layout.mode, backing);
    // Warm the decoded form; stale bytes must not win on the next visit.
    e.emu_start(layout.entry, 0, 0, 1).unwrap();
    assert_eq!(e.reg_read(Register::EAX), layout.initial_eax);
    assert_eq!(&*e.memory.reads.borrow(), layout.chunks);
    e.memory.reads.get_mut().clear();
    e.memory.expiry.set(Some((layout.affected, expiry)));
    e.reg_write(Register::EAX, 99);
    let work = e.budget_spent().unwrap().instructions;
    let mut h = Observer {
        repair,
        fetches: Vec::new(),
        faults: Vec::new(),
    };
    let result = e.emu_start_with_hooks(layout.entry, 0, 0, 1, &mut h);
    if repair == Repair::RemoveRead {
        assert!(
            matches!(result, Err(EmulatorError::PermissionDenied {
            address, size: 2, kind: AccessKind::Fetch
        }) if address == layout.affected),
            "{label}: {result:?}"
        );
    } else {
        assert!(result.is_ok(), "{label}: {result:?}");
    }

    let (eax, rip, retired) = if repair == Repair::Replace {
        (layout.repaired_eax, layout.next, 1)
    } else {
        (99, layout.entry, 0)
    };
    assert_eq!(e.reg_read(Register::EAX), eax, "{label}: wrong EAX");
    assert_eq!(e.reg_read(Register::RIP), rip, "{label}: wrong IP");
    assert_eq!(
        e.budget_spent().unwrap().instructions,
        work + retired,
        "{label}"
    );
    assert_eq!(
        h.faults,
        [(
            matches!(expiry, Expiry::Missing),
            AccessKind::Fetch,
            layout.affected,
            1
        )],
        "{label}"
    );

    let i = layout
        .chunks
        .iter()
        .position(|&(a, _)| a == layout.affected)
        .unwrap();
    let calls = if repair == Repair::Replace {
        layout.chunks
    } else {
        &layout.chunks[..=i]
    };
    assert_eq!(h.fetches, calls, "{label}: duplicate fetch hook");
    let mut reads = calls.to_vec();
    if matches!(repair, Repair::Replace | Repair::RemoveRead) {
        reads.insert(i + 1, (layout.affected, 2));
    }
    assert_eq!(
        *e.memory.reads.borrow(),
        reads,
        "{label}: wrong physical reads"
    );
}

#[test]
fn external_unmapped_post_read_refreshes_current_chunk_once() {
    test_paths(&LINEAR, Expiry::Missing, Repair::Replace);
}

#[test]
fn mode16_refreshes_the_actual_wrapped_address_after_mapping_or_protection_repair() {
    for expiry in [Expiry::Missing, Expiry::NoExecute] {
        test_paths(&WRAPPED, expiry, Repair::Replace);
    }
}

#[test]
fn external_refresh_respects_stops_and_propagates_the_only_failed_retry() {
    for layout in [&LINEAR, &WRAPPED] {
        for expiry in [Expiry::Missing, Expiry::NoExecute] {
            for repair in [Repair::Stop, Repair::ReplaceAndStop, Repair::RemoveRead] {
                test_paths(layout, expiry, repair);
            }
        }
    }
}
