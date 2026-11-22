//! A nested copy-on-write layer must not query every byte of an ordinary page.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use remu64::memory::{
    MaterializedRun, MemoryRegionMut, MemoryRegionRef, MemoryTrait, PermissionSpan, Stretch,
};
use remu64::{AccessKind, CowMemory, EmulatorError, OwnedMemory, Permission, Result};

const START: u64 = 0x4000;
const PAGE: usize = 0x1000;
const ORIGINAL: [u8; PAGE] = [0xA5; PAGE];
const MAX_METADATA_QUERIES: usize = 16;

type SharedMemory = Arc<dyn MemoryTrait + Send + Sync>;

#[derive(Clone, Default)]
struct Counts {
    metadata: Arc<AtomicUsize>,
    reads: Arc<AtomicUsize>,
}

struct Counted {
    memory: OwnedMemory,
    counts: Counts,
    refuse_read: bool,
}

impl MemoryTrait for Counted {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.counts.metadata.fetch_add(1, Relaxed);
        self.memory.find_region(addr)
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        self.counts.metadata.fetch_add(1, Relaxed);
        self.memory.find_region_mut(addr)
    }

    fn permissions(&self, addr: u64) -> Result<Permission> {
        self.counts.metadata.fetch_add(1, Relaxed);
        self.memory.permissions(addr)
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        self.counts.metadata.fetch_add(1, Relaxed);
        self.memory.stretch_at(addr)
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> Result<MaterializedRun> {
        if dst.is_empty() {
            return Ok(MaterializedRun::Unsupported);
        }
        let limit = addr.checked_add(dst.len() as u64).ok_or_else(|| {
            EmulatorError::InvalidArgument("test materialization overflows".into())
        })?;
        let size = |end: u64| {
            NonZeroUsize::new((end.min(limit) - addr) as usize)
                .expect("owned permission proof must advance")
        };

        // OwnedMemory is the fixture's sole, immutable selection; the
        // instrumented reader below still owns success/refusal reporting.
        self.counts.metadata.fetch_add(1, Relaxed);
        match self.memory.permission_span(addr) {
            PermissionSpan::Mapped { end, permissions } => {
                let len = size(end);
                self.read(addr, &mut dst[..len.get()])?;
                Ok(MaterializedRun::Mapped { len, permissions })
            }
            PermissionSpan::Unmapped { end } => Ok(MaterializedRun::Unmapped { len: size(end) }),
            _ => Ok(MaterializedRun::Unsupported),
        }
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        self.counts.reads.fetch_add(1, Relaxed);
        if self.refuse_read && !buf.is_empty() {
            return Err(EmulatorError::PermissionDenied {
                address: addr,
                size: buf.len(),
                kind: AccessKind::Read,
            });
        }
        self.memory.read(addr, buf)
    }

    fn map(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        self.memory.map(addr, size, perms)
    }

    fn unmap(&mut self, addr: u64, size: usize) -> Result<()> {
        self.memory.unmap(addr, size)
    }

    fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> Result<()> {
        self.memory.protect(addr, size, perms)
    }
}

fn nested(refuse_read: bool) -> (CowMemory<SharedMemory>, Counts) {
    let mut memory: OwnedMemory = OwnedMemory::new();
    memory
        .map(START, PAGE, Permission::READ | Permission::WRITE)
        .unwrap();
    memory.write(START, &ORIGINAL).unwrap();
    let counts = Counts::default();
    let leaf = Counted {
        memory,
        counts: counts.clone(),
        refuse_read,
    };
    let inner: SharedMemory = Arc::new(CowMemory::new(leaf));
    (CowMemory::new(inner), counts)
}

#[test]
fn a_nested_cow_copy_asks_constant_metadata_of_the_base() {
    const OFFSET: usize = 0x109;
    const PATCH: [u8; 4] = [0x10, 0x20, 0x30, 0x40];

    let (mut outer, counts) = nested(false);
    outer.write(START + OFFSET as u64, &PATCH).unwrap();
    // Count just the first write, not the checks below that read through the base.
    let metadata = counts.metadata.load(Relaxed);
    let reads = counts.reads.load(Relaxed);
    eprintln!("nested COW first write: {reads} base reads, {metadata} metadata queries");
    assert_eq!(
        reads, 1,
        "the captured page should be copied in one base read"
    );

    let mut page = [0; PAGE];
    let mut expected = ORIGINAL;
    expected[OFFSET..OFFSET + PATCH.len()].copy_from_slice(&PATCH);
    outer.read(START, &mut page).unwrap();
    assert!(
        page == expected,
        "the copy must retain all surrounding bytes"
    );
    let rw = (Permission::READ | Permission::WRITE).bits();
    for addr in [START, START + OFFSET as u64, START + PAGE as u64 - 1] {
        assert_eq!(outer.permissions(addr).unwrap().bits(), rw);
        assert_eq!(outer.base().permissions(addr).unwrap().bits(), rw);
    }
    outer.base().read(START, &mut page).unwrap();
    assert!(
        page == ORIGINAL,
        "the first write must not modify the backing"
    );

    assert!(
        (1..=MAX_METADATA_QUERIES).contains(&metadata),
        "first page copy queried base metadata {metadata} times; expected at least one proof and at most {MAX_METADATA_QUERIES} queries"
    );
}

#[test]
fn nested_cow_does_not_bypass_a_read_refusal_using_borrowed_metadata() {
    let (mut outer, counts) = nested(true);
    // Mapping metadata describes a present RW page, but the backing data
    // provider fails the actual read. Borrowed bytes must not hide that failure.
    assert!(outer.is_mapped(START));
    assert!(matches!(
        outer.write(START, &[0x11]),
        Err(EmulatorError::PermissionDenied {
            address: START,
            size: 1,
            kind: AccessKind::Write,
        })
    ));
    assert_eq!(counts.reads.load(Relaxed), 1);
    assert!(outer.overlay_regions().next().is_none());
}
