//! Copy-on-write must preserve byte permissions, including subpage seams.

#[path = "common/materialize.rs"]
mod coupled_fixture;

use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{AccessKind, CowMemory, EmulatorError, MemoryRegion, Permission, Result};

const PAGE: u64 = 0x1000;
const SEAM: u64 = PAGE + 0x800;
const TAIL_PROBE: u64 = SEAM + 4;
const PREFIX_BYTE: u8 = 0x11;
const TAIL_BYTE: u8 = 0x22;

struct SplitPermBase {
    prefix: MemoryRegion,
    tail: MemoryRegion,
}

impl SplitPermBase {
    fn new(end: u64) -> Self {
        let mut prefix = MemoryRegion::new(
            PAGE,
            (SEAM - PAGE) as usize,
            Permission::READ | Permission::WRITE,
        );
        prefix.data.fill(PREFIX_BYTE);
        let mut tail = MemoryRegion::new(SEAM, (end - SEAM) as usize, Permission::READ);
        tail.data.fill(TAIL_BYTE);
        Self { prefix, tail }
    }

    fn region_at(&self, address: u64) -> Option<&MemoryRegion> {
        [&self.prefix, &self.tail]
            .into_iter()
            .find(|region| region.contains(address))
    }
}

fn immutable_base() -> EmulatorError {
    EmulatorError::InvalidArgument("probe backing cannot be modified".into())
}

impl MemoryTrait for SplitPermBase {
    fn materialize_run(
        &self,
        address: u64,
        data: &mut [u8],
    ) -> remu64::Result<remu64::MaterializedRun> {
        coupled_fixture::stable_fixture_run(self, &[&self.prefix, &self.tail], address, data)
    }

    fn find_region(&self, address: u64) -> Option<MemoryRegionRef<'_>> {
        self.region_at(address).map(MemoryRegion::as_ref)
    }

    fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, address: u64) -> Result<Permission> {
        self.region_at(address)
            .map(|region| region.permissions)
            .ok_or(EmulatorError::UnmappedMemory {
                address,
                size: 1,
                kind: AccessKind::Read,
            })
    }

    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(immutable_base())
    }

    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        Err(immutable_base())
    }

    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(immutable_base())
    }
}

fn denied(result: &Result<()>, address: u64, size: usize) -> bool {
    matches!(
        result,
        Err(EmulatorError::PermissionDenied {
            address: actual_address,
            size: actual_size,
            kind: AccessKind::Write,
        }) if (*actual_address, *actual_size) == (address, size)
    )
}

fn probe(label: &str, end: u64) -> Result<bool> {
    let mut memory = CowMemory::new(SplitPermBase::new(end));
    let initial = memory.permissions(TAIL_PROBE)?;
    memory.write(PAGE, &[0x33])?;
    let prefix_after = memory.read_u8(PAGE)?;
    let preserved = memory.permissions(TAIL_PROBE)?;

    let direct = memory.write(TAIL_PROBE, &[0x44; 2]);
    let mut direct_bytes = [0; 2];
    memory.read(TAIL_PROBE, &mut direct_bytes)?;

    // Both sides are in one guest page. The store must refuse before touching
    // either side, naming only the first denied byte and the remaining size.
    let across = memory.write(SEAM - 2, &[0x55; 4]);
    let mut seam_bytes = [0; 4];
    memory.read(SEAM - 2, &mut seam_bytes)?;
    let original_prefix = memory.base().read_u8(PAGE)?;
    let original_tail = memory.base().read_u8(TAIL_PROBE)?;

    println!(
        "{label} initial={initial:?} after_prefix_write={preserved:?} prefix_byte={prefix_after:#04x}"
    );
    println!("{label} tail_store={direct:?} bytes={direct_bytes:02x?}");
    println!("{label} seam_store={across:?} bytes={seam_bytes:02x?}");

    Ok(initial.bits() == Permission::READ.bits()
        && preserved.bits() == Permission::READ.bits()
        && prefix_after == 0x33
        && denied(&direct, TAIL_PROBE, 2)
        && direct_bytes == [TAIL_BYTE; 2]
        && denied(&across, SEAM, 2)
        && seam_bytes == [PREFIX_BYTE, PREFIX_BYTE, TAIL_BYTE, TAIL_BYTE]
        && original_prefix == PREFIX_BYTE
        && original_tail == TAIL_BYTE)
}

#[test]
fn cow_preserves_read_only_tail_on_a_full_page() {
    assert!(probe("full", PAGE + 0x1000).unwrap());
}

#[test]
fn cow_preserves_read_only_tail_on_a_ragged_page() {
    assert!(probe("ragged", PAGE + 0xc00).unwrap());
}

#[test]
fn cow_preserves_a_writable_tail_after_a_read_only_prefix() {
    for end in [PAGE + 0x1000, PAGE + 0xc00] {
        let mut base = SplitPermBase::new(end);
        base.prefix.permissions = Permission::READ;
        base.tail.permissions = Permission::READ | Permission::WRITE;
        let mut memory = CowMemory::new(base);
        memory.write(TAIL_PROBE, &[0x33]).unwrap();
        assert_eq!(memory.read_u8(TAIL_PROBE).unwrap(), 0x33);
        assert_eq!(
            memory.permissions(PAGE).unwrap().bits(),
            Permission::READ.bits()
        );
        assert!(denied(&memory.write(PAGE, &[0x44]), PAGE, 1));
        assert_eq!(memory.read_u8(PAGE).unwrap(), PREFIX_BYTE);
    }
}

struct OpaqueBase(SplitPermBase);

impl MemoryTrait for OpaqueBase {
    fn materialize_run(
        &self,
        address: u64,
        data: &mut [u8],
    ) -> remu64::Result<remu64::MaterializedRun> {
        coupled_fixture::stable_fixture_run(self, &[&self.0.prefix, &self.0.tail], address, data)
    }

    fn find_region(&self, _: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }

    fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, address: u64) -> Result<Permission> {
        self.0.permissions(address)
    }

    fn read(&self, address: u64, data: &mut [u8]) -> Result<()> {
        self.0.read(address, data)
    }

    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(immutable_base())
    }

    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        Err(immutable_base())
    }

    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(immutable_base())
    }
}

#[test]
fn cow_preserves_permission_seams_without_borrowed_regions() {
    for end in [PAGE + 0x1000, PAGE + 0xc00] {
        let mut memory = CowMemory::new(OpaqueBase(SplitPermBase::new(end)));
        memory.write(PAGE, &[0x33]).unwrap();
        assert_eq!(
            memory.permissions(TAIL_PROBE).unwrap().bits(),
            Permission::READ.bits()
        );
        assert!(denied(&memory.write(TAIL_PROBE, &[0x44; 2]), TAIL_PROBE, 2));
        assert!(denied(&memory.write(SEAM - 2, &[0x55; 4]), SEAM, 2));
        let mut bytes = [0; 4];
        memory.read(SEAM - 2, &mut bytes).unwrap();
        assert_eq!(bytes, [PREFIX_BYTE, PREFIX_BYTE, TAIL_BYTE, TAIL_BYTE]);
        assert_eq!(memory.base().0.read_u8(PAGE).unwrap(), PREFIX_BYTE);
    }
}
