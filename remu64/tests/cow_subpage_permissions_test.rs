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

/// A masked store proves write rights to every byte it will write before it
/// writes any. The probe used to step by page, on the belief that regions are
/// whole pages, so an element whose first byte sat in the writable run and
/// whose tail crossed into the read-only one passed it. The commit then landed
/// element 0 and failed on element 1 (independent review of task 1.2,
/// 2026-12-10). `vpmaskmovq [rdi], ymm1, ymm2` with elements 0 and 1 selected:
/// element 0 is `[SEAM-12, SEAM-4)`, element 1 is `[SEAM-4, SEAM+4)`.
#[test]
fn a_masked_store_across_a_subpage_seam_writes_nothing_and_names_the_seam() {
    use iced_x86::code_asm::{CodeAssembler, rdi, ymm1, ymm2, ymmword_ptr};
    use remu64::{Engine, EngineMode, Register};

    const CODE: u64 = 0x10_0000;
    let mut a = CodeAssembler::new(64).unwrap();
    a.vpmaskmovq(ymmword_ptr(rdi), ymm1, ymm2).unwrap();
    let code = a.assemble(CODE).unwrap();

    let memory = CowMemory::new(SplitPermBase::new(PAGE + 0x1000));
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, &code).unwrap();
    let target = SEAM - 12;
    engine.reg_write(Register::RDI, target);
    let selected = 1u128 << 63 | 1u128 << 127;
    engine.ymm_write(Register::YMM1, [selected, 0]);
    engine.ymm_write(Register::YMM2, [u128::MAX, u128::MAX]);

    let result = engine.emu_start(CODE, 0, 0, 1);

    assert!(
        matches!(
            result,
            Err(EmulatorError::PermissionDenied { address, kind: AccessKind::Write, .. })
                if address == SEAM
        ),
        "the first byte refused is the seam: {result:?}"
    );
    let mut after = [0u8; 16];
    engine.memory.read(target, &mut after).unwrap();
    assert_eq!(
        after[..12],
        [PREFIX_BYTE; 12],
        "element 0 and the writable half of element 1 must not land"
    );
    assert_eq!(after[12..], [TAIL_BYTE; 4]);
    assert_eq!(engine.reg_read(Register::RIP), CODE, "the store restarts");
}
