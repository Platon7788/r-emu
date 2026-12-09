#![forbid(unsafe_code)]

use remu64::error::{AccessKind, EmulatorError, Result};
use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{Engine, EngineMode, HookManager, Permission, Register};
use std::cell::RefCell;

#[path = "common/external_fetch_refresh.rs"]
mod external_fetch_refresh;
#[path = "common/thin_fetch.rs"]
mod thin_fetch;
#[path = "common/wide_ip_wrap.rs"]
mod wide_ip_wrap;

#[derive(Default)]
struct Fetches(Vec<(u64, usize)>);

impl<M: MemoryTrait<PS>, const PS: u64> HookManager<M, PS> for Fetches {
    fn on_fetch(&mut self, _: &mut Engine<M, PS>, address: u64, size: usize) -> Result<()> {
        self.0.push((address, size));
        Ok(())
    }
}

#[test]
fn mode16_first_fetch_honors_the_host_ip_before_sequential_wrap() {
    const HIGH: u64 = 0x1_1010;
    const LOW: u64 = 0x1010;
    let mut engine = Engine::new(EngineMode::Mode16);
    for address in [HIGH, LOW] {
        engine
            .memory
            .map(
                address & !0xfff,
                0x1000,
                Permission::READ | Permission::EXEC,
            )
            .unwrap();
        engine.memory.write_code(address, &[0x90]).unwrap();
    }
    let mut fetches = Fetches::default();
    engine
        .emu_start_with_hooks(HIGH, 0, 0, 1, &mut fetches)
        .unwrap();
    assert_eq!(
        fetches.0,
        [(HIGH, 16)],
        "host-supplied initial fetch address"
    );
    assert_eq!(engine.reg_read(Register::RIP), LOW + 1);
}

const HUGE_PAGE: u64 = 1 << 32;
const PAGE_START: u64 = HUGE_PAGE;

struct SparsePage;

fn read_only_fixture() -> EmulatorError {
    EmulatorError::InvalidArgument("fixture does not change mappings".into())
}

impl MemoryTrait<HUGE_PAGE> for SparsePage {
    fn find_region(&self, _: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }

    fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, address: u64) -> Result<Permission> {
        if (PAGE_START..PAGE_START + HUGE_PAGE).contains(&address) {
            Ok(Permission::READ | Permission::EXEC)
        } else {
            Err(EmulatorError::UnmappedMemory {
                address,
                size: 1,
                kind: AccessKind::Read,
            })
        }
    }

    fn read(&self, address: u64, dst: &mut [u8]) -> Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        self.permissions(address)?;
        let available = PAGE_START + HUGE_PAGE - address;
        if dst.len() as u64 > available {
            return Err(EmulatorError::UnmappedMemory {
                address: PAGE_START + HUGE_PAGE,
                size: dst.len() - available as usize,
                kind: AccessKind::Read,
            });
        }
        dst.fill(0x90);
        Ok(())
    }

    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(read_only_fixture())
    }

    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        Err(read_only_fixture())
    }

    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(read_only_fixture())
    }
}

#[test]
fn sparse_four_gib_page_fetch_is_clamped_before_host_usize_conversion() {
    let mut engine = Engine::<SparsePage, HUGE_PAGE>::new_memory(EngineMode::Mode64, SparsePage);
    let mut fetches = Fetches::default();
    let result = engine.emu_start_with_hooks(PAGE_START, 0, 0, 1, &mut fetches);
    assert_eq!(fetches.0, [(PAGE_START, 16)], "fetch returned {result:?}");
    result.unwrap();
    assert_eq!(engine.reg_read(Register::RIP), PAGE_START + 1);
}

const TINY_PAGE: u64 = 2;
const RAW_IP: u64 = 0x1_fffd;

#[derive(Default)]
struct ChunkObservation {
    points: RefCell<Vec<u64>>,
}

impl MemoryTrait<TINY_PAGE> for ChunkObservation {
    fn find_region(&self, _: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }

    fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, at: u64) -> Result<Permission> {
        self.points.borrow_mut().push(at);
        Ok(Permission::READ | Permission::EXEC)
    }

    fn read(&self, at: u64, dst: &mut [u8]) -> Result<()> {
        // Operand-size override; MOV EAX, 42. Every address has the same
        // permissions: this fixture only observes the fetch/metadata trace.
        for (i, byte) in dst.iter_mut().enumerate() {
            *byte = match at + i as u64 {
                RAW_IP => 0x66,
                0xfffe => 0xb8,
                0xffff => 42,
                0..=2 => 0,
                _ => 0x90,
            };
        }
        Ok(())
    }

    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(read_only_fixture())
    }

    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        Err(read_only_fixture())
    }

    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(read_only_fixture())
    }
}

#[test]
fn metadata_follows_both_mode16_fetch_discontinuities() {
    let mut e =
        Engine::<ChunkObservation, TINY_PAGE>::new_memory(EngineMode::Mode16, Default::default());
    let mut fetches = Fetches::default();
    e.emu_start_with_hooks(RAW_IP, 0, 0, 1, &mut fetches)
        .unwrap();
    assert_eq!(fetches.0, [(RAW_IP, 1), (0xfffe, 2), (0, 2), (2, 2)]);
    let points = e.memory.points.borrow();
    assert!(
        points.ends_with(&[RAW_IP, 0xfffe, 0xffff, 0, 1, 2]),
        "the exact metadata check must follow the actual slices: {points:x?}"
    );
    assert_eq!(e.reg_read(Register::EAX), 42);
    assert_eq!(e.reg_read(Register::RIP), 3);
}

#[test]
fn fused_execute_read_proves_all_bytes_or_leaves_output_untouched() {
    const START: u64 = 0x3000;
    let mut m = remu64::OwnedMemory::<4096>::default();
    for (addr, rights) in [
        (START, Permission::READ | Permission::EXEC),
        (START + 4096, Permission::READ),
        (START + 8192, Permission::EXEC),
        (START + 12288, Permission::READ | Permission::EXEC),
        (START + 16384, Permission::READ | Permission::EXEC),
    ] {
        m.map(addr, 4096, rights).unwrap();
    }
    m.write_code(START + 4092, &[1, 2, 3, 4]).unwrap();

    let mut good = [0xa5; 4];
    assert!(m.try_read_execute_window(START + 4092, &mut good));
    assert_eq!(good, [1, 2, 3, 4]);

    for addr in [
        START - 1,
        START + 4094,
        START + 4096,
        START + 8192,
        u64::MAX - 1,
    ] {
        let mut got = [0xa5; 4];
        assert!(!m.try_read_execute_window(addr, &mut got), "{addr:#x}");
        assert_eq!(got, [0xa5; 4], "{addr:#x}");
    }

    // Two separately mapped regions still cannot prove a single source,
    // even when both allow reading and execution.
    let seam = START + 16384;
    assert_eq!(m.find_region(seam - 1).unwrap().end(), seam);
    let mut cross = [0xa5; 4];
    assert!(!m.try_read_execute_window(seam - 2, &mut cross));
    assert_eq!(cross, [0xa5; 4]);
    assert!(!m.try_read_execute_window(START, &mut []));

    // An external memory implementation has not opted in.
    let mut untouched = [0xa5; 4];
    assert!(!SparsePage.try_read_execute_window(PAGE_START, &mut untouched));
    assert_eq!(untouched, [0xa5; 4]);
}

/// Task B1: copy-on-write memory proves a fetch window exactly where its own
/// `read` and `permissions` would agree, and nowhere else. Over every address
/// near a layout of base pages (each right), overlay pages made by a write
/// and by a protect, and an overlay-only region, and every window length up
/// to 16: a proof is the bytes `read` returns, every byte readable and
/// executable; a refusal leaves the buffer as it was. It must also fire:
/// inside a plain executable page, a rewritten one and the overlay region.
#[test]
fn copy_on_write_execute_window_agrees_with_read_and_fires() {
    use remu64::memory::CowMemory;
    use std::sync::Arc;
    const P: u64 = 0x1000;
    const B: u64 = 0x10000;
    let rx = Permission::READ | Permission::EXEC;
    let mut base = remu64::OwnedMemory::<4096>::default();
    let rights = [
        rx,
        Permission::READ,
        Permission::EXEC,
        Permission::ALL,
        rx,
        rx,
    ];
    // Pages 0 and 1 are one base region, so the base alone would prove a
    // window across their seam; page 1 is then rewritten in the overlay.
    base.map(B, 2 * P as usize, rx).unwrap();
    for (i, r) in rights.iter().enumerate() {
        if i > 1 {
            base.map(B + i as u64 * P, P as usize, *r).unwrap();
        }
        let fill: Vec<u8> = (0..P).map(|j| (i as u8) ^ (j as u8)).collect();
        base.write_code(B + i as u64 * P, &fill).unwrap();
    }
    let base: Arc<dyn MemoryTrait + Send + Sync> = Arc::new(base);
    let mut cow = CowMemory::new(base);
    // Page 3 (ALL) rewritten through the overlay; page 4 (rx) rewritten
    // by write_code; page 5 re-protected to read-only in the overlay; an
    // overlay-only region after the base.
    cow.write_code(B + P, &[0xDD; 8]).unwrap();
    cow.write(B + 3 * P + 0x10, &[0xEE; 8]).unwrap();
    cow.write_code(B + 4 * P + 0x20, &[0xCC; 8]).unwrap();
    cow.protect(B + 5 * P, P as usize, Permission::READ)
        .unwrap();
    cow.map(B + 7 * P, P as usize, rx).unwrap();
    cow.write_code(B + 7 * P, &[0x90; 32]).unwrap();

    let executable = |a: u64| {
        cow.permissions(a)
            .is_ok_and(|p| p.contains(Permission::READ | Permission::EXEC))
    };
    let mut fired = std::collections::BTreeSet::new();
    let mut addr = B - 8;
    while addr < B + 8 * P + 8 {
        for len in 1..=16usize {
            let mut window = [0xA5u8; 16];
            let proved = cow.try_read_execute_window(addr, &mut window[..len]);
            if proved {
                let mut read = [0u8; 16];
                cow.read(addr, &mut read[..len]).unwrap();
                assert_eq!(window[..len], read[..len], "{addr:#x}+{len}");
                assert!(
                    (0..len as u64).all(|k| executable(addr + k)),
                    "{addr:#x}+{len} proved over a byte that is not readable and executable"
                );
                fired.insert((addr - B) / P);
            } else {
                assert_eq!(window, [0xA5; 16], "{addr:#x}+{len}: a refusal wrote");
            }
        }
        // Every byte near a page seam, and a sample of each page's middle.
        let off = (addr + 8 - B) % P;
        addr += if (24..=P - 24).contains(&off) { 61 } else { 1 };
    }
    // Base rx page 0, rewritten pages 1 (rx), 3 (ALL) and 4 (rx), overlay
    // region 7.
    for page in [0, 1, 3, 4, 7] {
        assert!(
            fired.contains(&page),
            "the window never fired in page {page}: {fired:?}"
        );
    }
    // Execute-only and re-protected pages never prove.
    for page in [2, 5] {
        assert!(!fired.contains(&page), "page {page} proved: {fired:?}");
    }
    // The rewritten bytes are the ones proved, not the base's.
    let mut w = [0u8; 8];
    assert!(cow.try_read_execute_window(B + 4 * P + 0x20, &mut w));
    assert_eq!(w, [0xCC; 8]);
    // A window from base page 0 into rewritten page 1 is not the base's to
    // prove, though the base region spans both.
    let mut w = [0xA5u8; 8];
    assert!(!cow.try_read_execute_window(B + P - 4, &mut w));
    assert_eq!(w, [0xA5; 8]);
}
