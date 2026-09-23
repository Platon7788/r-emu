//! Stage 6.2: every address rdex *synthesises* comes from a layout chosen by
//! the guest's architecture, and a 32-bit guest's are all nameable by a 32-bit
//! pointer.
//!
//! The layout's own invariants are asserted in `rdex/src/address_space.rs`,
//! over the whole layout rather than constant by constant. What this file adds
//! is the other end: that the regions actually **mapped into an engine** land
//! where the layout says, so a band that is correct on paper and unused in
//! practice cannot pass.

use anyhow::Result;
use rdex::process_trait::{ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory};
use rdex::{AddressSpaceLayout, FunctionExecutor, ThunkWidth, WindowsEnvironment};
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

/// A process source with nothing in it but an architecture and a TEB — the two
/// things the layout and the engine mode are chosen from.
struct FakeProcess {
    architecture: ProcessArchitecture,
}

impl ProcessTrait for FakeProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        Vec::new()
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> Result<VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> Result<u64> {
        Ok(AddressSpaceLayout::for_architecture(self.architecture)?
            .teb()
            .base)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        self.architecture
    }
}

/// The whole of X6, asserted end to end: a 32-bit guest's emulated imports get
/// addresses a 4-byte IAT slot can hold.
///
/// `ThunkWidth::encode` refuses an address that does not fit, and that refusal
/// stays — this asserts the refusal never has to fire, which is a different
/// claim and the one the layout is for. Every slot is checked, not just the
/// first: the region's *size* is what X6 says must be decided together with its
/// place, and only the last slot's address shows a region that outgrew its
/// band.
#[test]
fn every_trampoline_slot_of_a_32_bit_layout_fits_a_pe32_import_slot() {
    let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
    let mut environment = WindowsEnvironment::for_layout(layout.teb().base, &layout);

    let mut executor = FunctionExecutor::new(&FakeProcess {
        architecture: ProcessArchitecture::X86,
    })
    .unwrap();
    environment
        .state_mut()
        .trampolines
        .install(&mut executor.vm_context.engine)
        .unwrap();

    let capacity = environment.state().trampolines.capacity();
    assert!(
        capacity >= 4096,
        "the measured default is 4096 slots; this table holds {capacity}"
    );

    for index in 0..capacity {
        let address = environment
            .state_mut()
            .trampolines
            .reserve(&format!("Api{index}"), None)
            .unwrap();
        ThunkWidth::Bits32.encode(address).unwrap_or_else(|error| {
            panic!("slot {index} at {address:#x} cannot be stored in a PE32 IAT slot: {error}")
        });
    }
}

/// The regions an installed environment really maps, checked against the width
/// of the guest they were laid out for.
///
/// Asserted over `layout.bands()` rather than band by band, so a band added to
/// the layout later is covered here without this test changing.
#[test]
fn an_installed_32_bit_environment_maps_nothing_a_32_bit_pointer_cannot_name() {
    let mut executor = FunctionExecutor::new(&FakeProcess {
        architecture: ProcessArchitecture::X86,
    })
    .unwrap();
    executor.install_windows_environment().unwrap();

    let layout = *executor.windows_environment().unwrap().layout();
    assert_eq!(layout.architecture(), ProcessArchitecture::X86);

    for band in layout.bands() {
        assert!(
            band.end() <= 0x1_0000_0000,
            "the {} band reaches {:#x}, which a 32-bit guest cannot name",
            band.name,
            band.end()
        );
    }

    let state = executor.windows_environment().unwrap().state();
    assert_eq!(state.trampolines.base(), layout.trampolines().base);
    assert!(
        state.heap.handle() >= layout.heap().base,
        "the heap installed at {:#x}, below its band at {:#x}",
        state.heap.handle(),
        layout.heap().base
    );
    assert!(
        state.heap.handle() < layout.teb().base,
        "the heap's install probe walked out of its band and into the TEB's"
    );

    // The stack the executor mapped for the call is the layout's stack band,
    // not a constant that happens to work at one width.
    assert_eq!(executor.stack_base, layout.stack_top());
    assert!(executor.stack_base <= 0x1_0000_0000);
}

/// The 64-bit environment lands on the addresses rdex has always used, now
/// stated once in the layout instead of five times in five modules — except
/// the stack, which moved from `0x7FFF_F000_0000` (inside the range Windows
/// loads DLLs into) to `0x7000_0000_0000` in wave 6 task BAND.
#[test]
fn a_64_bit_environment_lands_on_the_layouts_addresses() {
    let mut executor = FunctionExecutor::new(&FakeProcess {
        architecture: ProcessArchitecture::X64,
    })
    .unwrap();
    executor.install_windows_environment().unwrap();

    assert_eq!(executor.stack_base, 0x0000_7000_0000_0000);
    let state = executor.windows_environment().unwrap().state();
    assert_eq!(state.trampolines.base(), 0x0000_7FFE_0000_0000);
    assert_eq!(state.heap.handle(), 0x0000_7FFC_0000_0000);
}

// ---------------------------------------------------------------------------
// Wave 6 task BAND: the stack is placed clear of what the process has mapped.
// ---------------------------------------------------------------------------

/// A process source whose memory already holds `mapped` — the shape a dump or
/// a host-placed image gives the executor, without depending on which address
/// this boot's ASLR happened to choose.
struct MappedProcess {
    architecture: ProcessArchitecture,
    mapped: Vec<(u64, u64)>,
}

impl ProcessTrait for MappedProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        Vec::new()
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> Result<VmMemory> {
        let mut memory = OwnedMemory::new();
        for &(base, size) in &self.mapped {
            memory.map(base, size as usize, Permission::READ | Permission::EXEC)?;
        }
        Ok(std::sync::Arc::new(memory))
    }
    fn get_teb_address(&self) -> Result<u64> {
        Ok(AddressSpaceLayout::for_architecture(self.architecture)?
            .teb()
            .base)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        self.architecture
    }
}

/// The four system DLLs `host-oracle-diagnosis.md` found inside the old
/// 64-bit stack band `0x7FFF_E000_0000..0x7FFF_F000_0000`, at the bases and
/// `SizeOfImage`s the host reported for them on 2026-09-23 (read from every
/// process on the host with `Get-Process | % Modules`). Written down, so the
/// test does not depend on where the next boot puts them.
const SYSTEM_DLLS_OF_2026_09_23: [(&str, u64, u64); 4] = [
    ("ntdll.dll", 0x7FFF_E9A8_0000, 0x26_7000),
    ("kernel32.dll", 0x7FFF_E89B_0000, 0xC_9000),
    ("KernelBase.dll", 0x7FFF_E742_0000, 0x3F_1000),
    ("wintrust.dll", 0x7FFF_E6E9_0000, 0x8_1000),
];

fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// The stack `executor` mapped, as `[low, top)`, checked against the layout
/// it reports and against every span in `mapped`.
fn assert_stack_is_clear(executor: &FunctionExecutor<'_>, mapped: &[(u64, u64)]) {
    let band = executor.vm_context.layout.stack();
    assert_eq!(
        executor.stack_base,
        band.end(),
        "stack_base must be the top of the band the layout reports, or exception dispatch and the executor disagree about where the stack is"
    );
    for &(base, size) in mapped {
        assert!(
            !overlaps((band.base, band.end()), (base, base + size)),
            "the stack {:#x}..{:#x} was placed over memory the process already holds at {base:#x}..{:#x}",
            band.base,
            band.end(),
            base + size
        );
    }
}

/// **B1's red.** A 64-bit process whose system DLLs sit where this host's
/// loader put them on 2026-09-23 — inside the band the executor used to map
/// its stack over unconditionally — still gets an executor, whose stack
/// overlaps none of them, and a call runs on it.
#[test]
fn a_process_whose_system_dlls_sit_in_the_old_stack_band_still_gets_an_executor() {
    let code = 0x0000_0001_4000_1000u64;
    let mut mapped: Vec<(u64, u64)> = SYSTEM_DLLS_OF_2026_09_23
        .iter()
        .map(|&(_, base, size)| (base, size))
        .collect();
    mapped.push((code, 0x1000));
    let process = MappedProcess {
        architecture: ProcessArchitecture::X64,
        mapped: mapped.clone(),
    };
    let mut executor = FunctionExecutor::new(&process).unwrap_or_else(|error| {
        panic!(
            "FunctionExecutor::new over a process holding {SYSTEM_DLLS_OF_2026_09_23:x?}: {error:#}"
        )
    });
    assert_stack_is_clear(&executor, &mapped);

    // A `ret` at `code`, run through the executor, pops the return address
    // from the stack it placed: the stack is mapped, not only chosen.
    executor
        .vm_context
        .engine
        .memory
        .write_code(code, &[0xC3])
        .unwrap();
    executor
        .execute_function(code, Vec::new())
        .unwrap_or_else(|error| panic!("a bare `ret` on the placed stack: {error:#}"));
}

/// A process that already holds memory inside the band the layout would
/// choose — whatever that band is — gets a stack moved clear of it, at both
/// widths, and the same process gets the same stack every time and after
/// `reset_for_reuse`, so the placement is a function of the process and not
/// of the run.
#[test]
fn a_process_that_owns_the_default_stack_band_gets_a_stack_moved_clear_of_it() {
    for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
        let default = AddressSpaceLayout::for_architecture(architecture)
            .unwrap()
            .stack();
        // One page in the middle and the band's last page: a search that
        // checked only the ends, or only the middle, is caught by one of them.
        let mapped = vec![
            (default.base + default.size / 2, 0x1000),
            (default.end() - 0x1000, 0x1000),
        ];
        let process = MappedProcess {
            architecture,
            mapped: mapped.clone(),
        };
        let mut executor = FunctionExecutor::new(&process).unwrap_or_else(|error| {
            panic!("{architecture:?}: FunctionExecutor::new over a process holding {mapped:x?}: {error:#}")
        });
        assert_stack_is_clear(&executor, &mapped);
        assert_ne!(
            executor.stack_base,
            default.end(),
            "{architecture:?}: the stack did not move, so this case measured nothing"
        );
        let placed = executor.stack_base;

        let again = FunctionExecutor::new(&process).unwrap();
        assert_eq!(
            again.stack_base, placed,
            "{architecture:?}: the same process got a different stack on a second executor"
        );
        executor.reset_for_reuse().unwrap();
        assert_eq!(executor.stack_base, placed);
        assert_stack_is_clear(&executor, &mapped);

        // The environment's layout names the same stack band as the
        // executor's, because the SEH chain's bounds are read from it.
        executor.install_windows_environment().unwrap();
        let environment_stack = executor.windows_environment().unwrap().layout().stack();
        assert_eq!(
            environment_stack,
            executor.vm_context.layout.stack(),
            "{architecture:?}: the environment's layout and the executor's disagree about the stack"
        );
    }
}

// ---------------------------------------------------------------------------
// Wave 6 task BAND, fix round 1.
// ---------------------------------------------------------------------------

/// **Fix round 1, item 1's red.** The public way to build an environment for
/// a process — the one the heap's and the trampolines' refusals send a caller
/// to, and the one `ExecutionController::with_environment` takes — lays the
/// stack out where the executor put it, not where the layout would have
/// preferred it. Otherwise the `FS:[0]` chain is bounded by a band nothing is
/// mapped in.
#[test]
fn an_environment_built_from_the_process_has_the_executors_stack() {
    for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
        let default = AddressSpaceLayout::for_architecture(architecture)
            .unwrap()
            .stack();
        let process = MappedProcess {
            architecture,
            mapped: vec![(default.base + default.size / 2, 0x1000)],
        };
        let executor = FunctionExecutor::new(&process).unwrap();
        let environment = WindowsEnvironment::from_process(&process).unwrap();
        assert_eq!(
            environment.layout().stack(),
            executor.vm_context.layout.stack(),
            "{architecture:?}: WindowsEnvironment::from_process and FunctionExecutor::new disagree about where the stack is"
        );
        assert_ne!(
            executor.vm_context.layout.stack(),
            default,
            "{architecture:?}: the stack did not move, so this case measured nothing"
        );
    }
}

/// Guest memory that answers **byte-exact** regions — a dump's shape, where a
/// captured range need not start on a page — and counts how many times it
/// was asked whether an address is mapped.
struct ByteExactMemory {
    regions: Vec<(u64, u64)>,
    probes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl MemoryTrait for ByteExactMemory {
    fn find_region(&self, _addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
        None
    }
    fn find_region_mut(&mut self, _addr: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.probes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let index = self.regions.partition_point(|&(start, _)| start <= addr);
        if index > 0 && addr < self.regions[index - 1].1 {
            Ok(Permission::READ)
        } else {
            Err(remu64::EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: remu64::AccessKind::Read,
            })
        }
    }
    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }
    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }
    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(remu64::EmulatorError::InvalidArgument("read-only".into()))
    }
}

/// A 64-bit process over [`ByteExactMemory`] that reports its regions as its
/// captured ranges, the way `MinidumpLoader` does.
struct DumpShapedProcess {
    regions: Vec<(u64, u64)>,
    probes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl ProcessTrait for DumpShapedProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        Vec::new()
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> Result<VmMemory> {
        Ok(std::sync::Arc::new(ByteExactMemory {
            regions: self.regions.clone(),
            probes: std::sync::Arc::clone(&self.probes),
        }))
    }
    fn get_teb_address(&self) -> Result<u64> {
        Ok(
            AddressSpaceLayout::for_architecture(ProcessArchitecture::X64)?
                .teb()
                .base,
        )
    }
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        self.regions.clone()
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        ProcessArchitecture::X64
    }
}

/// **Fix round 1, items 3 and 4, the shadowing half.** A captured range that
/// starts and ends inside one page is invisible to a probe of the page's
/// first byte, and the stack used to be mapped straight over it — which in a
/// copy-on-write overlay means the dump's bytes there read as the stack's
/// from then on.
#[test]
fn a_captured_range_inside_one_page_is_not_shadowed_by_the_stack() {
    let preferred = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64)
        .unwrap()
        .stack();
    let page = preferred.base + preferred.size / 2;
    let region = (page + 0x800, page + 0xC00);
    let process = DumpShapedProcess {
        regions: vec![region],
        probes: Default::default(),
    };
    let executor = FunctionExecutor::new(&process).unwrap();
    let stack = executor.vm_context.layout.stack();
    assert!(
        stack.end() <= region.0 || region.1 <= stack.base,
        "the stack {:#x}..{:#x} was mapped over the captured range {:#x}..{:#x}",
        stack.base,
        stack.end(),
        region.0,
        region.1
    );
}

/// **Fix round 1, items 3 and 4, the cost half.** One captured page every
/// 128 MiB for 16 GiB below the preferred top leaves no 256 MiB gap until
/// the bottom of that run. Placing the stack is a walk over the 128 ranges,
/// and asks the memory about no more pages than one stack's worth, where a
/// page-by-page search asks about every page it walks past.
#[test]
fn placing_the_stack_past_many_sparse_regions_costs_regions_not_pages() {
    let preferred = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64)
        .unwrap()
        .stack();
    let regions: Vec<(u64, u64)> = (1..=128u64)
        .rev()
        .map(|index| {
            let start = preferred.end() - index * 0x0800_0000;
            (start, start + 0x1000)
        })
        .collect();
    let lowest = regions[0].0;
    let probes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let process = DumpShapedProcess {
        regions,
        probes: std::sync::Arc::clone(&probes),
    };
    let context = rdex::VMContext::new(&process).unwrap();
    let stack = context.layout.stack();
    assert!(
        stack.end() <= lowest,
        "the stack {:#x}..{:#x} is not below the lowest region {lowest:#x}",
        stack.base,
        stack.end()
    );
    let asked = probes.load(std::sync::atomic::Ordering::Relaxed);
    let one_stack = preferred.size / 0x1000;
    assert!(
        asked <= one_stack,
        "placing the stack asked about {asked} pages; one stack is {one_stack}, so the search walked page by page past the regions it had been told about"
    );
}
