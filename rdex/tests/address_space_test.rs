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
    // Since H10 `VMContext::new` places the heap and the trampolines too, and
    // each asks about its own final candidate's pages once: the bound is one
    // of each band, not one stack.
    let one_stack = preferred.size / 0x1000;
    let one_of_each = one_stack
        + context.layout.heap().size.div_ceil(0x1000)
        + context.layout.trampolines().size.div_ceil(0x1000);
    assert!(
        asked <= one_of_each,
        "placing the stack, heap and trampolines asked about {asked} pages; one of each band is {one_of_each} (the stack alone {one_stack}), so a search walked page by page past the regions it had been told about"
    );
}

// ---------------------------------------------------------------------------
// H10: the heap and the trampolines are placed clear of what the process has
// mapped, the way the stack is (docs/plans/hardening.md §H10).
// ---------------------------------------------------------------------------

const MIB: u64 = 0x10_0000;

/// What `GetProcessHeap` answers, asked by running its trampoline as the
/// function under test — the value a guest would get, not the allocator's own
/// field.
fn get_process_heap(executor: &mut FunctionExecutor<'_>) -> u64 {
    let trampoline = executor
        .windows_environment()
        .expect("the environment is installed")
        .trampoline("GetProcessHeap")
        .expect("GetProcessHeap is registered by default");
    executor
        .execute_function(trampoline, Vec::new())
        .unwrap_or_else(|error| panic!("calling GetProcessHeap: {error:#}"));
    executor.get_return_value()
}

/// `band` overlaps none of `mapped` (`(base, size)` pairs).
fn assert_band_is_clear(band: rdex::Band, mapped: &[(u64, u64)], what: &str) {
    for &(base, size) in mapped {
        assert!(
            !overlaps((band.base, band.end()), (base, base + size)),
            "{what}: the {} band {:#x}..{:#x} was placed over memory the process holds at {base:#x}..{:#x}",
            band.name,
            band.base,
            band.end(),
            base + size
        );
    }
}

/// Install the environment over `process` and check that the heap and the
/// trampolines it installed are the bands the executor's layout names, clear
/// of `mapped`, and that `GetProcessHeap` hands back the placed heap's base.
/// Returns the executor's layout.
fn install_and_check_placement(process: &MappedProcess, what: &str) -> AddressSpaceLayout {
    let mut executor = FunctionExecutor::new(process)
        .unwrap_or_else(|error| panic!("{what}: FunctionExecutor::new: {error:#}"));
    executor
        .install_windows_environment()
        .unwrap_or_else(|error| panic!("{what}: install_windows_environment: {error:#}"));
    let layout = executor.vm_context.layout;
    let environment = executor.windows_environment().unwrap();
    assert_eq!(
        *environment.layout(),
        layout,
        "{what}: the environment's layout and the executor's disagree"
    );
    let state = environment.state();
    assert_eq!(
        state.heap.handle(),
        layout.heap().base,
        "{what}: the heap was installed somewhere other than the band the layout names, so layout.heap() does not say what is mapped"
    );
    assert_eq!(
        state.trampolines.base(),
        layout.trampolines().base,
        "{what}: the trampolines were installed somewhere other than the band the layout names"
    );
    assert_band_is_clear(layout.heap(), &process.mapped, what);
    assert_band_is_clear(layout.trampolines(), &process.mapped, what);
    assert_band_is_clear(layout.stack(), &process.mapped, what);
    assert_eq!(
        get_process_heap(&mut executor),
        layout.heap().base,
        "{what}: GetProcessHeap must return the placed heap's base"
    );
    layout
}

/// **H10's red, the heap.** A 64-bit process whose memory covers the heap's
/// preferred base for 65 MiB — one more than `HeapAllocator::install`'s 64
/// one-MiB retries reach — used to be refused by `install_windows_environment`.
/// It now gets a heap placed clear of that memory, and `GetProcessHeap`
/// returns the placed base.
#[test]
fn a_64_bit_heap_base_covered_for_65_mib_gets_a_heap_placed_clear_of_it() {
    let default = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
    let process = MappedProcess {
        architecture: ProcessArchitecture::X64,
        mapped: vec![(default.heap().base, 65 * MIB)],
    };
    let layout = install_and_check_placement(&process, "x64, heap base covered for 65 MiB");
    assert_ne!(
        layout.heap(),
        default.heap(),
        "the heap did not move, so this case measured nothing"
    );
}

/// **H10's red, the trampolines.** The same over the trampoline region's base
/// for 17 MiB — one more than `Trampolines::install`'s 256 steps of 64 KiB.
#[test]
fn a_64_bit_trampoline_base_covered_for_17_mib_gets_trampolines_placed_clear_of_it() {
    let default = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
    let process = MappedProcess {
        architecture: ProcessArchitecture::X64,
        mapped: vec![(default.trampolines().base, 17 * MIB)],
    };
    let layout = install_and_check_placement(&process, "x64, trampoline base covered for 17 MiB");
    assert_ne!(
        layout.trampolines(),
        default.trampolines(),
        "the trampolines did not move, so this case measured nothing"
    );
}

/// The synthetic bands of `default` a placed heap or trampoline region must
/// never land in.
fn assert_clear_of_the_neighbouring_bands(
    placed: rdex::Band,
    default: &AddressSpaceLayout,
    what: &str,
) {
    for band in [default.teb(), default.peb(), default.virtual_alloc()] {
        assert!(
            !overlaps((placed.base, placed.end()), (band.base, band.end())),
            "{what}: the {} band {:#x}..{:#x} landed in the {} band {:#x}..{:#x}",
            placed.name,
            placed.base,
            placed.end(),
            band.name,
            band.base,
            band.end()
        );
    }
}

/// **H10, 32 bits.** Memory covering the 32-bit heap base for 65 MiB covers
/// the TEB, PEB and trampoline bands above it too, and runs into the
/// `VirtualAlloc` band. Both the heap and the trampolines are placed below
/// that memory, and neither lands in a neighbouring band.
#[test]
fn a_32_bit_heap_base_covered_beyond_the_retry_is_placed_below_it_and_out_of_every_band() {
    let default = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
    let covered = (default.heap().base, 65 * MIB);
    let process = MappedProcess {
        architecture: ProcessArchitecture::X86,
        mapped: vec![covered],
    };
    let layout = install_and_check_placement(&process, "x86, heap base covered for 65 MiB");
    for placed in [layout.heap(), layout.trampolines()] {
        assert!(
            placed.end() <= covered.0,
            "the {} band {:#x}..{:#x} is not below the memory at {:#x}",
            placed.name,
            placed.base,
            placed.end(),
            covered.0
        );
        assert_clear_of_the_neighbouring_bands(placed, &default, "x86, 65 MiB");
    }
}

/// **H10, 32 bits, the retry's walk.** Two MiB over the 32-bit heap base: the
/// old one-MiB retry stepped from `0x7000_0000` to `0x7010_0000` to
/// `0x7020_0000` — the synthetic TEB's band, which nothing had mapped, so the
/// heap was installed there. The placement steps over every band.
#[test]
fn a_32_bit_heap_moved_off_its_base_never_lands_in_the_teb_band() {
    let default = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap();
    let process = MappedProcess {
        architecture: ProcessArchitecture::X86,
        mapped: vec![(default.heap().base, 2 * MIB)],
    };
    let layout = install_and_check_placement(&process, "x86, heap base covered for 2 MiB");
    assert_clear_of_the_neighbouring_bands(layout.heap(), &default, "x86, 2 MiB");
    assert_clear_of_the_neighbouring_bands(layout.trampolines(), &default, "x86, 2 MiB");
}

/// `WindowsEnvironment::from_process` — the public way in for a caller who
/// builds the environment itself — places the heap and the trampolines where
/// the executor does.
#[test]
fn an_environment_built_from_the_process_has_the_executors_heap_and_trampolines() {
    for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
        let default = AddressSpaceLayout::for_architecture(architecture).unwrap();
        // At 32 bits the heap's 65 MiB already covers the trampolines.
        let mut mapped = vec![(default.heap().base, 65 * MIB)];
        if architecture == ProcessArchitecture::X64 {
            mapped.push((default.trampolines().base, 17 * MIB));
        }
        let process = MappedProcess {
            architecture,
            mapped,
        };
        let executor = FunctionExecutor::new(&process).unwrap();
        let environment = WindowsEnvironment::from_process(&process).unwrap();
        let layout = executor.vm_context.layout;
        assert_eq!(
            *environment.layout(),
            layout,
            "{architecture:?}: WindowsEnvironment::from_process and FunctionExecutor::new disagree"
        );
        assert_eq!(
            environment.state().heap.handle(),
            layout.heap().base,
            "{architecture:?}: the environment's heap is not the layout's"
        );
        assert_eq!(
            environment.state().trampolines.base(),
            layout.trampolines().base,
            "{architecture:?}: the environment's trampolines are not the layout's"
        );
        assert_ne!(layout.heap(), default.heap(), "{architecture:?}");
        assert_ne!(
            layout.trampolines(),
            default.trampolines(),
            "{architecture:?}"
        );
    }
}

/// A process whose account of itself is random: captured ranges and modules
/// scattered over the bands the layout prefers, byte-exact and unaligned,
/// with nothing in its memory (so only the account can keep a band off them).
struct RandomProcess {
    architecture: ProcessArchitecture,
    captured: Vec<(u64, u64)>,
    modules: Vec<ModuleInfo>,
}

impl ProcessTrait for RandomProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        self.modules.clone()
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
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        self.captured.clone()
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        self.architecture
    }
}

/// SplitMix64, so every case is reproducible from its index.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// **H10, the property.** Over 512 random processes at both widths — up to
/// twelve spans each, half captured ranges and half modules, each starting
/// within 96 MiB of a band the layout prefers (stack, heap, TEB, PEB or
/// trampolines) at any byte, and up to 80 MiB long — the placed stack, heap
/// and trampolines overlap none of the spans and none of each other or any
/// other band, and `VMContext::new` places exactly what the public
/// `with_*_placed` calls do, in the same order.
#[test]
fn placed_bands_never_overlap_the_process_or_each_other() {
    let mut moved = [0usize; 3];
    for case in 0..512u64 {
        let mut random = SplitMix64(case);
        let architecture = if case % 2 == 0 {
            ProcessArchitecture::X64
        } else {
            ProcessArchitecture::X86
        };
        let default = AddressSpaceLayout::for_architecture(architecture).unwrap();
        let targets = [
            default.stack(),
            default.heap(),
            default.teb(),
            default.peb(),
            default.trampolines(),
        ];
        let ceiling = match architecture {
            ProcessArchitecture::X86 => 0x7FFE_0000u64,
            _ => 0x0000_8000_0000_0000u64,
        };
        let mut captured = Vec::new();
        let mut modules = Vec::new();
        for index in 0..=random.below(12) {
            let target = targets[random.below(targets.len() as u64) as usize];
            let start = (target.base + random.below(192 * MIB))
                .saturating_sub(96 * MIB)
                .min(ceiling - 1);
            let length = 1 + random.below(80 * MIB);
            let end = (start + length).min(ceiling);
            if random.below(2) == 0 {
                captured.push((start, end));
            } else {
                modules.push(ModuleInfo {
                    name: format!("module{index}.dll"),
                    base_address: start,
                    size: end - start,
                    path: None,
                });
            }
        }
        let process = RandomProcess {
            architecture,
            captured,
            modules,
        };
        let spans: Vec<(u64, u64)> = process
            .captured
            .iter()
            .copied()
            .chain(
                process
                    .modules
                    .iter()
                    .map(|module| (module.base_address, module.base_address + module.size)),
            )
            .collect();

        let context = rdex::VMContext::new(&process)
            .unwrap_or_else(|error| panic!("case {case} {architecture:?} {spans:x?}: {error:#}"));
        let layout = context.layout;
        let public = default
            .with_stack_placed(&process, |_| false)
            .and_then(|layout| layout.with_heap_placed(&process, |_| false))
            .and_then(|layout| layout.with_trampolines_placed(&process, |_| false))
            .unwrap();
        assert_eq!(
            layout, public,
            "case {case}: VMContext::new and the public placements disagree"
        );

        for (slot, placed) in [layout.stack(), layout.heap(), layout.trampolines()]
            .into_iter()
            .enumerate()
        {
            if placed != targets[[0, 1, 4][slot]] {
                moved[slot] += 1;
            }
            for &span in &spans {
                assert!(
                    !overlaps((placed.base, placed.end()), span),
                    "case {case} {architecture:?}: the {} band {:#x}..{:#x} overlaps {:#x}..{:#x}; spans {spans:x?}",
                    placed.name,
                    placed.base,
                    placed.end(),
                    span.0,
                    span.1
                );
            }
            for other in layout.bands() {
                if other == placed {
                    continue;
                }
                assert!(
                    !overlaps((placed.base, placed.end()), (other.base, other.end())),
                    "case {case} {architecture:?}: the {} band overlaps the {} band",
                    placed.name,
                    other.name
                );
            }
        }
    }
    // The property is only worth something if the cases move the bands.
    for (name, count) in ["stack", "heap", "trampolines"].into_iter().zip(moved) {
        assert!(
            count >= 64,
            "only {count} of 512 cases moved the {name}, so the property was barely exercised"
        );
    }
}

/// Rule 3's guard for the modules half of the account: a process whose only
/// word about the heap's and the trampolines' bands is a **module** there —
/// no captured range, nothing in its memory — still gets both moved off it.
#[test]
fn a_module_over_the_heap_and_trampolines_moves_both() {
    for architecture in [ProcessArchitecture::X64, ProcessArchitecture::X86] {
        let default = AddressSpaceLayout::for_architecture(architecture).unwrap();
        let modules = [default.heap(), default.trampolines()]
            .into_iter()
            .map(|band| ModuleInfo {
                name: format!("over_{}.dll", band.name),
                base_address: band.base + 0x10,
                size: 0x20,
                path: None,
            })
            .collect();
        let process = RandomProcess {
            architecture,
            captured: Vec::new(),
            modules,
        };
        let layout = rdex::VMContext::new(&process).unwrap().layout;
        for (placed, preferred) in [
            (layout.heap(), default.heap()),
            (layout.trampolines(), default.trampolines()),
        ] {
            assert_ne!(
                placed, preferred,
                "{architecture:?}: the {} band stayed on a module",
                placed.name
            );
            assert!(
                placed.end() <= preferred.base,
                "{architecture:?}: {placed:x?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// H10 fix round 1: the retry net (M3) and two more cost and refusal cases (M4).
// ---------------------------------------------------------------------------

/// **M3, the net that keeps its band.** Memory mapped over the placed heap
/// and trampolines *after* `VMContext::new` placed them is the one case
/// `install`'s retry still decides. It moves each one region up — into free
/// space here — and the layout adopts where it went, so `layout.heap()`,
/// `layout.trampolines()`, the executor's layout and `GetProcessHeap` all
/// name what is mapped.
#[test]
fn memory_mapped_over_the_bands_after_placement_is_stepped_over_and_the_layout_follows() {
    let mut executor = FunctionExecutor::new(&FakeProcess {
        architecture: ProcessArchitecture::X64,
    })
    .unwrap();
    let placed = executor.vm_context.layout;
    for band in [placed.heap(), placed.trampolines()] {
        executor
            .vm_context
            .engine
            .memory
            .map(band.base, 0x1000, Permission::READ)
            .unwrap();
    }
    executor.install_windows_environment().unwrap();

    let environment = executor.windows_environment().unwrap();
    let layout = *environment.layout();
    let state = environment.state();
    assert_eq!(state.heap.handle(), placed.heap().base + placed.heap().size);
    assert_eq!(
        state.trampolines.base(),
        placed.trampolines().base + placed.trampolines().size
    );
    assert_eq!(layout.heap().base, state.heap.handle());
    assert_eq!(layout.trampolines().base, state.trampolines.base());
    assert_eq!(
        executor.vm_context.layout, layout,
        "the executor's layout must follow the environment's once the net has moved a band"
    );
    let handle = layout.heap().base;
    assert_eq!(get_process_heap(&mut executor), handle);
}

/// **M3, the net that would walk into a band.** At 32 bits the retry steps a
/// heap whose band was mapped over for 2 MiB from `0x7000_0000` to
/// `0x7020_0000`, the synthetic TEB's band. That is refused, naming the band
/// and the escape hatch, instead of installed.
#[test]
fn a_net_move_into_another_band_is_refused_naming_it() {
    let mut executor = FunctionExecutor::new(&FakeProcess {
        architecture: ProcessArchitecture::X86,
    })
    .unwrap();
    let heap = executor.vm_context.layout.heap();
    executor
        .vm_context
        .engine
        .memory
        .map(heap.base, 2 * MIB as usize, Permission::READ)
        .unwrap();
    let error = match executor.install_windows_environment() {
        Ok(_) => panic!("the retry landed the heap in the TEB band and was installed"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("synthetic TEB"), "said: {error}");
    assert!(error.contains("with_heap_region"), "said: {error}");

    // Fix round 2, N2: the region the retry mapped before the refusal is
    // gone, so a stray pointer into the TEB band still faults, and a second
    // install makes the same move and gets the same refusal.
    let teb = executor.vm_context.layout.teb();
    assert!(
        !executor.vm_context.engine.memory.is_mapped(teb.base),
        "the refused heap region at {:#x} is still mapped",
        teb.base
    );
    let again = match executor.install_windows_environment() {
        Ok(_) => panic!("the second install was accepted"),
        Err(error) => format!("{error:#}"),
    };
    assert_eq!(again, error);
}

/// **Fix round 2, N2 and N3, the trampolines.** Eleven MiB mapped over the
/// placed 32-bit trampoline band after placement: the retry, 64 KiB at a
/// time, stops at `0x70F0_0000`, a region ending `0xF_0000` bytes under the
/// `VirtualAlloc` band at `0x7100_0000` — inside the guard a moved band
/// keeps. `validate` would accept it (nothing overlaps); the adoption
/// refuses it naming the guard, and the 64 KiB of `INT3` the retry wrote
/// there is unmapped.
#[test]
fn a_net_move_inside_the_guard_is_refused_and_its_trampolines_are_unmapped() {
    let mut executor = FunctionExecutor::new(&FakeProcess {
        architecture: ProcessArchitecture::X86,
    })
    .unwrap();
    let layout = executor.vm_context.layout;
    let trampolines = layout.trampolines();
    let covered = layout.virtual_alloc().base - 0x10_0000 - trampolines.base;
    executor
        .vm_context
        .engine
        .memory
        .map(trampolines.base, covered as usize, Permission::READ)
        .unwrap();
    let error = match executor.install_windows_environment() {
        Ok(_) => panic!("the retry's move inside the guard was adopted"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("guard"), "said: {error}");
    assert!(error.contains("VirtualAlloc"), "said: {error}");
    assert!(error.contains("with_trampoline_base"), "said: {error}");
    let landed = trampolines.base + covered;
    assert!(
        !executor.vm_context.engine.memory.is_mapped(landed),
        "the refused trampoline region at {landed:#x} is still mapped"
    );
}

/// **Fix round 2, N3, the heap.** A 64-bit heap already displaced to one
/// guard under the `VirtualAlloc` band, then mapped over after placement: the
/// retry's first step would end it flush against the first address
/// `VirtualAlloc(NULL)` hands out. That is refused naming the guard, not
/// adopted, and the region is unmapped.
#[test]
fn a_net_move_of_a_displaced_heap_flush_against_virtual_alloc_is_refused() {
    let default = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
    let process = MappedProcess {
        architecture: ProcessArchitecture::X64,
        mapped: vec![(default.heap().base, 0x1000)],
    };
    let mut executor = FunctionExecutor::new(&process).unwrap();
    let heap = executor.vm_context.layout.heap();
    assert_eq!(heap.end(), default.virtual_alloc().base - 0x10_0000);
    executor
        .vm_context
        .engine
        .memory
        .map(heap.base, 0x1000, Permission::READ)
        .unwrap();
    let error = match executor.install_windows_environment() {
        Ok(_) => panic!("the heap was adopted flush against the VirtualAlloc band"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("guard"), "said: {error}");
    assert!(error.contains("VirtualAlloc"), "said: {error}");
    assert!(error.contains("with_heap_region"), "said: {error}");
    assert!(!executor.vm_context.engine.memory.is_mapped(heap.end()));
}

/// **M4, cost with the heap displaced.** One captured page every MiB for
/// 256 MiB under the slot a displaced heap would take (one guard under the
/// `VirtualAlloc` band), plus one page on the heap's base and one on the
/// trampolines': the heap walks past all 256 ranges and the trampolines move
/// too, and the memory is asked about no more pages than one of each band's
/// final candidate.
#[test]
fn placing_a_displaced_heap_past_many_sparse_regions_costs_regions_not_pages() {
    const GUARD: u64 = 0x10_0000; // `PLACEMENT_GUARD`, private to rdex.
    let preferred = AddressSpaceLayout::for_architecture(ProcessArchitecture::X64).unwrap();
    let slot_top = preferred.virtual_alloc().base - GUARD;
    let mut regions: Vec<(u64, u64)> = (1..=256u64)
        .rev()
        .map(|index| {
            let start = slot_top - index * MIB;
            (start, start + 0x1000)
        })
        .collect();
    let lowest = regions[0].0;
    regions.push((preferred.heap().base, preferred.heap().base + 0x1000));
    regions.push((
        preferred.trampolines().base,
        preferred.trampolines().base + 0x1000,
    ));
    regions.sort_unstable();
    let probes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let process = DumpShapedProcess {
        regions,
        probes: std::sync::Arc::clone(&probes),
    };
    let context = rdex::VMContext::new(&process).unwrap();
    let layout = context.layout;
    assert!(
        layout.heap().end() <= lowest,
        "the heap {:#x}..{:#x} is not below the lowest region {lowest:#x}",
        layout.heap().base,
        layout.heap().end()
    );
    assert_ne!(layout.trampolines(), preferred.trampolines());
    let asked = probes.load(std::sync::atomic::Ordering::Relaxed);
    let one_of_each = (layout.stack().size
        + layout.heap().size.div_ceil(0x1000) * 0x1000
        + layout.trampolines().size.div_ceil(0x1000) * 0x1000)
        / 0x1000;
    assert!(
        asked <= one_of_each,
        "placing the bands asked about {asked} pages; one of each band is {one_of_each}, so a search walked page by page past the regions it had been told about"
    );
}

/// **M4, no room through `VMContext::new`.** A 32-bit process whose captured
/// ranges cover everything from the conventional image base up through the
/// heap's band leaves the heap nowhere: the executor is refused, and the
/// refusal says which placement failed, naming the band and the floor.
#[test]
fn a_process_that_leaves_the_heap_no_room_is_refused_by_vm_context_naming_it() {
    let process = RandomProcess {
        architecture: ProcessArchitecture::X86,
        captured: vec![(0x40_0000, 0x7010_0000)],
        modules: Vec::new(),
    };
    let error = match rdex::VMContext::new(&process) {
        Ok(_) => panic!("nothing between the floor and the heap's band is free"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("placing the guest heap"), "said: {error}");
    assert!(error.contains("no room"), "said: {error}");
    assert!(error.contains("0x401000"), "said: {error}");
}
