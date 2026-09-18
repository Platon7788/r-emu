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
use remu64::memory::OwnedMemory;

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
    fn find_module_for_address(&self, _address: u64) -> Option<(String, u64, u64)> {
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

/// The 64-bit environment is unchanged — the same addresses rdex has always
/// used, now stated once in the layout instead of five times in five modules.
#[test]
fn a_64_bit_environment_still_lands_on_the_addresses_it_always_did() {
    let mut executor = FunctionExecutor::new(&FakeProcess {
        architecture: ProcessArchitecture::X64,
    })
    .unwrap();
    executor.install_windows_environment().unwrap();

    assert_eq!(executor.stack_base, 0x0000_7FFF_F000_0000);
    let state = executor.windows_environment().unwrap().state();
    assert_eq!(state.trampolines.base(), 0x0000_7FFE_0000_0000);
    assert_eq!(state.heap.handle(), 0x0000_7FFC_0000_0000);
}
