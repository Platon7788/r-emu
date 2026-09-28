//! `MemoryTrait::stretch_at` (rdex task FUZZ-F1 round 1): what a memory
//! knows about the bytes from an address on without reading them. Every
//! answer is held to the reads it promises: a stretch said to be absent
//! fails every read, one said to be held is mapped.

use std::sync::Arc;

use remu64::Permission;
use remu64::memory::{CowMemory, MemoryTrait, OwnedMemory, Stretch};

const PAGE: u64 = 0x1000;

fn owned() -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory.map(0x10000, 0x2000, Permission::READ).unwrap();
    memory
        .map(0x20000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    memory
}

/// Every address of every stretch answers as the stretch promised.
fn holds_to_its_promises(memory: &dyn MemoryTrait, from: u64, to: u64) {
    let mut at = from;
    while at < to {
        let stretch = memory.stretch_at(at);
        let end = match stretch {
            Stretch::Absent { end } => {
                for page in (at..end.min(to)).step_by(PAGE as usize) {
                    assert!(!memory.is_mapped(page), "{page:#x} said absent");
                }
                end
            }
            Stretch::Held { end } => {
                for page in (at..end.min(to)).step_by(PAGE as usize) {
                    assert!(memory.is_mapped(page), "{page:#x} said held");
                }
                end
            }
            Stretch::Zero { end } => {
                let mut byte = [1u8];
                for page in (at..end.min(to)).step_by(PAGE as usize) {
                    memory.read(page, &mut byte).unwrap();
                    assert_eq!(byte, [0], "{page:#x} said zero");
                }
                end
            }
            other => panic!("an owned memory knows its regions: {other:?} at {at:#x}"),
        };
        assert!(end > at, "a stretch ends above where it was asked");
        at = end;
    }
}

#[test]
fn an_owned_memory_answers_its_regions_and_the_gaps_between() {
    let memory = owned();
    assert_eq!(memory.stretch_at(0), Stretch::Absent { end: 0x10000 });
    assert_eq!(memory.stretch_at(0x10800), Stretch::Held { end: 0x12000 });
    assert_eq!(memory.stretch_at(0x12000), Stretch::Absent { end: 0x20000 });
    assert_eq!(
        memory.stretch_at(0x21000),
        Stretch::Absent { end: u64::MAX }
    );
    holds_to_its_promises(&memory, 0, 0x30000);
}

#[test]
fn a_copy_on_write_memory_cuts_the_bases_answer_at_its_own_pages() {
    let base: Arc<dyn MemoryTrait + Send + Sync> = Arc::new(owned());
    let mut memory = CowMemory::new(base);
    memory.map(0x14000, 0x1000, Permission::READ).unwrap();
    assert_eq!(memory.stretch_at(0x12000), Stretch::Absent { end: 0x14000 });
    assert_eq!(memory.stretch_at(0x14000), Stretch::Held { end: 0x15000 });
    assert_eq!(memory.stretch_at(0x15000), Stretch::Absent { end: 0x20000 });
    assert_eq!(memory.stretch_at(0x10000), Stretch::Held { end: 0x12000 });
    holds_to_its_promises(&memory, 0, 0x30000);
}

#[test]
fn a_memory_that_says_nothing_is_unknown_everywhere() {
    struct Silent(OwnedMemory);
    impl MemoryTrait for Silent {
        fn find_region(&self, addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
            self.0.find_region(addr)
        }
        fn find_region_mut(&mut self, addr: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
            self.0.find_region_mut(addr)
        }
        fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
            self.0.permissions(addr)
        }
        fn map(&mut self, addr: u64, size: usize, perms: Permission) -> remu64::Result<()> {
            self.0.map(addr, size, perms)
        }
        fn unmap(&mut self, addr: u64, size: usize) -> remu64::Result<()> {
            self.0.unmap(addr, size)
        }
        fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> remu64::Result<()> {
            self.0.protect(addr, size, perms)
        }
    }
    let silent = Silent(owned());
    assert_eq!(silent.stretch_at(0x10000), Stretch::Unknown);
    // Through the forwarding impls the owned memory's answer arrives.
    let boxed: Box<dyn MemoryTrait> = Box::new(owned());
    assert_eq!(boxed.stretch_at(0x10000), Stretch::Held { end: 0x12000 });
    let shared: Arc<OwnedMemory> = Arc::new(owned());
    assert_eq!(shared.stretch_at(0x12000), Stretch::Absent { end: 0x20000 });
}
