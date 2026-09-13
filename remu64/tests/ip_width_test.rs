//! The instruction pointer wraps within the mode's width, and the advance that
//! moves it cannot overflow.
//!
//! Two defects lived in the same expression, `rip + len as u64`, at four sites
//! in `engine.rs` (three sequential advances in `step_inner`, plus the running
//! fetch address in `decode_instruction_with_page_boundaries`):
//!
//! 1. **No mask.** `EIP` is 32 bits. An instruction ending at `0x1_0000_0000`
//!    in `Mode32` must advance to `0x0`; the engine advanced to
//!    `0x1_0000_0000`, an address `EIP` cannot hold.
//! 2. **A plain `+`.** At the very top of the address space that panics with
//!    `attempt to add with overflow` in a debug build and wraps silently in a
//!    release one — task 111's `memory.rs` finding in a second module.
//!
//! Every case here maps a **decoy** page where the unfixed engine would land,
//! so the old behaviour is a wrong answer rather than an unmapped fault. An
//! assertion that only separated mapped from unmapped would not separate the
//! two, and the decoy is what makes the injection's red name a value.
//!
//! **None of this is hardware-checked and it cannot be.** `differential/
//! mode32.rs`'s compatibility-mode excursion runs inside the test process, and
//! the process cannot have code mapped at `0xFFFFFFFF` — nor could it survive
//! executing at address zero. The rule is read off the SDM (Vol. 1 §3.5: the
//! instruction pointer is `EIP` in 32-bit mode and `IP` in 16-bit code, where
//! the upper two bytes of `EIP` are not used) rather than measured.
//!
//! The one thing real silicon does that this does *not* model is the code
//! segment limit: on hardware an instruction that runs off the end of the
//! segment raises `#GP`, and a flat 32-bit `CS` ends at `0xFFFFFFFF`. remu64
//! models no descriptor at all — `EngineMode`'s doc comment says so — so the
//! wrap is what is left once the limit is gone, and it is the same answer the
//! architecture gives for the pointer itself.

use remu64::error::AccessKind;
use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};

/// `mov eax, 0xDEADBEEF` — the right answer, written where the wrap lands.
const RIGHT: [u8; 5] = [0xB8, 0xEF, 0xBE, 0xAD, 0xDE];
/// `mov eax, 0x0BADF00D` — the decoy, written where the unfixed engine lands.
const DECOY: [u8; 5] = [0xB8, 0x0D, 0xF0, 0xAD, 0x0B];

fn eax(engine: &Engine<OwnedMemory>) -> u64 {
    engine.reg_read(Register::RAX) & 0xFFFF_FFFF
}

/// A `Mode32` engine with the first page, the last page below 4 GiB, and a
/// decoy page at `0x1_0000_0000` — the address a *non*-wrapping advance
/// reaches.
fn mode32() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode32);
    for base in [0x0u64, 0xFFFF_F000, 0x1_0000_0000] {
        engine.memory.map(base, 0x1000, Permission::ALL).unwrap();
    }
    engine.memory.write_code(0x1_0000_0000, &DECOY).unwrap();
    engine
}

/// The plain case: a one-byte instruction ending exactly at 2^32.
///
/// `NOP` at `0xFFFFFFFF` leaves `EIP` at `0x0`, so the next instruction is the
/// one at address zero. Before the fix `RIP` became `0x1_0000_0000` and the
/// decoy ran.
#[test]
fn mode32_the_sequential_advance_wraps_at_four_gibibytes() {
    let mut engine = mode32();
    engine.memory.write_code(0xFFFF_FFFF, &[0x90]).unwrap();
    engine.memory.write_code(0x0, &RIGHT).unwrap();

    engine.emu_start(0xFFFF_FFFF, 0, 0, 2).unwrap();

    assert_eq!(
        eax(&engine),
        0xDEAD_BEEF,
        "the wrap must reach address zero"
    );
    assert_eq!(engine.cpu.rip, 5, "EIP must be 32 bits wide");
}

/// The fetch loop's own copy of the advance, which is a different site from the
/// three in `step_inner` and needs its own case.
///
/// `mov eax, 0xDEADBEEF` is five bytes placed at `0xFFFFFFFE`: its opcode and
/// first immediate byte are the last two bytes below 4 GiB and its remaining
/// three come from address zero. The decoder asks for a second chunk, and it is
/// that second chunk's address that has to wrap.
///
/// Before the fix the second chunk was fetched from `0x1_0000_0000` and the
/// instruction assembled itself out of the decoy's bytes — `0xF00DB8EF`, which
/// is neither operand and is exactly the shape of silent corruption this
/// project refuses.
#[test]
fn mode32_an_instruction_straddling_the_wrap_fetches_its_tail_from_address_zero() {
    let mut engine = mode32();
    engine.memory.write_code(0xFFFF_FFFE, &RIGHT[..2]).unwrap();
    engine.memory.write_code(0x0, &RIGHT[2..]).unwrap();

    engine.emu_start(0xFFFF_FFFE, 0, 0, 1).unwrap();

    assert_eq!(eax(&engine), 0xDEAD_BEEF, "the tail must come from zero");
    assert_eq!(engine.cpu.rip, 3, "and the advance wraps with it");
}

/// `Mode16`: `IP` is 16 bits, so the wrap is at 64 KiB.
///
/// The same bargain `stack_width`'s `Mode16 => 2` already strikes for `SP`.
/// `Mode16` has no segment base, so this is the whole of what the mode can say
/// about where the next instruction is.
#[test]
fn mode16_the_sequential_advance_wraps_at_sixty_four_kibibytes() {
    let mut engine = Engine::new(EngineMode::Mode16);
    for base in [0x0u64, 0xF000, 0x1_0000] {
        engine.memory.map(base, 0x1000, Permission::ALL).unwrap();
    }
    // `mov ax, 0x5678` at the address a non-wrapping advance reaches.
    engine
        .memory
        .write_code(0x1_0000, &[0xB8, 0x78, 0x56])
        .unwrap();
    engine.memory.write_code(0xFFFF, &[0x90]).unwrap();
    // `mov ax, 0x1234` at the address the wrap reaches.
    engine.memory.write_code(0x0, &[0xB8, 0x34, 0x12]).unwrap();

    engine.emu_start(0xFFFF, 0, 0, 2).unwrap();

    assert_eq!(engine.reg_read(Register::RAX) & 0xFFFF, 0x1234);
    assert_eq!(engine.cpu.rip, 3);
}

/// The guard against over-correcting: `Mode64` must **not** wrap at 4 GiB.
///
/// Without it a fix that masked every mode to 32 bits passes all three cases
/// above. The decoy is at `0x1` — where a 32-bit mask would send a run that is
/// executing at `0x1_0000_0000`.
#[test]
fn mode64_an_advance_above_four_gibibytes_is_not_truncated() {
    let mut engine = Engine::new(EngineMode::Mode64);
    for base in [0x0u64, 0x1_0000_0000] {
        engine.memory.map(base, 0x1000, Permission::ALL).unwrap();
    }
    engine.memory.write_code(0x1, &DECOY).unwrap();
    engine.memory.write_code(0x1_0000_0000, &[0x90]).unwrap();
    engine.memory.write_code(0x1_0000_0001, &RIGHT).unwrap();

    engine.emu_start(0x1_0000_0000, 0, 0, 2).unwrap();

    assert_eq!(eax(&engine), 0xDEAD_BEEF);
    assert_eq!(engine.cpu.rip, 0x1_0000_0006);
}

/// A backing that reports the **last** page of the 64-bit address space mapped,
/// and the first.
///
/// `OwnedMemory` cannot be asked for this: task 111's `region_end` refuses a
/// region whose exclusive end would be 2^64, and says in its doc comment that
/// the refusal is a representation limit rather than an architectural one.
/// `MemoryTrait` is public, though, so a backing that answers for that page is
/// a thing a consumer can write — and the engine must not panic when one does.
struct TopAndBottom {
    top: [u8; 0x1000],
    bottom: [u8; 0x1000],
}

impl TopAndBottom {
    const TOP_BASE: u64 = u64::MAX - 0xFFF;

    fn byte(&self, addr: u64) -> Option<&u8> {
        if addr >= Self::TOP_BASE {
            self.top.get((addr - Self::TOP_BASE) as usize)
        } else if addr < 0x1000 {
            self.bottom.get(addr as usize)
        } else {
            None
        }
    }

    fn slot(&mut self, addr: u64) -> Option<&mut u8> {
        if addr >= Self::TOP_BASE {
            self.top.get_mut((addr - Self::TOP_BASE) as usize)
        } else if addr < 0x1000 {
            self.bottom.get_mut(addr as usize)
        } else {
            None
        }
    }
}

impl MemoryTrait<0x1000> for TopAndBottom {
    fn find_region(&self, _addr: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        if !(0x1000..Self::TOP_BASE).contains(&addr) {
            Ok(Permission::ALL)
        } else {
            Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            })
        }
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
        let mut here = addr;
        for slot in buf.iter_mut() {
            *slot = *self.byte(here).ok_or(EmulatorError::UnmappedMemory {
                address: here,
                size: 1,
                kind: AccessKind::Read,
            })?;
            here = here.wrapping_add(1);
        }
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> remu64::Result<()> {
        let mut here = addr;
        for byte in data {
            *self.slot(here).ok_or(EmulatorError::UnmappedMemory {
                address: here,
                size: 1,
                kind: AccessKind::Write,
            })? = *byte;
            here = here.wrapping_add(1);
        }
        Ok(())
    }

    fn write_code(&mut self, addr: u64, data: &[u8]) -> remu64::Result<()> {
        self.write(addr, data)
    }

    // The two pages are fixed at construction: this backing exists to answer
    // for an address `OwnedMemory` cannot represent, not to be a general one.
    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "TopAndBottom's two pages are fixed".into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "TopAndBottom's two pages are fixed".into(),
        ))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "TopAndBottom's two pages are fixed".into(),
        ))
    }
}

/// The overflow half, and the only case that reaches it.
///
/// A one-byte instruction at `0xFFFF_FFFF_FFFF_FFFF` advances to 2^64. With a
/// plain `+` a debug build panics `attempt to add with overflow` before the
/// next instruction is fetched, and a release build wraps to zero by accident
/// rather than on purpose. **The fetch loop panics too**, one line further on:
/// its old `page_end = page_start + PS` is 2^64 for this page, which is the
/// fifth site of a defect that was reported as three and is here counted as
/// five.
#[test]
fn mode64_an_advance_off_the_top_of_the_address_space_wraps_rather_than_panicking() {
    let memory = TopAndBottom {
        top: [0u8; 0x1000],
        bottom: [0u8; 0x1000],
    };
    let mut engine = Engine::<TopAndBottom, 0x1000>::new_memory(EngineMode::Mode64, memory);
    engine.memory.write_code(u64::MAX, &[0x90]).unwrap();
    engine.memory.write_code(0x0, &RIGHT).unwrap();

    engine.emu_start(u64::MAX, 0, 0, 2).unwrap();

    assert_eq!(engine.reg_read(Register::RAX) & 0xFFFF_FFFF, 0xDEAD_BEEF);
    assert_eq!(engine.cpu.rip, 5);
}
