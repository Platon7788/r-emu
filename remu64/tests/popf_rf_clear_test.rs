//! `POPFD`/`POPFQ` clear `RF`; `PUSHFD`/`PUSHFQ` clear `RF` and `VM` in the
//! image they store; the 16-bit forms of either cannot reach bit 16.
//!
//! SDM Vol. 2B, `POPF/POPFD/POPFQ`, the `CPL > 0` arms of the pseudocode for
//! `OperandSize = 4` and `= 8`, both branches of `CPL > IOPL`: "All
//! non-reserved bits except IF, IOPL, VIP, VIF, VM and RF can be modified;
//! IF, IOPL, VIP, VIF, VM and all reserved bits are unaffected; **RF is
//! cleared**." The `OperandSize = 2` arm is `EFLAGS[15:0] := Pop()`, which
//! stops below bit 16, so the 16-bit pop leaves `RF` as it found it.
//!
//! SDM Vol. 2B, `PUSHF/PUSHFD/PUSHFQ`, Operation: the `OperandSize = 32` arm
//! is `push (EFLAGS AND 00FCFFFFH); (* VM and RF bits are cleared in image
//! stored on the stack *)`, the `OperandSize = 64` arm is `push (RFLAGS AND
//! 00000000_00FCFFFFH)` with the same comment, and the 16-bit arm is
//! `push (EFLAGS); (* Lower 16 bits only *)`. The Description says the same
//! in prose: "the VM and RF flags (bits 16 and 17) are not copied; instead,
//! the values for these flags are cleared in the EFLAGS image stored on the
//! stack." The register file itself is untouched — the mask is on the image.
//!
//! # Why this is a hand-written test and not an oracle case
//!
//! The differential oracle compares what `PUSHF` stores, and `PUSHF` on
//! silicon stores `RF` and `VM` as 0 — `RF` is set by an `IRET`/`RSM` path
//! this engine has no reason to model, `VM` by an `IRET` into virtual-8086
//! mode, and neither by this engine at all. So no image the oracle can build
//! carries bit 16 or 17, and "clear" and "keep" are the same answer through
//! it, for the pop and for the push alike: a POPF handler that kept `RF` was
//! green against the hardware, and so was a PUSHF handler that stored both
//! bits as it found them (hardening wave 2 found it, wave 4 fixed it). The
//! images and register files here are hand-written with the bits set, which
//! is the one store the oracle cannot make, and read directly.
//!
//! The wide POPF case also reads back through the engine's own `PUSHF`, as
//! the brief asked, but that assertion is not the load-bearing one for the
//! pop: `PUSHFD`/`PUSHFQ` now clear bit 16 in the image on their own, so the
//! read-back is green for a POPF handler that kept `RF` — the register file
//! assertion is the one that would still be red. The push's own pin is the
//! `pushf*` tests below, which set the bits in the register file by hand and
//! read the stored image from memory.

use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x2000;
const STACK_TOP: u64 = STACK + 0x800;

/// `RF`, the six status flags, and the hardwired bit 1: the six show the pop
/// *happened* — the bits it does install arrive beside the one it must clear.
const RF: u64 = 1 << 16;
const VM: u64 = 1 << 17;
const STATUS: u64 = 0x8D5;
const IMAGE: u64 = RF | STATUS | 0x2;

/// `push imm32; popf; pushf; pop eax` — one byte sequence, two readings:
/// at bitness 32 it is `push imm32; popfd; pushfd; pop eax`, at bitness 64 it
/// is `push imm32; popfq; pushfq; pop rax`, and the image is sign-extended
/// from the same four bytes either way.
fn pop_wide() -> Vec<u8> {
    let mut bytes = vec![0x68]; // push imm32
    bytes.extend_from_slice(&(IMAGE as u32).to_le_bytes());
    bytes.extend_from_slice(&[0x9D, 0x9C, 0x58]); // popf; pushf; pop eax/rax
    bytes
}

/// `push word imm16; popfw` (`66 68 imm16; 66 9D`): the low 16 bits of the
/// same image, whose bits stop at 15, so the pop can neither set nor clear
/// `RF`.
fn pop_word() -> Vec<u8> {
    let mut bytes = vec![0x66, 0x68]; // push imm16
    bytes.extend_from_slice(&(IMAGE as u16).to_le_bytes());
    bytes.extend_from_slice(&[0x66, 0x9D]); // popfw
    bytes
}

fn engine(mode: EngineMode) -> Engine<OwnedMemory> {
    let mut e = Engine::new(mode);
    e.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    e.memory
        .map(STACK, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    e.reg_write(Register::RSP, STACK_TOP);
    e
}

fn run(e: &mut Engine<OwnedMemory>, insn: &[u8], count: u64) {
    e.memory.write(CODE, insn).unwrap();
    e.emu_start(CODE, CODE + insn.len() as u64, 0, count as usize)
        .expect("the sequence dispatches in this mode");
}

fn wide_pop_clears_rf(mode: EngineMode) {
    let mut e = engine(mode);
    run(&mut e, &pop_wide(), 4);
    let read_back = e.reg_read(Register::RAX);
    assert_eq!(
        read_back & STATUS,
        STATUS,
        "{mode:?}: the status flags in the image were installed, so the pop ran ({read_back:#x})"
    );
    assert_eq!(
        e.cpu.rflags.bits() & RF,
        0,
        "{mode:?}: SDM POPFD/POPFQ pseudocode: RF is cleared, but the register file holds {:#x}",
        e.cpu.rflags.bits()
    );
    assert_eq!(
        read_back & RF,
        0,
        "{mode:?}: PUSHF after the pop read back {read_back:#x} with bit 16 set"
    );
}

/// The `POPFD` reading of the bytes.
#[test]
fn popfd_clears_rf_from_an_image_that_sets_it() {
    wide_pop_clears_rf(EngineMode::Mode32);
}

/// The `POPFQ` reading of the same bytes.
#[test]
fn popfq_clears_rf_from_an_image_that_sets_it() {
    wide_pop_clears_rf(EngineMode::Mode64);
}

/// `POPFW` against a register file that already has `RF` set: the 16-bit
/// image stops at bit 15, so the flag is neither installed nor cleared.
fn word_pop_leaves_rf(mode: EngineMode) {
    let mut e = engine(mode);
    e.cpu.rflags = remu64::Flags::from_bits_retain(e.cpu.rflags.bits() | RF);
    run(&mut e, &pop_word(), 2);
    assert_eq!(
        e.cpu.rflags.bits() & RF,
        RF,
        "{mode:?}: SDM POPF (16-bit) is EFLAGS[15:0] := Pop(); RF is above the image and must survive, register file is {:#x}",
        e.cpu.rflags.bits()
    );
    assert_eq!(
        e.cpu.rflags.bits() & STATUS,
        STATUS,
        "{mode:?}: the 16-bit image's status flags were installed, so the pop ran"
    );
}

#[test]
fn popfw_in_mode32_leaves_rf_alone() {
    word_pop_leaves_rf(EngineMode::Mode32);
}

#[test]
fn popfw_in_mode64_leaves_rf_alone() {
    word_pop_leaves_rf(EngineMode::Mode64);
}

/// The register file `PUSHF*` runs against: `RF` and `VM` set by hand beside
/// the six status flags, IF and the hardwired bit 1. `RF | VM` is what silicon
/// masks out of the image; the rest is what shows the push stored the
/// register and not a constant.
fn seed_rf_and_vm(e: &mut Engine<OwnedMemory>) -> u64 {
    let seeded = e.cpu.rflags.bits() | RF | VM | STATUS;
    e.cpu.rflags = remu64::Flags::from_bits_retain(seeded);
    seeded
}

/// The image the push left at the new stack pointer, `width` bytes of it.
fn stored_image(e: &Engine<OwnedMemory>, width: usize) -> u64 {
    let rsp = e.reg_read(Register::RSP);
    assert_eq!(
        rsp,
        STACK_TOP - width as u64,
        "the push moved the stack pointer by its own width"
    );
    let mut buf = [0u8; 8];
    e.memory.read(rsp, &mut buf[..width]).unwrap();
    u64::from_le_bytes(buf)
}

/// `pushf` (`9C`) at the mode's operand size: `pushfd` at bitness 32,
/// `pushfq` at bitness 64. The image must be the register file with bits 16
/// and 17 cleared and nothing else touched, and the register file must still
/// hold both bits — the SDM masks the image, not the flags.
fn wide_push_clears_rf_and_vm(mode: EngineMode, width: usize) {
    let mut e = engine(mode);
    let seeded = seed_rf_and_vm(&mut e);
    run(&mut e, &[0x9C], 1);
    let image = stored_image(&e, width);
    let expected = (seeded & !(RF | VM)) & (u64::MAX >> (64 - width * 8));
    assert!(
        image == expected,
        "{mode:?}: SDM PUSHFD/PUSHFQ pseudocode is push (EFLAGS AND 00FCFFFFH) -- VM and RF bits are cleared in the image stored on the stack; the register file was {seeded:#x}\n  left: {image:#x}\n right: {expected:#x}"
    );
    assert_eq!(
        e.cpu.rflags.bits() & (RF | VM),
        RF | VM,
        "{mode:?}: PUSHF masks the stored image, not the register file, which now holds {:#x}",
        e.cpu.rflags.bits()
    );
}

#[test]
fn pushfd_clears_rf_and_vm_in_the_stored_image() {
    wide_push_clears_rf_and_vm(EngineMode::Mode32, 4);
}

#[test]
fn pushfq_clears_rf_and_vm_in_the_stored_image() {
    wide_push_clears_rf_and_vm(EngineMode::Mode64, 8);
}

/// `pushfw` (`66 9C`): the 16-bit arm is `push (EFLAGS); (* Lower 16 bits
/// only *)` — the low word as found, and bits 16 and 17 are above the image
/// rather than cleared in it.
fn word_push_stores_the_low_word_as_found(mode: EngineMode) {
    let mut e = engine(mode);
    let seeded = seed_rf_and_vm(&mut e);
    run(&mut e, &[0x66, 0x9C], 1);
    let image = stored_image(&e, 2);
    let expected = seeded & 0xFFFF;
    assert!(
        image == expected,
        "{mode:?}: SDM PUSHF (16-bit) is push (EFLAGS) -- lower 16 bits only, as found; the register file was {seeded:#x}\n  left: {image:#x}\n right: {expected:#x}"
    );
    assert_eq!(
        e.cpu.rflags.bits() & (RF | VM),
        RF | VM,
        "{mode:?}: PUSHFW leaves the register file alone, which now holds {:#x}",
        e.cpu.rflags.bits()
    );
}

#[test]
fn pushfw_in_mode32_stores_the_low_word_as_found() {
    word_push_stores_the_low_word_as_found(EngineMode::Mode32);
}

#[test]
fn pushfw_in_mode64_stores_the_low_word_as_found() {
    word_push_stores_the_low_word_as_found(EngineMode::Mode64);
}
