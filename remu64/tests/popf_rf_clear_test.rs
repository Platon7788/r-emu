//! `POPFD`/`POPFQ` clear `RF`; `POPFW` cannot reach it.
//!
//! SDM Vol. 2B, `POPF/POPFD/POPFQ`, the `CPL > 0` arms of the pseudocode for
//! `OperandSize = 4` and `= 8`, both branches of `CPL > IOPL`: "All
//! non-reserved bits except IF, IOPL, VIP, VIF, VM and RF can be modified;
//! IF, IOPL, VIP, VIF, VM and all reserved bits are unaffected; **RF is
//! cleared**." The `OperandSize = 2` arm is `EFLAGS[15:0] := Pop()`, which
//! stops below bit 16, so the 16-bit pop leaves `RF` as it found it.
//!
//! # Why this is a hand-written test and not an oracle case
//!
//! The differential oracle compares what `PUSHF` stores after the pop, and
//! `PUSHF` on silicon stores `RF` as 0 — the flag is set by an `IRET`/`RSM`
//! path this engine has no reason to model, and never by this engine at all.
//! So no image the oracle can build carries bit 16, and "clear `RF`" and
//! "keep `RF`" are the same answer through it: a POPF handler that kept `RF`
//! was green against the hardware. The image here is hand-written with bit 16
//! set, which is the one store the oracle cannot make, and the register file
//! is read directly. The wide case also reads back through the engine's own
//! `PUSHF`, as the brief asked, but that assertion is not the load-bearing
//! one: this engine's `PUSHF` stores bit 16 as it finds it, where silicon's
//! `PUSHFD`/`PUSHFQ` store `RF` and `VM` as 0 whatever the register holds
//! (SDM `PUSHF`, Description) — a `PUSHF` brought onto the SDM's rule would
//! make that read-back green for a handler that kept `RF`, and the register
//! file assertion is the one that would still be red.

use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x2000;
const STACK_TOP: u64 = STACK + 0x800;

/// `RF`, the six status flags, and the hardwired bit 1: the six show the pop
/// *happened* — the bits it does install arrive beside the one it must clear.
const RF: u64 = 1 << 16;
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
