//! The `PREFETCH` family: `PREFETCH`, `PREFETCHW`, `PREFETCHWT1`,
//! `PREFETCHT0`, `PREFETCHT1`, `PREFETCHT2` and `PREFETCHNTA`.
//!
//! Every one of them is a hint with no architectural effect, so there is
//! nothing for the differential oracle to compare: hardware and remu64 agree
//! trivially because neither changes anything a case could read. What is worth
//! pinning is exactly the two things a hint can still get wrong, and both are
//! things this engine did get wrong before — one by refusing the instruction
//! outright, the other by turning a bad address into a halted run.
//!
//! Reference semantics (Intel SDM Vol. 2, "PREFETCHh" and "PREFETCHW"):
//!
//! * The instruction is a *hint*. It "does not affect program behavior", sets
//!   no flags and writes no register.
//! * "Prefetches from a non-writeback memory type" and prefetches of addresses
//!   that are invalid or otherwise unusable "are ignored" — the instruction
//!   does not fault, does not signal, and does not raise #PF or #GP. An
//!   emulator with no cache hierarchy is the limiting case of a hint that
//!   cannot be honoured, so a no-op is the architecture's own answer here and
//!   not an approximation of one.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;
/// Deliberately never mapped.
const UNMAPPED: u64 = 0x7FFF_0000_0000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x1_0000);
    engine
}

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    f(&mut a).expect("assemble");
    a.assemble(CODE).expect("encode")
}

/// Every encoding in the family, by the name the SDM gives it.
#[allow(clippy::type_complexity)]
fn family() -> Vec<(
    &'static str,
    fn(&mut CodeAssembler) -> Result<(), IcedError>,
)> {
    vec![
        ("prefetch", |a| a.prefetch(byte_ptr(rax))),
        ("prefetchw", |a| a.prefetchw(byte_ptr(rax))),
        ("prefetchwt1", |a| a.prefetchwt1(byte_ptr(rax))),
        ("prefetcht0", |a| a.prefetcht0(byte_ptr(rax))),
        ("prefetcht1", |a| a.prefetcht1(byte_ptr(rax))),
        ("prefetcht2", |a| a.prefetcht2(byte_ptr(rax))),
        ("prefetchnta", |a| a.prefetchnta(byte_ptr(rax))),
    ]
}

/// The whole family dispatches, and each one leaves the machine exactly as it
/// found it. Plain `PREFETCH` is the one this exists for: it shares its `0F 0D`
/// opcode with `PREFETCHW` and had no dispatch arm at all, so a trace
/// containing one halted on it.
#[test]
fn every_form_dispatches_and_changes_nothing() {
    for (name, encode) in family() {
        let mut engine = engine();
        engine.reg_write(Register::RAX, DATA);
        engine.reg_write(Register::RBX, 0x1234_5678_9ABC_DEF0);
        engine.xmm_write(Register::XMM0, 0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100);
        let flags = engine.cpu.rflags.bits();

        let code = assemble(encode);
        engine.memory.write(CODE, &code).unwrap();
        engine
            .emu_start(CODE, CODE + code.len() as u64, 0, 1)
            .unwrap_or_else(|e| panic!("{name} did not dispatch: {e:?}"));

        assert_eq!(
            engine.reg_read(Register::RBX),
            0x1234_5678_9ABC_DEF0,
            "{name} wrote a general register"
        );
        assert_eq!(
            engine.xmm_read(Register::XMM0),
            0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100,
            "{name} wrote a vector register"
        );
        assert_eq!(engine.cpu.rflags.bits(), flags, "{name} wrote flags");
    }
}

/// A prefetch of an unmapped address is ignored, not faulted on.
///
/// This is the failure mode that matters in practice and the one the old
/// handlers had: they computed the effective address through
/// `calculate_memory_address` and propagated its error, so a speculative
/// prefetch past the end of a buffer — which is the entire idiom a prefetch
/// exists for — would stop the emulation of a program that runs fine on
/// silicon.
#[test]
fn a_prefetch_of_an_unmapped_address_is_ignored() {
    for (name, encode) in family() {
        let mut engine = engine();
        engine.reg_write(Register::RAX, UNMAPPED);

        let code = assemble(encode);
        engine.memory.write(CODE, &code).unwrap();
        engine
            .emu_start(CODE, CODE + code.len() as u64, 0, 1)
            .unwrap_or_else(|e| panic!("{name} on an unmapped address must be a no-op, got {e:?}"));
        assert_eq!(
            engine.reg_read(Register::RIP),
            CODE + code.len() as u64,
            "{name} must retire and advance RIP"
        );
    }
}

/// And a prefetch of a mapped but *unreadable* page is ignored too — the same
/// rule, reached through the permission check rather than through the map.
#[test]
fn a_prefetch_of_an_unreadable_page_is_ignored() {
    let mut engine = engine();
    engine
        .memory
        .map(0x9000, 0x1000, Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RAX, 0x9000);

    let code = assemble(|a| a.prefetcht0(byte_ptr(rax)));
    engine.memory.write(CODE, &code).unwrap();
    engine
        .emu_start(CODE, CODE + code.len() as u64, 0, 1)
        .expect("a prefetch must never fault on permissions");
}
