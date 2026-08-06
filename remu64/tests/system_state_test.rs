//! Regression tests for `cmpxchg8b`/`cmpxchg16b` and the descriptor-table
//! stores `sgdt`, `sidt`, `sldt`, `smsw`.
//!
//! `cmpxchg8b` shows up in genuine 32-bit lock-free code; the four store
//! instructions are the classic "redpill" environment probes protected
//! binaries run to decide whether they are being emulated. The emulator's job
//! is to execute them faithfully from whatever machine state it has been
//! given, not to guess flattering answers, so all four read state the consumer
//! owns (`cpu.gdtr`, `cpu.idtr`, `cpu.ldtr`, `cpu.cr0`).
//!
//! Reference semantics (Intel SDM Vol. 2):
//!
//! * `CMPXCHG8B m64`: if `EDX:EAX == DEST` then `ZF <- 1; DEST <- ECX:EBX`,
//!   else `ZF <- 0; EDX:EAX <- DEST` and DEST is left alone. ZF is the only
//!   flag written — notably CF is *not*.
//! * `SGDT`/`SIDT`: store a pseudo-descriptor of a 2-byte limit followed by
//!   the base, 4 bytes wide in 32-bit mode and 8 in 64-bit.
//! * `SLDT`/`SMSW` with a register destination zero-extend to the operand
//!   size; with a memory destination they write exactly 16 bits.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x7800).unwrap();
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
}

// -------------------------------------------------------------- cmpxchg8b

/// `0F C7 0D 00 60 00 00` -> `cmpxchg8b qword ptr [6000h]`.
const CMPXCHG8B: [u8; 7] = [0x0F, 0xC7, 0x0D, 0x00, 0x60, 0x00, 0x00];

const OLD: u64 = 0x1122_3344_5566_7788;
const NEW: u64 = 0xAABB_CCDD_EEFF_0011;

fn with_cmpxchg8b_operands(edx_eax: u64) -> Engine<remu64::OwnedMemory> {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write_u64(DATA, OLD).unwrap();
    engine
        .reg_write(Register::RAX, edx_eax & 0xFFFF_FFFF)
        .unwrap();
    engine.reg_write(Register::RDX, edx_eax >> 32).unwrap();
    engine.reg_write(Register::RBX, NEW & 0xFFFF_FFFF).unwrap();
    engine.reg_write(Register::RCX, NEW >> 32).unwrap();
    engine
}

#[test]
fn cmpxchg8b_swaps_in_ecx_ebx_when_edx_eax_matches() {
    let mut engine = with_cmpxchg8b_operands(OLD);
    run(&mut engine, &CMPXCHG8B, 1);

    assert!(engine.flags_read().contains(Flags::ZF));
    assert_eq!(engine.memory.read_u64(DATA).unwrap(), NEW);
    assert_eq!(
        engine.reg_read(Register::EAX).unwrap(),
        OLD & 0xFFFF_FFFF,
        "the comparand pair is untouched on the success path"
    );
    assert_eq!(engine.reg_read(Register::EDX).unwrap(), OLD >> 32);
}

#[test]
fn cmpxchg8b_loads_the_destination_into_edx_eax_when_it_mismatches() {
    let mut engine = with_cmpxchg8b_operands(0);
    run(&mut engine, &CMPXCHG8B, 1);

    assert!(!engine.flags_read().contains(Flags::ZF));
    assert_eq!(
        engine.memory.read_u64(DATA).unwrap(),
        OLD,
        "the destination must not change when the compare fails"
    );
    assert_eq!(engine.reg_read(Register::EAX).unwrap(), OLD & 0xFFFF_FFFF);
    assert_eq!(engine.reg_read(Register::EDX).unwrap(), OLD >> 32);
}

#[test]
fn cmpxchg8b_compares_the_full_64_bits() {
    // Differ only in the EDX half: the compare must still fail.
    let mut engine = with_cmpxchg8b_operands(OLD ^ (1 << 32));
    run(&mut engine, &CMPXCHG8B, 1);

    assert!(!engine.flags_read().contains(Flags::ZF));
    assert_eq!(engine.memory.read_u64(DATA).unwrap(), OLD);
}

#[test]
fn cmpxchg8b_writes_only_zf() {
    // F9 stc, then cmpxchg8b: CF must survive.
    let mut engine = with_cmpxchg8b_operands(OLD);
    let mut code = vec![0xF9];
    code.extend_from_slice(&CMPXCHG8B);
    run(&mut engine, &code, 2);

    assert!(engine.flags_read().contains(Flags::ZF));
    assert!(
        engine.flags_read().contains(Flags::CF),
        "cmpxchg8b affects ZF and no other flag"
    );
}

#[test]
fn cmpxchg16b_swaps_a_128_bit_destination_in_64bit_mode() {
    // 48 0F C7 0E -> cmpxchg16b oword ptr [rsi]
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write_u64(DATA, OLD).unwrap();
    engine.memory.write_u64(DATA + 8, NEW).unwrap();
    engine.reg_write(Register::RSI, DATA).unwrap();
    engine.reg_write(Register::RAX, OLD).unwrap();
    engine.reg_write(Register::RDX, NEW).unwrap();
    engine
        .reg_write(Register::RBX, 0x0102_0304_0506_0708)
        .unwrap();
    engine
        .reg_write(Register::RCX, 0x090A_0B0C_0D0E_0F10)
        .unwrap();

    run(&mut engine, &[0x48, 0x0F, 0xC7, 0x0E], 1);

    assert!(engine.flags_read().contains(Flags::ZF));
    assert_eq!(engine.memory.read_u64(DATA).unwrap(), 0x0102_0304_0506_0708);
    assert_eq!(
        engine.memory.read_u64(DATA + 8).unwrap(),
        0x090A_0B0C_0D0E_0F10
    );
}

#[test]
fn cmpxchg16b_reports_the_destination_in_rdx_rax_on_mismatch() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write_u64(DATA, OLD).unwrap();
    engine.memory.write_u64(DATA + 8, NEW).unwrap();
    engine.reg_write(Register::RSI, DATA).unwrap();
    engine.reg_write(Register::RAX, 0).unwrap();
    engine.reg_write(Register::RDX, 0).unwrap();

    run(&mut engine, &[0x48, 0x0F, 0xC7, 0x0E], 1);

    assert!(!engine.flags_read().contains(Flags::ZF));
    assert_eq!(
        engine.reg_read(Register::RAX).unwrap(),
        OLD,
        "low half into RAX"
    );
    assert_eq!(
        engine.reg_read(Register::RDX).unwrap(),
        NEW,
        "high half into RDX"
    );
    assert_eq!(engine.memory.read_u64(DATA).unwrap(), OLD);
}

// ------------------------------------------------------- descriptor stores

#[test]
fn sgdt_stores_limit_then_base_in_32bit_mode() {
    // 0F 01 05 00 60 00 00 -> sgdt fword ptr [6000h]
    let mut engine = engine(EngineMode::Mode32);
    engine.cpu.gdtr.base = 0x8003_F000;
    engine.cpu.gdtr.limit = 0x03FF;

    run(&mut engine, &[0x0F, 0x01, 0x05, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(engine.memory.read_u16(DATA).unwrap(), 0x03FF);
    assert_eq!(engine.memory.read_u32(DATA + 2).unwrap(), 0x8003_F000);
}

#[test]
fn sidt_stores_the_interrupt_descriptor_table_register() {
    // 0F 01 0D 00 60 00 00 -> sidt fword ptr [6000h]
    let mut engine = engine(EngineMode::Mode32);
    engine.cpu.idtr.base = 0x8003_F400;
    engine.cpu.idtr.limit = 0x07FF;

    run(&mut engine, &[0x0F, 0x01, 0x0D, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(engine.memory.read_u16(DATA).unwrap(), 0x07FF);
    assert_eq!(engine.memory.read_u32(DATA + 2).unwrap(), 0x8003_F400);
}

#[test]
fn sgdt_stores_an_eight_byte_base_in_64bit_mode() {
    // 0F 01 06 -> sgdt fword ptr [rsi] (Sgdt_m1664)
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RSI, DATA).unwrap();
    engine.cpu.gdtr.base = 0xFFFF_F800_0100_0000;
    engine.cpu.gdtr.limit = 0x006F;

    run(&mut engine, &[0x0F, 0x01, 0x06], 1);

    assert_eq!(engine.memory.read_u16(DATA).unwrap(), 0x006F);
    assert_eq!(
        engine.memory.read_u64(DATA + 2).unwrap(),
        0xFFFF_F800_0100_0000
    );
}

#[test]
fn sldt_zero_extends_the_selector_into_a_32bit_register() {
    // 0F 00 C0 -> sldt eax
    let mut engine = engine(EngineMode::Mode32);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF).unwrap();
    engine.cpu.ldtr = 0x0020;

    run(&mut engine, &[0x0F, 0x00, 0xC0], 1);

    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 0x0000_0020);
}

#[test]
fn sldt_to_memory_writes_exactly_two_bytes() {
    // 0F 00 05 00 60 00 00 -> sldt word ptr [6000h]
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write_u32(DATA, 0xFFFF_FFFF).unwrap();
    engine.cpu.ldtr = 0x0020;

    run(&mut engine, &[0x0F, 0x00, 0x05, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(engine.memory.read_u32(DATA).unwrap(), 0xFFFF_0020);
}

#[test]
fn smsw_to_a_32bit_register_returns_the_low_32_bits_of_cr0() {
    // 0F 01 E0 -> smsw eax
    let mut engine = engine(EngineMode::Mode32);
    engine.cpu.cr0 = 0x8005_0033;

    run(&mut engine, &[0x0F, 0x01, 0xE0], 1);

    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 0x8005_0033);
}

#[test]
fn smsw_to_memory_returns_only_the_low_16_bits_of_cr0() {
    // 0F 01 25 00 60 00 00 -> smsw word ptr [6000h]
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write_u32(DATA, 0xFFFF_FFFF).unwrap();
    engine.cpu.cr0 = 0x8005_0033;

    run(&mut engine, &[0x0F, 0x01, 0x25, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(engine.memory.read_u32(DATA).unwrap(), 0xFFFF_0033);
}

#[test]
fn cr0_defaults_to_a_protected_mode_paging_configuration() {
    // A user-mode thread never sees CR0 with paging off, so the default has to
    // read back as a plausible live machine: PE|MP|ET|NE|WP|PG.
    let engine = engine(EngineMode::Mode32);
    assert_eq!(engine.cpu.cr0 & 1, 1, "PE must be set");
    assert_eq!(
        engine.cpu.cr0 >> 31 & 1,
        1,
        "PG must be set: user code runs paged"
    );
}
