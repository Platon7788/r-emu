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
//! * `SLDT` with a register destination zero-extends: the SDM says the
//!   high-order 16 bits of a 32-bit register "are cleared for the Pentium 4,
//!   Intel Xeon, and P6 family processors" and undefined only on the 386/486.
//! * `SMSW` with a register destination does **not**. Its upper 16 bits are
//!   architecturally undefined, and on P6-family and later they are filled from
//!   the upper 16 bits of CR0 — which is why the test below expects the whole
//!   of `0x8005_0033` back and not `0x0033`. This entry read "`SLDT`/`SMSW` …
//!   zero-extend to the operand size" until P1.15, which is a rule the file's
//!   own test contradicted. Measured on this host:
//!
//!   ```text
//!   smsw r32 = 0x0000000080050033   (upper 16 bits = 0x8005, from CR0)
//!   sldt r32 = 0x0000000000000000
//!   ```
//! * With a memory destination both write exactly 16 bits.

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
    engine.reg_write(Register::RSP, 0x7800);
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
    engine.reg_write(Register::RAX, edx_eax & 0xFFFF_FFFF);
    engine.reg_write(Register::RDX, edx_eax >> 32);
    engine.reg_write(Register::RBX, NEW & 0xFFFF_FFFF);
    engine.reg_write(Register::RCX, NEW >> 32);
    engine
}

#[test]
fn cmpxchg8b_swaps_in_ecx_ebx_when_edx_eax_matches() {
    let mut engine = with_cmpxchg8b_operands(OLD);
    run(&mut engine, &CMPXCHG8B, 1);

    assert!(engine.flags_read().contains(Flags::ZF));
    assert_eq!(engine.memory.read_u64(DATA).unwrap(), NEW);
    assert_eq!(
        engine.reg_read(Register::EAX),
        OLD & 0xFFFF_FFFF,
        "the comparand pair is untouched on the success path"
    );
    assert_eq!(engine.reg_read(Register::EDX), OLD >> 32);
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
    assert_eq!(engine.reg_read(Register::EAX), OLD & 0xFFFF_FFFF);
    assert_eq!(engine.reg_read(Register::EDX), OLD >> 32);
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
    engine.reg_write(Register::RSI, DATA);
    engine.reg_write(Register::RAX, OLD);
    engine.reg_write(Register::RDX, NEW);
    engine.reg_write(Register::RBX, 0x0102_0304_0506_0708);
    engine.reg_write(Register::RCX, 0x090A_0B0C_0D0E_0F10);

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
    engine.reg_write(Register::RSI, DATA);
    engine.reg_write(Register::RAX, 0);
    engine.reg_write(Register::RDX, 0);

    run(&mut engine, &[0x48, 0x0F, 0xC7, 0x0E], 1);

    assert!(!engine.flags_read().contains(Flags::ZF));
    assert_eq!(engine.reg_read(Register::RAX), OLD, "low half into RAX");
    assert_eq!(engine.reg_read(Register::RDX), NEW, "high half into RDX");
    assert_eq!(engine.memory.read_u64(DATA).unwrap(), OLD);
}

/// `CMPXCHG16B` refuses a misaligned operand with `UnalignedMemoryAccess`, and
/// that variant is the point of the test.
///
/// The engine grew a general alignment rule —
/// `Engine::required_operand_alignment`, which refuses a misaligned 128-bit
/// legacy operand with `FaultsInUserMode` — and `CMPXCHG16B` is **excluded**
/// from it, deliberately: it had its own refusal first, and changing the error
/// variant a published path returns for an unrelated instruction is not that
/// rule's to make.
///
/// Nothing observed the exclusion until this test. Removing the one line that
/// spells it left every test in the workspace green while the instruction's
/// answer changed, which makes it a decision no reviewer could see being
/// undone. So the variant is asserted here rather than the refusal: any
/// alignment rule refuses this address, and only the exclusion answers it with
/// *this* variant.
#[test]
fn cmpxchg16b_refuses_a_misaligned_operand_with_its_own_error() {
    let mut engine = engine(EngineMode::Mode64);
    // Eight past a sixteen-byte boundary: refused by a 16-byte requirement and
    // accepted by every weaker one, the same choice `differential/faults.rs`
    // makes and for the same reason.
    engine.reg_write(Register::RSI, DATA + 8);

    engine
        .memory
        .write(CODE, &[0x48, 0x0F, 0xC7, 0x0E])
        .unwrap();
    match engine.emu_start(CODE, 0, 0, 1) {
        Err(remu64::EmulatorError::UnalignedMemoryAccess(at)) => {
            assert_eq!(at, DATA + 8, "the address it names is the operand's");
        }
        other => panic!(
            "CMPXCHG16B must refuse a misaligned operand with \
             UnalignedMemoryAccess, which is what its exclusion from the \
             general alignment rule is for; got {other:?}"
        ),
    }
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
    engine.reg_write(Register::RSI, DATA);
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
    engine.reg_write(Register::RAX, 0xFFFF_FFFF);
    engine.cpu.ldtr = 0x0020;

    run(&mut engine, &[0x0F, 0x00, 0xC0], 1);

    assert_eq!(engine.reg_read(Register::EAX), 0x0000_0020);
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

    assert_eq!(engine.reg_read(Register::EAX), 0x8005_0033);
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

// --------------------------------------- the 64-bit forms nothing was checking
//
// P1.15 measured which of the eleven `SGDT`/`SIDT`/`SLDT`/`SMSW` rows the
// oracle exempts any hand-written test executes, and found one: `Sgdt_m1664`.
// Everything above this line is 32-bit, so `Sidt_m1664` and all six `SLDT`
// and `SMSW` rows had no check of any kind — the census says no oracle case
// can ever be written for them, and nothing else was looking.
//
// The seven tests below are those seven rows, and the expected values come
// from the SDM's Operation sections rather than from `legacy.rs`:
//
// * `SGDT`/`SIDT` in 64-bit mode store the **full 8-byte base** after the
//   2-byte limit, whatever the operand size.
// * `SLDT` with a register destination and a 32- or 64-bit operand size
//   stores `ZeroExtend(LDTR)`; at a 16-bit operand size it writes 16 bits and
//   the rest of the register keeps what it had, which is the ordinary rule for
//   a 16-bit register write rather than anything SLDT-specific.
// * `SMSW` with a register destination stores `CR0` across the whole operand
//   size — `DEST[31:0] := CR0[31:0]` at 32 and `DEST[63:0] := CR0[63:0]` at 64
//   — and with a memory destination exactly 16 bits, regardless.
//
// The 16-bit forms start from an all-ones register precisely so that
// "preserved" and "zero-extended" cannot produce the same answer.

#[test]
fn sidt_stores_an_eight_byte_base_in_64bit_mode() {
    // 0F 01 0E -> sidt fword ptr [rsi] (Sidt_m1664), the SGDT test above one
    // register file along. Its absence was the asymmetry P1.15 found: SGDT was
    // pinned at both bitnesses and SIDT at only one.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RSI, DATA);
    engine.cpu.idtr.base = 0xFFFF_F800_0010_0000;
    engine.cpu.idtr.limit = 0x0FFF;

    run(&mut engine, &[0x0F, 0x01, 0x0E], 1);

    assert_eq!(engine.memory.read_u16(DATA).unwrap(), 0x0FFF);
    assert_eq!(
        engine.memory.read_u64(DATA + 2).unwrap(),
        0xFFFF_F800_0010_0000
    );
}

#[test]
fn sldt_to_a_16bit_register_leaves_the_rest_of_it_alone() {
    // 66 0F 00 C0 -> sldt ax (Sldt_rm16).
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
    engine.cpu.ldtr = 0x0020;

    run(&mut engine, &[0x66, 0x0F, 0x00, 0xC0], 1);

    assert_eq!(
        engine.reg_read(Register::RAX),
        0xFFFF_FFFF_FFFF_0020,
        "a 16-bit operand size writes 16 bits and zero-extends nothing"
    );
}

#[test]
fn sldt_zero_extends_into_a_32bit_register_in_64bit_mode() {
    // 0F 00 C0 -> sldt eax (Sldt_r32m16). Writing EAX in 64-bit mode clears
    // RAX[63:32] on top of the SDM's own ZeroExtend.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
    engine.cpu.ldtr = 0x0020;

    run(&mut engine, &[0x0F, 0x00, 0xC0], 1);

    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0000_0000_0020);
}

#[test]
fn sldt_zero_extends_into_a_64bit_register() {
    // 48 0F 00 C0 -> rex.w sldt rax (Sldt_r64m16).
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
    engine.cpu.ldtr = 0x0020;

    run(&mut engine, &[0x48, 0x0F, 0x00, 0xC0], 1);

    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0000_0000_0020);
}

#[test]
fn smsw_to_a_16bit_register_leaves_the_rest_of_it_alone() {
    // 66 0F 01 E0 -> smsw ax (Smsw_rm16). Unlike the 32-bit form two tests
    // down, this one takes only CR0[15:0] — the operand size is what decides
    // how much of CR0 is stored, and 0x8005_0033's upper half is what proves
    // the difference is real.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
    engine.cpu.cr0 = 0x8005_0033;

    run(&mut engine, &[0x66, 0x0F, 0x01, 0xE0], 1);

    assert_eq!(engine.reg_read(Register::RAX), 0xFFFF_FFFF_FFFF_0033);
}

#[test]
fn smsw_to_a_32bit_register_in_64bit_mode_returns_the_low_32_bits_of_cr0() {
    // 0F 01 E0 -> smsw eax (Smsw_r32m16).
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
    engine.cpu.cr0 = 0x8005_0033;

    run(&mut engine, &[0x0F, 0x01, 0xE0], 1);

    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0000_8005_0033);
}

#[test]
fn smsw_to_a_64bit_register_returns_the_whole_of_cr0() {
    // 48 0F 01 E0 -> rex.w smsw rax (Smsw_r64m16). CR0[63:32] is zero on any
    // machine this emulator models, so the bit that separates this from the
    // 32-bit form is set by hand.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, 0);
    engine.cpu.cr0 = 0x0000_0001_8005_0033;

    run(&mut engine, &[0x48, 0x0F, 0x01, 0xE0], 1);

    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0001_8005_0033);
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

// ------------------------------------------------------------------ xgetbv

/// `0F 01 D0` -> `xgetbv`.
///
/// CPUID.1:ECX advertises OSXSAVE and AVX (both real: `avx_arithmetic_test.rs`
/// and friends exercise the AVX dispatch), and MSVC's CRT startup checks that
/// pair and then unconditionally runs XGETBV — the crash R64-2 fixed. Unlike
/// XSETBV (CPL0-only, never reached from a user-mode trace), XGETBV is
/// unprivileged and needed a real handler rather than a bit clear.
const XGETBV: [u8; 3] = [0x0F, 0x01, 0xD0];

#[test]
fn xgetbv_reads_xcr0_into_edx_eax() {
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RCX, 0);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
    engine.reg_write(Register::RDX, 0xFFFF_FFFF_FFFF_FFFF);

    run(&mut engine, &XGETBV, 1);

    assert_eq!(
        engine.reg_read(Register::EAX),
        0x7,
        "x87 | SSE | AVX state enabled"
    );
    assert_eq!(engine.reg_read(Register::EDX), 0);
    // **And the halves above them, which is where this was wrong.** RAX and RDX
    // were seeded all-ones above, and XGETBV loads EDX:EAX -- a 32-bit
    // destination write in 64-bit mode clears the upper half of the 64-bit
    // register rather than preserving it. Reading only `EAX`/`EDX`, as the two
    // assertions above do, cannot tell a zero-extending write from one that
    // keeps whatever the guest left there, which is how this survived. The
    // differential oracle cannot see it either: the XGETBV row is exempt,
    // because XCR0 is a different constant on each side.
    assert_eq!(
        engine.reg_read(Register::RAX),
        0x7,
        "XGETBV writes EAX, so the upper half of RAX is zeroed, not preserved"
    );
    assert_eq!(
        engine.reg_read(Register::RDX),
        0,
        "XGETBV writes EDX, so the upper half of RDX is zeroed, not preserved"
    );
}

#[test]
fn xgetbv_faults_on_an_unsupported_xcr_index() {
    // Only XCR0 (ECX=0) is defined; any other index is the #GP a real CPU
    // raises, not a made-up answer.
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &XGETBV).unwrap();
    engine.reg_write(Register::RCX, 1);

    match engine.emu_start(CODE, 0, 0, 1) {
        Err(remu64::EmulatorError::FaultsInUserMode(detail)) => {
            assert!(detail.to_lowercase().contains("xgetbv"));
        }
        other => panic!("expected a user-mode fault, got {other:?}"),
    }
}

// ---------------------------------------------------------------- rdssp

/// `F3 48 0F 1E C8` -> `rdsspq rax`; `F3 0F 1E C8` -> `rdsspd eax`.
const RDSSPQ_RAX: [u8; 5] = [0xF3, 0x48, 0x0F, 0x1E, 0xC8];
const RDSSPD_EAX: [u8; 4] = [0xF3, 0x0F, 0x1E, 0xC8];
/// `0F A2` -> `cpuid`.
const CPUID: [u8; 2] = [0x0F, 0xA2];

/// RDSSP is the shadow-stack probe, a redpill like the stores above. The SDM
/// writes SSP to the destination only while the shadow stack is enabled and
/// otherwise executes RDSSP as a NOP; it sits in the NOP-hint space so code
/// can run it unconditionally. This engine advertises no shadow stack
/// (CPUID.(07H,0):ECX bit 7 clear), so the destination keeps its value: the
/// idiom `xor eax, eax; rdsspq rax; test rax, rax` reads "no shadow stack".
/// Until 2026-12-10 the engine wrote `RSP + 0x10000` there, so every guest
/// that asked was told one was active.
#[test]
fn rdssp_is_a_nop_on_a_processor_that_advertises_no_shadow_stack() {
    let mut cpu = engine(EngineMode::Mode64);
    cpu.reg_write(Register::RAX, 7);
    cpu.reg_write(Register::RCX, 0);
    run(&mut cpu, &CPUID, 1);
    assert_eq!(
        cpu.reg_read(Register::RCX) & (1 << 7),
        0,
        "CET_SS is advertised: RDSSP then owes the shadow-stack pointer, not a NOP"
    );

    const SENTINEL: u64 = 0x1234_5678_9ABC_DEF0;
    for (label, code) in [
        ("rdsspq rax", &RDSSPQ_RAX[..]),
        ("rdsspd eax", &RDSSPD_EAX[..]),
    ] {
        let mut cpu = engine(EngineMode::Mode64);
        cpu.reg_write(Register::RAX, SENTINEL);
        run(&mut cpu, code, 1);
        assert_eq!(
            cpu.reg_read(Register::RAX),
            SENTINEL,
            "{label} in 64-bit mode"
        );
        assert_eq!(
            cpu.reg_read(Register::RIP),
            CODE + code.len() as u64,
            "{label}"
        );
    }
    let mut cpu = engine(EngineMode::Mode32);
    cpu.reg_write(Register::RAX, 0x9ABC_DEF0);
    run(&mut cpu, &RDSSPD_EAX, 1);
    assert_eq!(
        cpu.reg_read(Register::RAX),
        0x9ABC_DEF0,
        "rdsspd eax in 32-bit mode"
    );
}

/// The same probe on this host, as a witness for the rule above: a test
/// binary is not built CETCOMPAT, so Windows gives it no user shadow stack
/// and the host's RDSSPQ leaves RAX alone too. Should a host ever run this
/// with a shadow stack on, the host answer is a real SSP and says nothing
/// about a processor without one, so the comparison is skipped by name.
#[cfg(target_arch = "x86_64")]
#[test]
fn this_hosts_rdsspq_leaves_rax_alone_without_a_shadow_stack() {
    const SENTINEL: u64 = 0x1234_5678_9ABC_DEF0;
    let mut rax = SENTINEL;
    // SAFETY: RDSSPQ reads the shadow-stack pointer into RAX or, with no
    // shadow stack, does nothing; it touches no memory and no other register.
    unsafe {
        std::arch::asm!(".byte 0xF3, 0x48, 0x0F, 0x1E, 0xC8", inout("rax") rax, options(nomem, nostack, preserves_flags));
    }
    if rax != SENTINEL {
        eprintln!("this host runs the test with a shadow stack on (SSP {rax:#x}): no witness here");
        return;
    }
    let mut cpu = engine(EngineMode::Mode64);
    cpu.reg_write(Register::RAX, SENTINEL);
    run(&mut cpu, &RDSSPQ_RAX, 1);
    assert_eq!(
        cpu.reg_read(Register::RAX),
        rax,
        "the engine and the host differ on RDSSPQ"
    );
}

// ---------------------------------------------------------------- clflush

/// `0F AE 3C 25 00 90 00 00` -> `clflush byte ptr [9000h]` (absolute, no base).
const CLFLUSH_9000: [u8; 8] = [0x0F, 0xAE, 0x3C, 0x25, 0x00, 0x90, 0x00, 0x00];
const UNMAPPED_LINE: u64 = 0x9000;

/// Counts what the engine tells hooks, and maps the line on the first fault.
#[derive(Default)]
struct FlushWatch {
    reads: usize,
    faults: Vec<(remu64::AccessKind, u64, usize)>,
    map_on_fault: bool,
}

impl remu64::HookManager<remu64::OwnedMemory> for FlushWatch {
    fn on_mem_read(
        &mut self,
        _engine: &mut Engine<remu64::OwnedMemory>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        self.reads += 1;
        Ok(())
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<remu64::OwnedMemory>,
        kind: remu64::AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<remu64::FaultOutcome> {
        self.faults.push((kind, address, size));
        if self.map_on_fault {
            engine
                .memory
                .map(address & !0xFFF, 0x1000, Permission::READ)
                .unwrap();
            return Ok(remu64::FaultOutcome::Handled);
        }
        Ok(remu64::FaultOutcome::Declined)
    }
}

/// CLFLUSH is subject to "all permission checking and faults associated with
/// a byte load" (SDM), so a flush of an unmapped line is that load's fault,
/// offered to `on_mem_fault` as a one-byte read; the byte itself is not read,
/// so no read hook fires. Until 2026-12-10 it touched nothing and ran on.
#[test]
fn clflush_of_an_unmapped_line_is_the_fault_a_byte_load_raises() {
    let mut cpu = engine(EngineMode::Mode64);
    cpu.memory.write(CODE, &CLFLUSH_9000).unwrap();
    let mut watch = FlushWatch::default();
    let outcome = cpu.emu_start_with_hooks(CODE, 0, 0, 1, &mut watch);
    assert!(
        matches!(
            outcome,
            Err(remu64::EmulatorError::UnmappedMemory {
                address: UNMAPPED_LINE,
                size: 1,
                ..
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(watch.faults, [(remu64::AccessKind::Read, UNMAPPED_LINE, 1)]);
    assert_eq!(watch.reads, 0, "CLFLUSH moves no data, so no read hook");
    assert_eq!(
        cpu.reg_read(Register::RIP),
        CODE,
        "a fault leaves RIP on the instruction"
    );

    // A hook that maps the line repairs it, and the flush completes.
    let mut cpu = engine(EngineMode::Mode64);
    cpu.memory.write(CODE, &CLFLUSH_9000).unwrap();
    let mut watch = FlushWatch {
        map_on_fault: true,
        ..FlushWatch::default()
    };
    cpu.emu_start_with_hooks(CODE, 0, 0, 1, &mut watch).unwrap();
    assert_eq!(watch.faults.len(), 1);
    assert_eq!(watch.reads, 0);
    assert_eq!(
        cpu.reg_read(Register::RIP),
        CODE + CLFLUSH_9000.len() as u64
    );

    // A mapped, readable line flushes without a word to any hook.
    let mut cpu = engine(EngineMode::Mode64);
    let flush_data = [0x0F, 0xAE, 0x3C, 0x25, 0x00, 0x60, 0x00, 0x00];
    cpu.memory.write(CODE, &flush_data).unwrap();
    let mut watch = FlushWatch::default();
    cpu.emu_start_with_hooks(CODE, 0, 0, 1, &mut watch).unwrap();
    assert!(watch.faults.is_empty());
}
