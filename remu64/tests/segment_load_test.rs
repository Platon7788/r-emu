//! The eleven encodings that **load** a segment register and which, until
//! P1.15, nothing in this workspace executed at all — seven at `CODE64` and
//! four more at `CODE32`.
//!
//! # Why this file exists rather than a differential case
//!
//! `differential/final_forms.rs` carries a named exemption, "segment-register
//! loads", over exactly these rows: `MOV Sreg, r/m` at three widths and
//! `POP FS`/`POP GS` at two each. Its argument is that the oracle's stub
//! transfers GPRs, XMM/YMM, RFLAGS and MXCSR and **no segment register**, and
//! that `X86State` has no field for one — so a case could compare only the
//! stack pointer a `POP` moved, with the load itself invisible. Making the load
//! visible is a change to the state transfer and to `compare`, not a case.
//!
//! That argument stands, and P1.15's measurement is what makes it matter: of
//! the 126 named `CODE64` exemptions, these seven were among the seventeen that
//! **no hand-written test executed either**, at any bitness. The oracle had
//! said in writing that it could never check them and nothing else was. The
//! read direction is not here and does not need to be: `final_forms.rs`'s
//! `the_segment_reads` covers all seven `CODE64` rows of `PUSH FS`/`GS` and
//! `MOV r/m, Sreg` against silicon.
//!
//! # Reference semantics (Intel SDM Vol. 2, "MOV" and "POP")
//!
//! * `MOV Sreg, r/m16` (`8E /r`) takes **16 bits**, whatever the operand size:
//!   the `r32`/`r64` spellings name a wider register and read its low word.
//!   The `reg` field of the ModR/M byte selects the segment register —
//!   0=ES, 1=CS, 2=SS, 3=DS, 4=FS, 5=GS.
//! * `POP FS`/`POP GS` load 16 bits and move the stack pointer by the **operand
//!   size**, which in 64-bit mode defaults to 64 — Intel's own opcode table
//!   says "increment stack pointer by 64 bits" for `0F A1` there — and is 16
//!   under `66h`. That the slot is wider than the selector is the whole corner:
//!   `POP FS` moves RSP by eight and installs two bytes.
//! * Neither writes a flag.
//!
//! # What this engine does *not* do, asserted rather than assumed
//!
//! remu64 has no descriptor table, so a load records the **selector** and
//! leaves the segment's cached base, limit and attributes alone. That is the
//! same flat-model simplification `far_branch_test.rs` pins for `CS` and
//! `mode16_semantics_test.rs` pins for `DS` in 16-bit mode, and it is asserted
//! here — with a non-zero base planted first — so that it cannot stop being
//! true quietly. The day descriptors are implemented, these are the assertions
//! that say so.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const STACK_TOP: u64 = 0x7800;

/// A base no descriptor load could produce, planted before every case so that
/// "the base was left alone" and "the base was reloaded to zero" are different
/// answers.
const PLANTED_BASE: u64 = 0xDEAD_0000;

fn engine() -> Engine<remu64::OwnedMemory> {
    engine_in(EngineMode::Mode64)
}

fn engine_in(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    engine.cpu.segments.ds.base = PLANTED_BASE;
    engine.cpu.segments.fs.base = PLANTED_BASE;
    engine.cpu.segments.gs.base = PLANTED_BASE;
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();
}

// ------------------------------------------------------------- MOV Sreg, r/m
//
// One source value for all three widths, chosen so that a handler reading 32 or
// 64 bits instead of 16 cannot produce the same selector.

const WIDE_SOURCE: u64 = 0x1234_5678_9ABC_DEF0;
const ITS_LOW_WORD: u16 = 0xDEF0;

#[test]
fn mov_sreg_with_a_16bit_operand_loads_the_selector() {
    // 66 8E D8 -> mov ds, ax (Mov_Sreg_rm16).
    let mut engine = engine();
    engine.reg_write(Register::RAX, WIDE_SOURCE);
    let flags = engine.flags_read();

    run(&mut engine, &[0x66, 0x8E, 0xD8]);

    assert_eq!(engine.cpu.segments.ds.selector, ITS_LOW_WORD);
    assert_eq!(
        engine.cpu.segments.ds.base, PLANTED_BASE,
        "no descriptor is loaded, so the cached base is left alone"
    );
    assert_eq!(
        engine.flags_read().bits(),
        flags.bits(),
        "no flag is written"
    );
}

#[test]
fn mov_sreg_with_a_32bit_operand_still_loads_only_16_bits() {
    // 8E D8 -> mov ds, eax (Mov_Sreg_r32m16). The source is r/m16 however wide
    // the register is spelled.
    let mut engine = engine();
    engine.reg_write(Register::RAX, WIDE_SOURCE);

    run(&mut engine, &[0x8E, 0xD8]);

    assert_eq!(engine.cpu.segments.ds.selector, ITS_LOW_WORD);
    assert_eq!(engine.cpu.segments.ds.base, PLANTED_BASE);
}

#[test]
fn mov_sreg_with_rex_w_still_loads_only_16_bits() {
    // 48 8E D8 -> rex.w mov ds, rax (Mov_Sreg_r64m16).
    let mut engine = engine();
    engine.reg_write(Register::RAX, WIDE_SOURCE);

    run(&mut engine, &[0x48, 0x8E, 0xD8]);

    assert_eq!(engine.cpu.segments.ds.selector, ITS_LOW_WORD);
    assert_eq!(engine.cpu.segments.ds.base, PLANTED_BASE);
}

#[test]
fn mov_sreg_names_the_segment_from_the_modrm_reg_field() {
    // 8E E0 -> mov fs, eax, and 8E E8 -> mov gs, eax. Same opcode, same source,
    // different segment: without this, every assertion above would hold just as
    // well for a handler that always wrote DS.
    let mut into_fs = engine();
    into_fs.reg_write(Register::RAX, WIDE_SOURCE);
    run(&mut into_fs, &[0x8E, 0xE0]);
    assert_eq!(into_fs.cpu.segments.fs.selector, ITS_LOW_WORD);
    assert_eq!(
        into_fs.cpu.segments.ds.selector, 0,
        "reg=4 is FS and must not have written DS"
    );

    let mut into_gs = engine();
    into_gs.reg_write(Register::RAX, WIDE_SOURCE);
    run(&mut into_gs, &[0x8E, 0xE8]);
    assert_eq!(into_gs.cpu.segments.gs.selector, ITS_LOW_WORD);
}

// ------------------------------------------------------------- POP FS / POP GS
//
// The stack frame is laid out so that the 64-bit slot's upper six bytes are
// *not* zero: a handler that took the selector from the wrong end of the slot,
// or that failed to truncate, produces a different answer rather than the same
// one.

const STACKED_SLOT: u64 = 0xAAAA_BBBB_CCCC_0053;
const ITS_SELECTOR: u16 = 0x0053;

fn with_a_stacked_slot(bytes: usize) -> Engine<remu64::OwnedMemory> {
    let mut engine = engine();
    let sp = STACK_TOP - bytes as u64;
    engine
        .memory
        .write_u64(STACK_TOP - 8, STACKED_SLOT)
        .unwrap();
    if bytes == 2 {
        engine.memory.write_u16(sp, ITS_SELECTOR).unwrap();
    }
    engine.reg_write(Register::RSP, sp);
    engine
}

#[test]
fn pop_fs_in_64bit_mode_moves_the_stack_pointer_by_eight() {
    // 0F A1 -> pop fs (Popq_FS). The slot is 64 bits wide and the selector is
    // its low 16.
    let mut engine = with_a_stacked_slot(8);
    let flags = engine.flags_read();

    run(&mut engine, &[0x0F, 0xA1]);

    assert_eq!(engine.cpu.segments.fs.selector, ITS_SELECTOR);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "the default operand size of POP FS in 64-bit mode is 64 bits"
    );
    assert_eq!(
        engine.cpu.segments.fs.base, PLANTED_BASE,
        "no descriptor is loaded, so the cached base is left alone"
    );
    assert_eq!(engine.flags_read().bits(), flags.bits());
}

#[test]
fn pop_gs_in_64bit_mode_moves_the_stack_pointer_by_eight() {
    // 0F A9 -> pop gs (Popq_GS).
    let mut engine = with_a_stacked_slot(8);

    run(&mut engine, &[0x0F, 0xA9]);

    assert_eq!(engine.cpu.segments.gs.selector, ITS_SELECTOR);
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
    assert_eq!(engine.cpu.segments.gs.base, PLANTED_BASE);
}

#[test]
fn pop_fs_with_an_operand_size_prefix_moves_the_stack_pointer_by_two() {
    // 66 0F A1 -> popw fs (Popw_FS).
    let mut engine = with_a_stacked_slot(2);

    run(&mut engine, &[0x66, 0x0F, 0xA1]);

    assert_eq!(engine.cpu.segments.fs.selector, ITS_SELECTOR);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "66h narrows the slot to 16 bits"
    );
}

#[test]
fn pop_gs_with_an_operand_size_prefix_moves_the_stack_pointer_by_two() {
    // 66 0F A9 -> popw gs (Popw_GS).
    let mut engine = with_a_stacked_slot(2);

    run(&mut engine, &[0x66, 0x0F, 0xA9]);

    assert_eq!(engine.cpu.segments.gs.selector, ITS_SELECTOR);
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
}

// ----------------------------------------------------- the 32-bit pop widths
//
// The same exemption reaches `CODE32`, and the same P1.15 measurement found
// four of its rows with no check at any bitness: `POP GS` at the 32-bit default
// (`x86_push_pop_test.rs` covers DS, ES, FS and SS there and stops short of GS)
// and the `66h` forms of `POP DS`, `POP ES` and `POP SS`, which no test in the
// crate had ever run. The rule is the one above with the mode's default changed:
// the stack pointer moves by the operand size — 4 by default in 32-bit mode, 2
// under `66h` — and 16 bits reach the segment register either way.

fn with_a_stacked_slot32(bytes: usize) -> Engine<remu64::OwnedMemory> {
    let mut engine = engine_in(EngineMode::Mode32);
    let sp = STACK_TOP - bytes as u64;
    engine.memory.write_u32(STACK_TOP - 4, 0xCCCC_0053).unwrap();
    if bytes == 2 {
        engine.memory.write_u16(sp, ITS_SELECTOR).unwrap();
    }
    engine.reg_write(Register::RSP, sp);
    engine
}

#[test]
fn pop_gs_in_32bit_mode_moves_the_stack_pointer_by_four() {
    // 0F A9 -> pop gs (Popd_GS).
    let mut engine = with_a_stacked_slot32(4);

    run(&mut engine, &[0x0F, 0xA9]);

    assert_eq!(engine.cpu.segments.gs.selector, ITS_SELECTOR);
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
}

#[test]
fn the_16bit_pop_forms_of_ds_es_and_ss_move_the_stack_pointer_by_two() {
    // 66 1F -> popw ds (Popw_DS); 66 07 -> popw es (Popw_ES);
    // 66 17 -> popw ss (Popw_SS).
    for (bytes, name) in [
        (&[0x66u8, 0x1F][..], "ds"),
        (&[0x66, 0x07][..], "es"),
        (&[0x66, 0x17][..], "ss"),
    ] {
        let mut engine = with_a_stacked_slot32(2);
        run(&mut engine, bytes);

        let loaded = match name {
            "ds" => engine.cpu.segments.ds.selector,
            "es" => engine.cpu.segments.es.selector,
            _ => engine.cpu.segments.ss.selector,
        };
        assert_eq!(loaded, ITS_SELECTOR, "popw {name} loads the selector");
        assert_eq!(
            engine.reg_read(Register::RSP),
            STACK_TOP,
            "popw {name} releases one 2-byte slot"
        );
    }
}
