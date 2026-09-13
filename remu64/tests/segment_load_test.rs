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

// ------------------------------------------------------------ LFS, LGS, LSS
//
// The **third** spelling of a segment-register load, and until task 113 the
// only one with no dispatch arm at all: `grep Lfs remu64/src/engine.rs`
// returned nothing and all nine encodings fell through to
// `UnsupportedInstruction`.
//
// They belong in this file for the same reason the other two spellings do. The
// differential oracle cannot run them and says so in writing — and its reason is
// a measurement rather than an argument: `encoding_fuzz.rs`'s "writes a segment
// register" refusal exists because a sampled `LFS` was executed on the host and
// left the test process's own `FS` at `0x52` instead of `0x53`, after which
// every `PUSH FS` the sampler reached reported a false divergence. `LGS` would
// have taken the process down (GS holds the thread's TEB) and `LSS` replaces the
// stack segment the oracle's stub returns through. So this is the whole of the
// check that exists for them, and it is hand-written by construction.
//
// `BOUND`, `LDS` and `LES` are **not** here and are not missing: production.md's
// X3 struck them from this row on 2026-09-05, having measured that the sweep
// ranking them was decoding jump tables inside `.text` as instructions.
//
// Reference semantics — Intel SDM Vol. 2, "LDS/LES/LFS/LGS/LSS":
//
//     DEST            <- Offset(SRC)
//     SegmentRegister <- Selector(SRC)
//
// The memory operand is `m16:16`, `m16:32` or `m16:64`: the offset occupies the
// low bytes and the two-byte selector sits immediately above it. Which of the
// three is selected by the *destination register's* width, not by the mode.

/// The offset half of every far pointer below, wide enough that a handler
/// reading the wrong number of bytes produces a different register value.
const FAR_OFFSET: u64 = 0x1122_3344_5566_7788;
/// The selector half. `0x0053` is a real Windows user selector, chosen so that
/// a reader recognises it; nothing depends on the value.
const FAR_SELECTOR: u16 = 0x0053;
/// Where the far pointer is planted.
const POINTER: u64 = 0x7000;

/// Assert that `bytes` really is the encoding the case's name claims, at the
/// bitness it will be run at.
///
/// The silent failure this family invites is a `ModR/M` byte that names a
/// different destination register or a different segment: the run would still
/// pass every assertion about *some* register while testing the wrong
/// instruction. Same guard `differential/strings.rs` puts on its own
/// hand-written encodings.
fn assert_decodes_to(bytes: &[u8], bitness: u32, expected: iced_x86::Code) {
    let mut decoder = iced_x86::Decoder::new(bitness, bytes, iced_x86::DecoderOptions::NONE);
    let inst = decoder.decode();
    assert_eq!(
        inst.code(),
        expected,
        "{bytes:02X?} at bitness {bitness} decodes to {:?}",
        inst.code()
    );
    assert_eq!(inst.len(), bytes.len(), "and consumes every byte given");
}

/// Plant `offset_width` bytes of offset at [`POINTER`] with the selector
/// immediately above it, and point `RBX`/`EBX` at it.
fn with_a_far_pointer(mode: EngineMode, offset_width: usize) -> Engine<remu64::OwnedMemory> {
    let mut engine = engine_in(mode);
    let offset = FAR_OFFSET.to_le_bytes();
    engine
        .memory
        .write(POINTER, &offset[..offset_width])
        .unwrap();
    engine
        .memory
        .write(POINTER + offset_width as u64, &FAR_SELECTOR.to_le_bytes())
        .unwrap();
    engine.reg_write(Register::RBX, POINTER);
    engine
}

#[test]
fn lfs_loads_the_offset_into_the_register_and_the_selector_into_fs() {
    // 0F B4 03 -> lfs eax, [rbx]  (Lfs_r32_m1632).
    let code = [0x0Fu8, 0xB4, 0x03];
    assert_decodes_to(&code, 64, iced_x86::Code::Lfs_r32_m1632);
    let mut engine = with_a_far_pointer(EngineMode::Mode64, 4);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);

    run(&mut engine, &code);

    assert_eq!(
        engine.reg_read(Register::RAX),
        FAR_OFFSET & 0xFFFF_FFFF,
        "the offset reaches the destination, zero-extended as any 32-bit write is"
    );
    assert_eq!(engine.cpu.segments.fs.selector, FAR_SELECTOR);
    assert_eq!(
        engine.cpu.segments.fs.base, PLANTED_BASE,
        "no descriptor is loaded, so the cached base is left alone - the same flat-model simplification MOV Sreg and POP Sreg already make"
    );
}

#[test]
fn lgs_names_gs_and_lss_names_ss_rather_than_all_three_writing_fs() {
    // 0F B5 03 -> lgs eax, [rbx]; 0F B2 03 -> lss eax, [rbx].
    //
    // Without this every assertion in the case above would hold just as well
    // for a dispatch table that routed all three mnemonics to FS.
    for (code, expected, which) in [
        ([0x0Fu8, 0xB5, 0x03], iced_x86::Code::Lgs_r32_m1632, "gs"),
        ([0x0Fu8, 0xB2, 0x03], iced_x86::Code::Lss_r32_m1632, "ss"),
    ] {
        assert_decodes_to(&code, 64, expected);
        let mut engine = with_a_far_pointer(EngineMode::Mode64, 4);

        run(&mut engine, &code);

        let loaded = match which {
            "gs" => engine.cpu.segments.gs.selector,
            _ => engine.cpu.segments.ss.selector,
        };
        assert_eq!(loaded, FAR_SELECTOR, "l{which} loads {which}");
        assert_eq!(
            engine.cpu.segments.fs.selector, 0,
            "and l{which} leaves FS alone"
        );
    }
}

#[test]
fn lss_in_32bit_mode_switches_the_stack_pointer_and_the_stack_segment_together() {
    // 0F B2 23 -> lss esp, [ebx] (Lss_r32_m1632). This is what a 32-bit stack
    // switch is written as, and it is the reason this row kept its place after
    // BOUND, LDS and LES were struck from it.
    let code = [0x0Fu8, 0xB2, 0x23];
    assert_decodes_to(&code, 32, iced_x86::Code::Lss_r32_m1632);
    let mut engine = with_a_far_pointer(EngineMode::Mode32, 4);

    run(&mut engine, &code);

    assert_eq!(
        engine.reg_read(Register::RSP),
        FAR_OFFSET & 0xFFFF_FFFF,
        "ESP takes the offset"
    );
    assert_eq!(
        engine.cpu.segments.ss.selector, FAR_SELECTOR,
        "and SS takes the selector in the same instruction"
    );
}

/// All **nine** encodings: three mnemonics at three destination widths.
///
/// Each width puts the selector at a different distance from the pointer, so a
/// handler with one hard-coded width fails two of the three on the selector
/// alone. Running all nine rather than one mnemonic's three is not thoroughness
/// for its own sake — `differential/census.rs`'s
/// `the_population_nothing_checks` refuses an exemption over a row that no
/// hand-written test executes at any bitness, and it went red on exactly the
/// six this loop was missing when it covered `LFS` only. That ratchet is the
/// reason this is a nine-way loop.
///
///  prefix   opcode    form              selector at
///  66       0F B2/B4/B5  ax,  [rbx]     +2   (Lxs_r16_m1616)
///  (none)   0F B2/B4/B5  eax, [rbx]     +4   (Lxs_r32_m1632)
///  48       0F B2/B4/B5  rax, [rbx]     +8   (Lxs_r64_m1664)
#[test]
fn the_offset_width_follows_the_destination_register_and_the_selector_sits_above_it() {
    let mnemonics: [(u8, &str, [iced_x86::Code; 3]); 3] = [
        (
            0xB2,
            "ss",
            [
                iced_x86::Code::Lss_r16_m1616,
                iced_x86::Code::Lss_r32_m1632,
                iced_x86::Code::Lss_r64_m1664,
            ],
        ),
        (
            0xB4,
            "fs",
            [
                iced_x86::Code::Lfs_r16_m1616,
                iced_x86::Code::Lfs_r32_m1632,
                iced_x86::Code::Lfs_r64_m1664,
            ],
        ),
        (
            0xB5,
            "gs",
            [
                iced_x86::Code::Lgs_r16_m1616,
                iced_x86::Code::Lgs_r32_m1632,
                iced_x86::Code::Lgs_r64_m1664,
            ],
        ),
    ];
    // (prefix, offset width, what RAX must hold afterwards). The 16-bit row
    // preserves the upper bits of the register it lands in, which is
    // `try_write_reg`'s rule and not this handler's.
    let widths: [(Option<u8>, usize, u64); 3] = [
        (Some(0x66), 2, 0xAAAA_AAAA_AAAA_0000 | (FAR_OFFSET & 0xFFFF)),
        (None, 4, FAR_OFFSET & 0xFFFF_FFFF),
        (Some(0x48), 8, FAR_OFFSET),
    ];

    for (opcode, which, codes) in mnemonics {
        for (i, (prefix, offset_width, wanted)) in widths.into_iter().enumerate() {
            let mut code = Vec::new();
            code.extend(prefix);
            code.extend_from_slice(&[0x0F, opcode, 0x03]);
            let expected = codes[i];
            assert_decodes_to(&code, 64, expected);

            let mut engine = with_a_far_pointer(EngineMode::Mode64, offset_width);
            engine.reg_write(Register::RAX, 0xAAAA_AAAA_AAAA_AAAA);

            run(&mut engine, &code);

            assert_eq!(
                engine.reg_read(Register::RAX),
                wanted,
                "{expected:?} reads {offset_width} bytes of offset"
            );
            let loaded = match which {
                "ss" => engine.cpu.segments.ss.selector,
                "fs" => engine.cpu.segments.fs.selector,
                _ => engine.cpu.segments.gs.selector,
            };
            assert_eq!(
                loaded, FAR_SELECTOR,
                "{expected:?} reads the selector from +{offset_width} into {which}"
            );
        }
    }
}

#[test]
fn a_fault_on_the_selector_leaves_the_destination_register_alone() {
    // The offset is the last four bytes of the mapped page and the selector
    // would be the first two of the page above it, which is not mapped. Both
    // reads happen before either write, so nothing is applied - a half-done LSS
    // is exactly the state the instruction exists to make impossible, and there
    // is nothing here to roll back with.
    let pointer = 0x7FFC;
    let mut engine = engine_in(EngineMode::Mode64);
    engine
        .memory
        .write(pointer, &(FAR_OFFSET as u32).to_le_bytes())
        .unwrap();
    engine.reg_write(Register::RBX, pointer);
    engine.reg_write(Register::RAX, 0xAAAA_AAAA_AAAA_AAAA);

    engine.memory.write(CODE, &[0x0F, 0xB4, 0x03]).unwrap();
    let err = engine
        .emu_start(CODE, 0, 0, 1)
        .expect_err("the selector is in an unmapped page");

    assert!(
        matches!(err, remu64::EmulatorError::UnmappedMemory { .. }),
        "{err:?}"
    );
    assert_eq!(
        engine.reg_read(Register::RAX),
        0xAAAA_AAAA_AAAA_AAAA,
        "the offset must not have been written before the selector read faulted"
    );
    assert_eq!(
        engine.cpu.segments.fs.selector, 0,
        "and no selector was loaded either"
    );
}
