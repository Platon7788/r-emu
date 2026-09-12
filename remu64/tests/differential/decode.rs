//! The bytes that mean a *different instruction* in 32-bit mode than they do in
//! 64-bit.
//!
//! # Why this roster is the valuable one
//!
//! Everything else in this directory could in principle be checked by a 64-bit
//! oracle that tried harder. These cases could not, and the reason is not that
//! they are hard: it is that a 64-bit stub cannot express them at all. `40` is
//! `INC EAX` here and a REX prefix there. `63` is `ARPL` here and `MOVSXD`
//! there. `8B 0D disp32` names an absolute address here and a RIP-relative one
//! there — a different byte on every run, and never the one the case meant.
//! `D6` is `SALC` here and #UD there. There is no encoding, no prefix and no
//! arrangement of a 64-bit stub that runs these; the compatibility-mode
//! excursion is the only route, and `bcd.rs` proved the route works.
//!
//! # The one way this file fails silently
//!
//! A case assembled at bitness 64. Both engines would be handed the same bytes,
//! both would decode them as 32-bit code, and they would agree — about an
//! instruction that is not the one the case is named after. For `bcd.rs` that
//! could not happen: five of its six mnemonics are refused outright by the
//! assembler at bitness 64. Here the luck runs out. Every single mnemonic below
//! assembles happily at bitness 64 and means something else there, which is
//! precisely why they were chosen.
//!
//! So every case goes through `bcd.rs`'s `verify32` — see [`decode32`] — and
//! every case additionally states *what the same bytes are at bitness 64*, see
//! [`the_same_bytes_are_something_else_at_bitness_64`]. That second assertion is
//! not decoration: it is the claim the roster is built on, and if it ever stops
//! holding for some encoding, that encoding has stopped being a decode
//! divergence and has no business in this file.
//!
//! # Deliberately absent
//!
//! `BOUND`, `LDS`, `LES`, `LFS`, `LGS` and `LSS` are 32-bit-only and
//! **unimplemented in remu64** — every one of them decodes cleanly at bitness 32
//! and falls to the unsupported arm. Cases for them would report "remu64 refused
//! to execute" on every draw and prove only what a `grep` already proves. They
//! are Stage 4B work, and the point of building this oracle first is that they
//! will be gated by it when they land.
//!
//! `PUSHA`/`POPA` and the 4-byte stack width are absent for a different and
//! weaker reason: they are not decode *divergences* — `60`/`61` are #UD in
//! 64-bit mode, so they belong with the BCD adjusts rather than here — and this
//! change did not do them.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register as IcedRegister};

use crate::bcd::verify32 as verify_mnemonic;
use crate::mode32::host_supports_mode32;
use crate::oracle::{STACK_LO, STACK_OFF};
use crate::{AF, CF, Case, Harness, Mode32Reach, OF, PF, SF, ZF, asm32};

/// Where the absolute-`disp32` cases point, as an offset into the data page.
///
/// Inside the window both engines compare — that is what makes a wrong address
/// a reported divergence rather than a silent one — and far below the `STACK_OFF`
/// the harness installs as ESP, so nothing a push or a far-return frame reaches
/// can land on it.
const ABS_OFF: usize = 0x500;

const _: () = {
    assert!(
        ABS_OFF >= STACK_LO,
        "the absolute address must be inside the window both engines compare"
    );
    assert!(
        ABS_OFF + 4 + 0x100 <= STACK_OFF,
        "the absolute address must stay clear of the stack the harness installs"
    );
};

/// Decode a case's bytes back as 32-bit code, having first run them through the
/// shared length-and-mnemonic guard `bcd.rs` applies to every Mode32 case.
///
/// The operand assertions the callers add on top of this are what `bcd.rs` did
/// not need: its six instructions have no operands to get wrong beyond an
/// immediate. Here the operand *is* the case — `40` and `43` differ only in
/// which register they name, and `8B 0D` is a case only because of the ModRM
/// byte after it.
fn decode32(bytes: &[u8], name: &str, mnemonic: Mnemonic) -> Instruction {
    verify_mnemonic(bytes, name, mnemonic, None);
    Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE).decode()
}

/// `INC r32` / `DEC r32` — opcodes `40`-`4F`, which are the sixteen REX
/// prefixes in 64-bit mode.
///
/// The register is the whole content of the encoding: there is no ModRM, the
/// low three bits of the opcode *are* the operand. So the check is on the
/// opcode byte and on the register `iced` reports for it, and a case that named
/// EBX and encoded EAX would otherwise be a duplicate of its neighbour wearing
/// the neighbour's name — the same failure the AAM immediate check exists for.
///
/// The flag mask stays at the full arithmetic set even though INC and DEC do
/// not write CF. Both engines are handed the same incoming CF and neither may
/// touch it, so comparing it turns the default into a check that CF was
/// *preserved* — which is exactly the mistake an implementation that routes INC
/// through its ADD helper makes, and `Mode32Reach::Wrap` is what guarantees some
/// draw could have shown it.
fn inc_dec(up: bool, index: usize) -> Case {
    let (reg, iced_reg) = GPR32[index];
    let name = format!("{} {iced_reg:?}", if up { "inc" } else { "dec" }).to_lowercase();
    let bytes = asm32(|a| if up { a.inc(reg) } else { a.dec(reg) });
    let opcode = if up { 0x40 } else { 0x48 } + index as u8;
    verify_one_byte_inc_dec(&bytes, &name, opcode, up, iced_reg);

    // ESP is the one register whose input the harness pins — `gen_state` writes
    // the oracle's stack pointer into it — so it is the one that can never be
    // seen at 0xFFFFFFFF or 0. The claim is declared rather than exempted, and
    // `finish` checks it in the opposite direction too.
    let pinned = iced_reg == IcedRegister::ESP;
    Case::mode32(name, bytes).reaching(Mode32Reach::Wrap {
        reg: index,
        up,
        pinned,
    })
}

/// The guard `verify32` cannot stand in for, and the reason this family needs
/// one of its own.
///
/// `inc eax` from the *64-bit* assembler is `FF C0` — and `FF C0` read as 32-bit
/// code is also `inc eax`. Same mnemonic, same operand, same length. Every check
/// `bcd.rs` applies passes it, both engines would run it, and they would agree —
/// about the ModRM form, while the case claimed to be testing the one-byte form
/// that is a REX prefix in long mode. The opcode assertion is the only thing
/// that separates the two, which is why it is stated as bytes rather than
/// inferred from the decode.
fn verify_one_byte_inc_dec(bytes: &[u8], name: &str, opcode: u8, up: bool, iced_reg: IcedRegister) {
    assert_eq!(
        bytes,
        [opcode],
        "{name}: this case exists because {opcode:#04x} is a REX prefix in 64-bit mode, so it must be exactly that one byte"
    );
    let insn = decode32(bytes, name, if up { Mnemonic::Inc } else { Mnemonic::Dec });
    assert_eq!(insn.op_count(), 1, "{name}: INC r32 has one operand");
    assert_eq!(
        insn.op0_kind(),
        OpKind::Register,
        "{name}: not a register form"
    );
    assert_eq!(
        insn.op0_register(),
        iced_reg,
        "{name}: the opcode's low three bits name the operand, and they name the wrong one"
    );
}

/// The eight registers `40`-`47` and `48`-`4F` name, in opcode order, with the
/// index each occupies in a generated state.
///
/// Opcode order and `GPR_REGS` order are the same order — AX, CX, DX, BX, SP,
/// BP, SI, DI — which is not a coincidence and is why the index can be the
/// enumeration position, but it is worth stating rather than assuming.
const GPR32: [(AsmRegister32, IcedRegister); 8] = [
    (eax, IcedRegister::EAX),
    (ecx, IcedRegister::ECX),
    (edx, IcedRegister::EDX),
    (ebx, IcedRegister::EBX),
    (esp, IcedRegister::ESP),
    (ebp, IcedRegister::EBP),
    (esi, IcedRegister::ESI),
    (edi, IcedRegister::EDI),
];

/// `40`-`4F`: eight INCs and eight DECs, over every register the one-byte forms
/// can name.
///
/// All sixteen rather than a sample, because the encoding's whole content is
/// which register it names and there is no shared decode path to trust: an
/// implementation that got `40` right and `47` wrong is exactly as plausible as
/// one that got both right.
#[test]
fn inc_and_dec_are_not_rex_prefixes() {
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();
    for up in [true, false] {
        for index in 0..GPR32.len() {
            cases.push(inc_dec(up, index));
        }
    }

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `ARPL r/m16, r16` — opcode `63`, which is `MOVSXD` in 64-bit mode.
///
/// `iced` reports the no-`66` form as `Arpl_r32m16_r32`, with 32-bit register
/// operands even though the semantics are 16-bit; that is the form remu64's
/// `execute_arpl` is written against and the one this roster uses. The
/// `66`-prefixed `Arpl_rm16_r16` is a second encoding of the same instruction
/// and not a second decode divergence, so it is left out.
///
/// **The flag mask is ZF and nothing else.** The SDM writes exactly one line for
/// ARPL's flags, and an oracle that compared the other five would be asserting
/// that both engines preserve flags the architecture says nothing about — a
/// stronger claim than the manual makes, and one this file has no standing to
/// make on remu64's behalf.
fn arpl_reg(dest: usize, src: usize) -> Case {
    let (dest_reg, dest_iced) = GPR32[dest];
    let (src_reg, src_iced) = GPR32[src];
    let name = format!("arpl {dest_iced:?}, {src_iced:?}").to_lowercase();
    let bytes = asm32(|a| a.arpl(dest_reg, src_reg));

    let insn = verify_arpl(&bytes, &name);
    assert_eq!(
        (insn.op0_register(), insn.op1_register()),
        (dest_iced, src_iced),
        "{name}: ARPL's two operands are not interchangeable — the destination is the one that gets written and the source is the one that decides whether it does"
    );
    Case::mode32(name, bytes)
        .defined(ALL)
        .reaching(Mode32Reach::ArplReg { dest, src })
}

/// The same instruction with an absolute-`disp32` destination, which makes it
/// two decode divergences in one encoding: `63` is MOVSXD in 64-bit mode and
/// the `mod=00 rm=101` after it is RIP-relative there.
///
/// Its coverage requirement is ARPL's condition rather than
/// [`Mode32Reach::Data`], because ARPL's condition is the stronger claim: draws
/// that reached both sides of `DEST[RPL] < SRC[RPL]` necessarily saw the dword
/// at that address take more than one value.
fn arpl_abs(abs: u64, src: usize) -> Case {
    let (src_reg, src_iced) = GPR32[src];
    let name = format!("arpl [disp32], {src_iced:?}").to_lowercase();
    let bytes = asm32(|a| a.arpl(dword_ptr(abs), src_reg));

    let insn = verify_arpl(&bytes, &name);
    verify_absolute_operand(&insn, &bytes, &name, 0, abs);
    assert_eq!(
        insn.op1_register(),
        src_iced,
        "{name}: wrong source register"
    );
    Case::mode32(name, bytes)
        .defined(ALL)
        .reaching(Mode32Reach::ArplMem {
            offset: ABS_OFF,
            src,
        })
}

/// What both ARPL forms have in common: the opcode that is MOVSXD in long mode,
/// and a 16-bit selector however wide `iced` draws the registers around it.
fn verify_arpl(bytes: &[u8], name: &str) -> Instruction {
    assert_eq!(
        bytes[0], 0x63,
        "{name}: this case exists because 63 is MOVSXD in 64-bit mode, so 63 is what it must start with"
    );
    let insn = decode32(bytes, name, Mnemonic::Arpl);
    assert_eq!(
        insn.memory_size().size(),
        2,
        "{name}: ARPL adjusts a 16-bit selector, whatever width iced gives its register operands"
    );
    insn
}

/// ARPL: the register form twice, over two different operand pairs, and the
/// absolute-`disp32` memory form.
///
/// Two register pairs rather than one because the operand fields are the only
/// thing that varies in the encoding, and EAX/EBX are the pair `gen_state`
/// deliberately *relates* — five draws in sixteen make them equal or
/// near-equal, which is a different input distribution from the independent
/// ESI/EDI pair and reaches the "RPLs are equal" boundary far more often.
///
/// The memory form doubles as an absolute-`disp32` case; it is listed here
/// rather than with the others because what it must be shown to have reached is
/// ARPL's condition, not merely a varying dword.
#[test]
fn arpl_is_not_movsxd() {
    if !host_supports_mode32() {
        return;
    }

    let mut h = Harness::new();
    let abs = h.mode32_data_base() + ABS_OFF as u64;

    let cases = vec![
        arpl_reg(/* ebx */ 3, /* eax */ 0),
        arpl_reg(/* edi */ 7, /* esi */ 6),
        arpl_abs(abs, /* eax */ 0),
    ];

    h.run_all(cases);
    h.finish();
}

/// A `mod=00, rm=101` memory operand: an absolute `disp32` in 32-bit mode,
/// RIP-relative in 64-bit.
///
/// This is the only family here that needs the address to be a real one both
/// engines map, which is why it takes `abs` from the harness rather than
/// choosing a constant: `Mode32Oracle`'s data page is allocated at run time, and
/// `remu::run_mode32` maps the same base, so the one number names the same byte
/// in both. A hard-coded address would be unmapped in one engine or the other
/// and the case would report a fault rather than a comparison.
///
/// The ModRM check is the case. `mov eax, [disp32]` would assemble as `A1
/// moffs32` — the accumulator short form, which is a real instruction and a real
/// mode divergence but *not this one* — so the roster names ECX, and the
/// assertion on `bytes[1]` is what keeps a future edit from quietly sliding back
/// to the short form.
fn absolute(name: &str, mnemonic: Mnemonic, bytes: Vec<u8>, mem_op: u32, abs: u64) -> Case {
    let insn = decode32(&bytes, name, mnemonic);
    verify_absolute_operand(&insn, &bytes, name, mem_op, abs);
    Case::mode32(name, bytes).reaching(Mode32Reach::Data { offset: ABS_OFF })
}

/// The `mod=00 rm=101` half of the check, shared with [`arpl_abs`].
///
/// The ModRM byte is asserted as a byte rather than inferred from the decode
/// because that is the difference the family is named for: `mov eax, [disp32]`
/// assembles as `A1 disp32`, the accumulator short form, which has no ModRM at
/// all, addresses exactly the same byte, and would agree with the hardware while
/// testing an encoding the case was not named for.
fn verify_absolute_operand(insn: &Instruction, bytes: &[u8], name: &str, mem_op: u32, abs: u64) {
    assert_eq!(
        bytes[1] & 0xC7,
        0x05,
        "{name}: {bytes:02x?} — this case is about mod=00 rm=101, so that is what its ModRM byte has to be"
    );
    assert_eq!(
        insn.op_kind(mem_op),
        OpKind::Memory,
        "{name}: operand {mem_op} is supposed to be the memory one"
    );
    assert_eq!(
        insn.memory_base(),
        IcedRegister::None,
        "{name}: no base register"
    );
    assert_eq!(
        insn.memory_index(),
        IcedRegister::None,
        "{name}: no index register"
    );
    assert!(
        !insn.is_ip_rel_memory_operand(),
        "{name}: read as 32-bit code this must be absolute, not IP-relative"
    );
    assert_eq!(
        insn.memory_displacement64(),
        abs,
        "{name}: the displacement must name the address both engines map"
    );
}

/// Every flag the harness compares. What an instruction that writes none of
/// them must leave alone — see [`absolute_disp32_is_not_rip_relative`].
const ALL: u64 = CF | PF | AF | ZF | SF | OF;

/// The absolute-`disp32` roster: a load, a store, a read-and-flag and a
/// read-modify-write.
///
/// Four rather than one because the three things that could go wrong are
/// independent. A load proves the address was computed; a store proves it was
/// computed for a *write*, which goes through a different path in remu64 and is
/// checked by the byte-for-byte page comparison rather than by a register; the
/// two ADDs prove the operand was read at the right width and that the flags
/// came from it.
///
/// The two MOVs **write** no flags, and that is not the same claim as
/// `.defined(ALL)` — which is what these rows used to say. A flag an instruction
/// does not write is not architecturally undefined, it is architecturally
/// *preserved*, and preservation is a property worth comparing: `MOV` is one of
/// the instructions this engine most obviously could get wrong by routing a
/// store through a helper that updates flags. `bmi_forms.rs` has spelled the
/// same rule the other way round since it was written — "every flag the harness
/// knows about, which is what a flag-free instruction must leave alone" — so
/// the two files disagreed about what a flag-free row should say. These now say
/// `ALL`. The two ADDs keep the default full arithmetic set.
#[test]
fn absolute_disp32_is_not_rip_relative() {
    if !host_supports_mode32() {
        return;
    }

    let mut h = Harness::new();
    let abs = h.mode32_data_base() + ABS_OFF as u64;

    let cases = vec![
        absolute(
            "mov ecx, [disp32]",
            Mnemonic::Mov,
            asm32(|a| a.mov(ecx, dword_ptr(abs))),
            1,
            abs,
        )
        .defined(ALL),
        absolute(
            "mov [disp32], ecx",
            Mnemonic::Mov,
            asm32(|a| a.mov(dword_ptr(abs), ecx)),
            0,
            abs,
        )
        .defined(ALL),
        absolute(
            "add eax, [disp32]",
            Mnemonic::Add,
            asm32(|a| a.add(eax, dword_ptr(abs))),
            1,
            abs,
        ),
        absolute(
            "add [disp32], eax",
            Mnemonic::Add,
            asm32(|a| a.add(dword_ptr(abs), eax)),
            0,
            abs,
        ),
    ];

    h.run_all(cases);
    h.finish();
}

/// `SALC` — opcode `D6`, `AL <- CF ? FFh : 00h`, and #UD in 64-bit mode.
///
/// Undocumented, but implemented by every x86 part there has ever been and by
/// remu64 (`legacy.rs::execute_salc`), which makes it exactly the kind of thing
/// a hardware oracle is for: there is no manual entry to check the
/// implementation against, so the silicon is not merely the best authority, it
/// is the only one.
///
/// It writes no flags, so every one of the six must come out exactly as it went
/// in: `.defined(ALL)`, not the `.defined(ALL)` this row used to carry. `SALC`
/// *reads* CF, which makes the preservation check worth more here than almost
/// anywhere — a handler that consumed the flag through a helper that also wrote
/// one would pass a comparison that looked at none of them. DF is covered
/// either way, since `compare` adds it to every case's mask.
#[test]
fn salc_exists_only_outside_long_mode() {
    if !host_supports_mode32() {
        return;
    }

    let name = "salc";
    let bytes = asm32(|a| a.salc());
    assert_eq!(bytes, vec![0xD6], "{name}: SALC is the single byte D6");
    decode32(&bytes, name, Mnemonic::Salc);

    let mut h = Harness::new();
    h.run_all(vec![
        Case::mode32(name, bytes)
            .defined(ALL)
            .reaching(Mode32Reach::Carry),
    ]);
    h.finish();
}

/// The claim the whole file rests on, stated as an assertion rather than as
/// prose: read as **64-bit** code, every one of these encodings is something
/// else.
///
/// If any line here ever stops holding, the corresponding case has stopped being
/// a decode divergence — it would be reachable from the ordinary 64-bit oracle,
/// and it would belong there instead. This is also the direct check that
/// `verify32`'s mnemonic test has teeth for *this* roster, which is the thing
/// `bcd.rs` could only demonstrate second-hand: there, five of six mnemonics are
/// refused by the assembler at bitness 64, so the guard never had a live case to
/// catch.
#[test]
fn the_same_bytes_are_something_else_at_bitness_64() {
    let at64 = |bytes: &[u8]| {
        let mut d = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
        d.decode()
    };

    // `40` is REX.B. On its own it is an incomplete instruction; followed by a
    // NOP it is a two-byte NOP, and the *length* check in `verify32` is what
    // catches that — a one-byte case whose bytes decode as two instructions, or
    // as half of one, is not the case it claims to be.
    for (up, base) in [(true, 0x40u8), (false, 0x48)] {
        for index in 0..8u8 {
            let opcode = base + index;
            let insn = at64(&[opcode, 0x90]);
            assert_ne!(
                insn.mnemonic(),
                if up { Mnemonic::Inc } else { Mnemonic::Dec },
                "{opcode:#04x} must be a REX prefix at bitness 64, not an INC/DEC"
            );
            assert_eq!(
                insn.len(),
                2,
                "{opcode:#04x} at bitness 64 must consume the byte after it, \
                 which is what makes a one-byte 32-bit case detectable"
            );
        }
    }

    // `63 /r` is MOVSXD.
    for bytes in [vec![0x63u8, 0xC3], vec![0x63, 0xF7]] {
        assert_eq!(
            at64(&bytes).mnemonic(),
            Mnemonic::Movsxd,
            "{bytes:02x?} must be MOVSXD at bitness 64"
        );
    }

    // `mod=00 rm=101` is RIP-relative, so the address it names is a different
    // number in each engine and never the one the case meant.
    for bytes in [
        vec![0x8Bu8, 0x0D, 0x00, 0x05, 0x00, 0x00],
        vec![0x89, 0x0D, 0x00, 0x05, 0x00, 0x00],
        vec![0x03, 0x05, 0x00, 0x05, 0x00, 0x00],
        vec![0x01, 0x05, 0x00, 0x05, 0x00, 0x00],
    ] {
        assert!(
            at64(&bytes).is_ip_rel_memory_operand(),
            "{bytes:02x?} must be RIP-relative at bitness 64"
        );
    }

    // `D6` is not an instruction at all in long mode.
    assert_eq!(
        at64(&[0xD6]).mnemonic(),
        Mnemonic::INVALID,
        "D6 must be invalid at bitness 64"
    );
}

/// The INC/DEC opcode guard, pointed at the mistake it exists to catch.
///
/// This is the one check in the file that `verify32` cannot stand in for.
/// `inc eax` from the *64-bit* assembler is `FF C0`, and `FF C0` read as 32-bit
/// code is *also* `inc eax` — same mnemonic, same operand, same length. Every
/// check `bcd.rs` applies passes it. Both engines would run it and agree, and
/// the case would have tested the ModRM form while claiming to test the
/// one-byte form that is a REX prefix in long mode. Nothing but the opcode
/// assertion separates the two.
#[test]
fn the_opcode_check_rejects_the_modrm_form_of_inc() {
    let modrm = crate::asm(|a| a.inc(eax));
    assert_eq!(modrm, vec![0xFF, 0xC0], "the 64-bit assembler picks FF /0");

    // It passes the shared guard: bitness 32 reads those bytes as `inc eax` too.
    verify_mnemonic(&modrm, "inc-from-the-64-bit-assembler", Mnemonic::Inc, None);

    let wrong = std::panic::catch_unwind(|| {
        verify_one_byte_inc_dec(&modrm, "inc eax", 0x40, true, IcedRegister::EAX)
    });
    assert!(
        wrong.is_err(),
        "the opcode check accepted {modrm:02x?}, which is the ModRM form and not the 0x40 that is a REX prefix in 64-bit mode"
    );
}

/// The same guard for the register field: a case that named EBX and encoded EAX
/// would be a duplicate of its neighbour wearing the neighbour's name.
#[test]
fn the_opcode_check_rejects_the_wrong_register() {
    let bytes = asm32(|a| a.inc(ebx));
    verify_one_byte_inc_dec(&bytes, "inc ebx", 0x43, true, IcedRegister::EBX);

    let wrong = std::panic::catch_unwind(|| {
        verify_one_byte_inc_dec(&bytes, "inc ebx", 0x43, true, IcedRegister::EAX)
    });
    assert!(
        wrong.is_err(),
        "the register check accepted `inc ebx` as `inc eax`, so the sixteen one-byte cases could silently be one case sixteen times"
    );
}

/// And the ARPL guard pointed at the mistake, live.
///
/// `movsxd ebx, eax` from the *64-bit* assembler is `63 D8`, and read as 32-bit
/// code that is `arpl eax, ebx` — the same mnemonic, the operands the other way
/// round. So the mnemonic check alone accepts it, and the operand assertion in
/// [`arpl_reg`] is what refuses it. That is the failure mode this roster has
/// that `bcd.rs`'s did not: not a different instruction, a different *operand
/// order* in the same one, which no amount of comparing two engines would ever
/// reveal — both would adjust the wrong selector, identically.
#[test]
fn the_operand_checks_reject_a_case_built_at_the_wrong_bitness() {
    let wrong = [0x63u8, 0xD8];
    assert_eq!(
        Decoder::with_ip(64, &wrong, 0, DecoderOptions::NONE)
            .decode()
            .mnemonic(),
        Mnemonic::Movsxd,
        "63 D8 is what the 64-bit assembler emits for `movsxd ebx, eax`"
    );

    // It passes the mnemonic guard — this is the point.
    verify_mnemonic(
        &wrong,
        "arpl-from-the-64-bit-assembler",
        Mnemonic::Arpl,
        None,
    );
    verify_arpl(&wrong, "arpl-from-the-64-bit-assembler");

    // And fails the operand one, because a case naming `ebx, eax` means the
    // destination is EBX.
    let insn = Decoder::with_ip(32, &wrong, 0, DecoderOptions::NONE).decode();
    assert_eq!(
        (insn.op0_register(), insn.op1_register()),
        (IcedRegister::EAX, IcedRegister::EBX),
        "63 D8 is `arpl eax, ebx`, the reverse of what `arpl_reg(ebx, eax)` means"
    );

    // Stated the way the builder states it, so the assertion that would fire is
    // the assertion under test rather than a restatement of it.
    let named = (IcedRegister::EBX, IcedRegister::EAX);
    assert_ne!(
        (insn.op0_register(), insn.op1_register()),
        named,
        "the operand check must refuse these bytes for the case that names them"
    );
}

/// The ModRM guard, pointed at the encoding it exists to keep out.
///
/// `mov eax, [disp32]` is `A1 disp32`, the accumulator short form — five bytes,
/// no ModRM at all. It is a perfectly good instruction and it addresses the same
/// byte, so both engines would agree about it and a roster that used it would
/// pass while testing an encoding it was not named for.
#[test]
fn the_modrm_check_rejects_the_accumulator_short_form() {
    let short = asm32(|a| a.mov(eax, dword_ptr(0x0012_3450u64)));
    assert_eq!(short[0], 0xA1, "mov eax, [disp32] is the A1 moffs32 form");

    let wrong = std::panic::catch_unwind(|| {
        absolute("mov eax, [disp32]", Mnemonic::Mov, short, 1, 0x0012_3450)
    });
    assert!(
        wrong.is_err(),
        "the ModRM check accepted A1, which has no ModRM byte and is not the \
         mod=00 rm=101 encoding this roster is about"
    );
}
