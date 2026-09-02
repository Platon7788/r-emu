//! The BCD adjusts — AAA, AAS, DAA, DAS, AAM, AAD — against the silicon, in
//! 32-bit mode.
//!
//! # Why these six, and why first
//!
//! They are the first cases this directory has ever run outside long mode, and
//! they were chosen for being the thinnest thing that could be: every one of
//! them reads and writes AL, AH and the flags and touches nothing else. No
//! memory operand, no stack, no address size, no segment — so the excursion has
//! to carry only the state it already proved it can carry, and a divergence
//! here is a divergence about arithmetic rather than about the machinery.
//!
//! They are also, precisely, the instructions `main.rs`'s coverage note named
//! as unreachable: opcodes `37`, `3F`, `27`, `2F`, `D4 ib`, `D5 ib` are all
//! invalid in 64-bit mode, so no 64-bit stub can execute one however it is
//! written. And a real bug lived here — `29c78cd`, AAA and AAS doing their
//! adjustment eight bits wide when the SDM says `AX <- AX + 106H` sixteen bits
//! wide, which shows only when `AL + 6` carries out of the byte and bumps AH
//! twice.
//!
//! # This does not supersede `legacy_bcd_test.rs`
//!
//! It is not the same test written better; it is a structurally different one,
//! and the project's convention is to keep both when that is so. That file
//! asserts values derived from the Intel SDM pseudocode, by hand, for named
//! cases — including the two the pseudocode is easiest to misread, and
//! including `aam` with a zero base, which raises `#DE` on hardware and so can
//! never appear here. This file asserts nothing about what the answer *should*
//! be; it asserts that remu64 and the CPU produce the same one, over inputs
//! nobody chose. Each covers what the other cannot: a shared misreading of the
//! manual survives the first and dies here, and a case the hardware cannot be
//! asked survives here and is caught there.
//!
//! # The encoding check
//!
//! Every case below is assembled with [`asm32`] and then decoded back at
//! bitness 32 by [`verify32`]. That is not ceremony. The one way this whole
//! design fails silently is a case assembled at the wrong bitness: both engines
//! are handed the same bytes and both decode them as 32-bit code, so they agree
//! — about an instruction that is not the one the case is named after. The same
//! guard `strings.rs` puts on its hand-written prefixes, for the same reason.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Mnemonic};

use crate::mode32::host_supports_mode32;
use crate::{AF, BcdReach, CF, Case, Harness, PF, SF, ZF, asm32};

/// Check that the bytes a case carries really are the instruction it names,
/// read as 32-bit code.
///
/// Three things, and each is a way a case lies rather than a box to tick:
///
/// - **one instruction, all the bytes.** Trailing bytes would be executed by
///   both engines and compared as if they were part of the case.
/// - **the mnemonic.** This is the check that catches the failure the whole
///   file is arranged around — bytes produced by the 64-bit assembler, which
///   decode as 32-bit code into something else entirely.
/// - **the immediate**, for the two forms that have one. AAM and AAD take their
///   base from `imm8` rather than from a hard-coded ten, and a case that meant
///   to test base 7 and encoded base 10 would agree with the hardware while
///   testing the case above it.
pub(crate) fn verify32(bytes: &[u8], name: &str, mnemonic: Mnemonic, imm: Option<u8>) {
    let mut decoder = Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE);
    let insn = decoder.decode();
    assert_eq!(
        insn.len(),
        bytes.len(),
        "{name}: encoded {} bytes but only {} decode as one 32-bit instruction",
        bytes.len(),
        insn.len()
    );
    assert_eq!(
        insn.mnemonic(),
        mnemonic,
        "{name}: these bytes are not the instruction the case names when read \
         as 32-bit code"
    );
    if let Some(imm) = imm {
        assert_eq!(
            insn.immediate8(),
            imm,
            "{name}: wrong immediate — the base is an operand, not a constant"
        );
    }
}

/// One roster entry: assemble at bitness 32, prove it decodes back to what the
/// name says, and build the case.
fn bcd(
    name: &str,
    mnemonic: Mnemonic,
    imm: Option<u8>,
    reach: BcdReach,
    flags: u64,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    let bytes = asm32(f);
    verify32(&bytes, name, mnemonic, imm);
    Case::mode32(name, bytes).defined(flags).bcd(reach)
}

/// The roster.
///
/// The flag masks are the SDM's, per instruction, and they differ across the
/// six — which is itself part of what is being tested, since an emulator that
/// computed a plausible ZF for AAA would not be wrong, but one that failed to
/// compute AF would be:
///
/// - **AAA, AAS** define AF and CF. SF, ZF, PF and OF are undefined.
/// - **DAA, DAS** define CF, AF, SF, ZF and PF. Only OF is undefined.
/// - **AAM, AAD** define SF, ZF and PF, all three from AL. AF, CF and OF are
///   undefined.
///
/// AAM and AAD appear twice each: once at base ten, which is the whole reason
/// they are called ASCII adjusts, and once at a base that is not ten, because
/// the immediate is a real operand and an implementation with `10` written into
/// it passes every base-ten case there is. Base 0 is deliberately absent and
/// must stay absent: `aam 0` raises `#DE`, and a fault inside the excursion
/// ends the test process rather than failing a test. `legacy_bcd_test.rs` is
/// where that case is checked, and it is one of the reasons that file stays.
#[test]
fn bcd_adjusts() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        bcd(
            "aaa",
            Mnemonic::Aaa,
            None,
            BcdReach::LowNibble,
            AF | CF,
            |a| a.aaa(),
        ),
        bcd(
            "aas",
            Mnemonic::Aas,
            None,
            BcdReach::LowNibble,
            AF | CF,
            |a| a.aas(),
        ),
        bcd(
            "daa",
            Mnemonic::Daa,
            None,
            BcdReach::LowAndHighNibble,
            CF | PF | AF | ZF | SF,
            |a| a.daa(),
        ),
        bcd(
            "das",
            Mnemonic::Das,
            None,
            BcdReach::LowAndHighNibble,
            CF | PF | AF | ZF | SF,
            |a| a.das(),
        ),
        bcd(
            "aam 10",
            Mnemonic::Aam,
            Some(10),
            BcdReach::LowNibble,
            PF | ZF | SF,
            |a| a.aam(10),
        ),
        bcd(
            "aam 7",
            Mnemonic::Aam,
            Some(7),
            BcdReach::LowNibble,
            PF | ZF | SF,
            |a| a.aam(7),
        ),
        bcd(
            "aad 10",
            Mnemonic::Aad,
            Some(10),
            BcdReach::LowNibble,
            PF | ZF | SF,
            |a| a.aad(10),
        ),
        bcd(
            "aad 7",
            Mnemonic::Aad,
            Some(7),
            BcdReach::LowNibble,
            PF | ZF | SF,
            |a| a.aad(7),
        ),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The encoding guard, pointed at the mistake it exists to catch.
///
/// Five of the six mnemonics above cannot be assembled at bitness 64 at all —
/// `iced` refuses with "The instruction can only be used in 16/32-bit mode" —
/// so for *this* roster the wrong-bitness slip is caught by the assembler
/// before [`verify32`] ever sees it. That is luck, and `decode.rs` is where it
/// runs out: `40-4F` as INC/DEC rather than REX, `63` as ARPL rather than
/// MOVSXD, `mod=00 rm=101` as absolute-disp32 rather than RIP-relative — every
/// one of them an encoding that assembles happily at bitness 64 and means
/// something else there. That file carries the operand and opcode assertions
/// this one does not need.
///
/// `movsxd rax, ebx` is that mistake in miniature, and it is exact: assembled
/// at 64 it is `48 63 C3`, and those three bytes read as 32-bit code are `dec
/// eax` followed by `arpl bx, ax`. A case that named ARPL and reached for the
/// 64-bit assembler would be handed a two-instruction sequence starting with
/// the wrong one, both engines would run it, and they would very likely agree.
/// The guard has to reject it on both counts — length and mnemonic — and this
/// is where that is checked, since no case in the roster above can check it.
#[test]
fn the_encoding_guard_rejects_bytes_assembled_at_the_wrong_bitness() {
    let bytes = crate::asm(|a| a.movsxd(rax, ebx));

    let by_length = std::panic::catch_unwind(|| {
        verify32(
            &bytes,
            "arpl-from-the-64-bit-assembler",
            Mnemonic::Arpl,
            None,
        )
    });
    assert!(
        by_length.is_err(),
        "verify32 accepted {bytes:02x?}, which is `movsxd rax, ebx` at bitness \
         64 and something else entirely at bitness 32"
    );

    // And the mnemonic check on its own, with the length agreement it would
    // otherwise hide behind: `63 C3` is a whole instruction at bitness 32, and
    // it is ARPL, not the MOVSXD the 64-bit assembler was asked for.
    verify32(&bytes[1..], "the tail alone", Mnemonic::Arpl, None);
    let by_mnemonic = std::panic::catch_unwind(|| {
        verify32(&bytes[1..], "the tail alone", Mnemonic::Movsxd, None)
    });
    assert!(
        by_mnemonic.is_err(),
        "verify32 accepted a 32-bit ARPL as the MOVSXD its name claimed"
    );
}

/// And the immediate half of the guard, which *is* live for this roster: `aam
/// 10` and `aam 7` differ in one byte, and nothing else about them differs at
/// all. A case that took its immediate from the wrong place would be a
/// duplicate of its neighbour wearing the neighbour's name.
#[test]
fn the_encoding_guard_rejects_the_wrong_immediate() {
    let bytes = asm32(|a| a.aam(7));
    verify32(&bytes, "aam 7", Mnemonic::Aam, Some(7));

    let wrong = std::panic::catch_unwind(|| verify32(&bytes, "aam 7", Mnemonic::Aam, Some(10)));
    assert!(
        wrong.is_err(),
        "verify32 accepted `aam 7` as the base-ten form, so the two AAM cases \
         could silently be the same case twice"
    );
}
