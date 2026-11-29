//! The instruction batch. Grouped so a divergence names a category rather than
//! a single opaque test.
//!
//! Each case declares which flags the SDM actually *defines* for it. Flags left
//! undefined by the architecture are excluded from the comparison: hardware
//! produces some value, but remu64 producing a different one is not a bug, and
//! comparing them would bury real findings in noise.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{AF, CF, Case, Harness, IntReach, OF, PF, SF, X87_SRC_B, ZF, asm};

/// Attach the integer reach tally to a whole roster.
///
/// `two_sided` is each case's own declared flag set minus `pinned` — the flags
/// the architecture fixes to a single value for that family — and `carry_in`
/// comes from the mnemonic: `ADC` and `SBB` are the two instructions in this
/// file whose *result* reads the incoming CF, so they are the two whose draws
/// have to have arrived with it both ways. See [`IntReach`] for why one-sided
/// flag coverage is the shape of this project's founding bug.
///
/// Derived from the roster rather than written per case on purpose. A
/// per-case knob is a per-case invitation to drop the flag that fails, and
/// the one thing a coverage assertion must not be is adjustable from the side
/// that it constrains.
fn with_reach(cases: Vec<Case>, pinned: impl Fn(&Case) -> u64) -> Vec<Case> {
    cases
        .into_iter()
        .map(|c| {
            let carry_in = c.name.starts_with("adc ") || c.name.starts_with("sbb ");
            let two_sided = c.flags & !pinned(&c);
            c.integer(IntReach {
                two_sided,
                carry_in,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// ADC / SBB — carry *propagation*, the category with the worst track record in
// this emulator. The known-bad implementation folded the incoming carry into
// the source operand, which silently loses the carry when the source is all
// ones for the operand width; that is one draw away for the generator.
// ---------------------------------------------------------------------------

#[test]
fn adc_sbb_carry_propagation() {
    let cases = vec![
        Case::new("adc r64,r64", asm(|a| a.adc(rax, rbx))),
        Case::new("adc r32,r32", asm(|a| a.adc(eax, ebx))),
        Case::new("adc r16,r16", asm(|a| a.adc(ax, bx))),
        // The eleven accumulator rows below name their register explicitly —
        // `adc rax,imm32` rather than `adc r64,imm32` — because `alu_forms.rs`
        // introduced ModRM rows for the same nine mnemonics and widths, and a
        // case's name is not decoration here: `seed_for` derives its whole RNG
        // stream from the name, so two cases sharing one would have drawn the
        // *identical* input sequence instead of two independent ones, and a
        // divergence line would not say which encoding diverged. Accumulator
        // rows say `al`/`ax`/`eax`/`rax`; ModRM rows say `r8`/`r16`/`r32`/`r64`.
        Case::new("adc r8,r8", asm(|a| a.adc(al, bl))),
        Case::new("adc rax,imm32", asm(|a| a.adc(rax, -1i32))),
        Case::new("adc eax,imm32", asm(|a| a.adc(eax, -1i32))),
        Case::new("adc ax,imm16", asm(|a| a.adc(ax, 0xFFFFu32 as i32))),
        Case::new("adc al,imm8", asm(|a| a.adc(al, 0xFFu32 as i32))),
        // Named `adc r64,imm8sx` until the ALU-forms batch measured it. It is
        // not: iced's `CodeAsmAdc<AsmRegister64, i32>` tests `op0 == RAX`
        // before it tests whether the immediate fits in a byte, so an
        // accumulator destination never reaches `Adc_rm64_imm8` however small
        // the immediate. What this case has always assembled is
        // `Adc_RAX_imm32`, which is why `Adc_rm64_imm8` sat in the census gap
        // list beside a case that claimed to cover it. The sign-extended byte
        // forms are in `alu_forms.rs`, with a non-accumulator destination and
        // an immediate whose bit 7 is set.
        Case::new("adc rax,imm32(small)", asm(|a| a.adc(rax, 1i32))),
        Case::new("adc r8h,r8", asm(|a| a.adc(ah, bl))),
        Case::new("adc rex.r64,r64", asm(|a| a.adc(r8, r9))),
        Case::new("sbb r64,r64", asm(|a| a.sbb(rax, rbx))),
        Case::new("sbb r32,r32", asm(|a| a.sbb(eax, ebx))),
        Case::new("sbb r16,r16", asm(|a| a.sbb(ax, bx))),
        Case::new("sbb r8,r8", asm(|a| a.sbb(al, bl))),
        Case::new("sbb rax,imm32", asm(|a| a.sbb(rax, -1i32))),
        Case::new("sbb eax,imm32", asm(|a| a.sbb(eax, -1i32))),
        Case::new("sbb al,imm8", asm(|a| a.sbb(al, 0xFFu32 as i32))),
        Case::new("sbb r64,rsame", asm(|a| a.sbb(rax, rax))),
    ];
    // `sbb rax,rax` is the one row here whose operands pin a flag. Its result
    // is `-CF`, so it is `0x00` or `0xFF…FF`: the low byte has an even number
    // of set bits either way, which makes PF **1** on every possible draw, and
    // `x - x - CF` lands in {0, -1}, which never overflows signed, so OF is
    // **0** on every possible draw. Both are the architecture and not the
    // generator, and both are still compared — a handler that cleared PF there
    // is a divergence. They are simply not two-sided.
    let cases = with_reach(cases, |c| {
        if c.name == "sbb r64,rsame" {
            PF | OF
        } else {
            0
        }
    });
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The rest of the additive family, including the two that deliberately leave
// CF alone (INC/DEC) — comparing CF there checks preservation.
// ---------------------------------------------------------------------------

#[test]
fn add_sub_cmp_neg_inc_dec() {
    let cases = vec![
        Case::new("add r64,r64", asm(|a| a.add(rax, rbx))),
        Case::new("add r32,r32", asm(|a| a.add(eax, ebx))),
        Case::new("add r16,r16", asm(|a| a.add(ax, bx))),
        Case::new("add r8,r8", asm(|a| a.add(al, bl))),
        Case::new("add rax,imm32", asm(|a| a.add(rax, i32::MIN))),
        Case::new("sub r64,r64", asm(|a| a.sub(rax, rbx))),
        Case::new("sub r32,r32", asm(|a| a.sub(eax, ebx))),
        Case::new("sub r16,r16", asm(|a| a.sub(ax, bx))),
        Case::new("sub r8,r8", asm(|a| a.sub(al, bl))),
        Case::new("sub rax,imm32", asm(|a| a.sub(rax, i32::MIN))),
        Case::new("cmp r64,r64", asm(|a| a.cmp(rax, rbx))),
        Case::new("cmp r32,r32", asm(|a| a.cmp(eax, ebx))),
        Case::new("cmp r8,r8", asm(|a| a.cmp(al, bl))),
        Case::new("neg r64", asm(|a| a.neg(rax))),
        Case::new("neg r32", asm(|a| a.neg(eax))),
        Case::new("neg r16", asm(|a| a.neg(ax))),
        Case::new("neg r8", asm(|a| a.neg(al))),
        Case::new("inc r64", asm(|a| a.inc(rax))),
        Case::new("inc r32", asm(|a| a.inc(eax))),
        Case::new("inc r16", asm(|a| a.inc(ax))),
        Case::new("inc r8", asm(|a| a.inc(al))),
        Case::new("dec r64", asm(|a| a.dec(rax))),
        Case::new("dec r32", asm(|a| a.dec(eax))),
        Case::new("dec r16", asm(|a| a.dec(ax))),
        Case::new("dec r8", asm(|a| a.dec(al))),
        Case::new("xadd r64,r64", asm(|a| a.xadd(rax, rbx))),
        Case::new("xadd r32,r32", asm(|a| a.xadd(eax, ebx))),
        Case::new("xadd r8,r8", asm(|a| a.xadd(al, bl))),
        // XADD with **one** register, which is the only form in which the
        // order of its two writes is observable at all.
        //
        // The SDM's pseudocode is `TEMP <- SRC + DEST; SRC <- DEST; DEST <-
        // TEMP` — the sum is written last. With two distinct registers that
        // ordering decides nothing, and every row above uses two distinct
        // registers, so the roster could not tell a handler that wrote DEST
        // first from one that wrote it last. `b26880b` is what the old handler
        // did: DEST then SRC, which on `xadd rax, rax` leaves the *old* value
        // where the sum belongs. Measured on the host, `xadd rax, rax` on 3
        // gives 6, on `0x8000_0000_0000_0000` gives 0 with CF, ZF and OF, and
        // on all-ones gives `...FE` with CF, AF and SF.
        Case::new("xadd r64,r64 (same)", asm(|a| a.xadd(rax, rax))),
        Case::new("xadd r32,r32 (same)", asm(|a| a.xadd(eax, eax))),
        Case::new("xadd r16,r16 (same)", asm(|a| a.xadd(ax, ax))),
        Case::new("xadd r8,r8 (same)", asm(|a| a.xadd(al, al))),
        Case::new("cmpxchg r64,r64", asm(|a| a.cmpxchg(rbx, rcx))),
        Case::new("cmpxchg r32,r32", asm(|a| a.cmpxchg(ebx, ecx))),
        Case::new("cmpxchg r8,r8", asm(|a| a.cmpxchg(bl, cl))),
        // CMPXCHG's three operands are DEST, SRC and the accumulator, and the
        // rows above keep all three distinct — which is the easy arrangement,
        // because it is the one where no write can be observed to have landed
        // in the wrong order. The three below each collapse one of the pairs.
        // Measured on the host:
        //
        //   cmpxchg rbx, rbx  rax=5 rbx=9 -> rax=9 rbx=9  (DEST == SRC)
        //   cmpxchg rax, rcx  rax=5 rcx=9 -> rax=9 rcx=9  ZF always set
        //   cmpxchg rbx, rax  rax=5 rbx=9 -> rax=9 rbx=9  (SRC is the accumulator)
        //
        // The middle one is the sharp one: when DEST *is* the accumulator the
        // comparison is RAX against RAX, so the equal branch is taken on every
        // draw and RAX must end holding SRC. A handler that wrote the "not
        // equal" fallback `AL/AX/EAX/RAX <- DEST` after the equal branch's
        // `DEST <- SRC` would leave the old value there and no distinct-operand
        // row could see it.
        Case::new("cmpxchg r64,r64 (same)", asm(|a| a.cmpxchg(rbx, rbx))),
        Case::new(
            "cmpxchg rax,r64 (dest is the accumulator)",
            asm(|a| a.cmpxchg(rax, rcx)),
        ),
        Case::new(
            "cmpxchg r64,rax (src is the accumulator)",
            asm(|a| a.cmpxchg(rbx, rax)),
        ),
    ];
    // Two rows carry a fixed immediate that pins a flag, and one of those two
    // also puts a flag out of the generator's reach:
    //
    // * `add rax,imm32` and `sub rax,imm32` both use `i32::MIN`, whose low
    //   nibble is **zero**. AF is the carry out of bit 3, and adding or
    //   subtracting zero there never produces one, so AF is 0 on every
    //   possible draw. The architecture pins it.
    // * `sub rax,imm32` reaches a zero result only when RAX is exactly
    //   `0xFFFF_FFFF_8000_0000`, the sign-extension of that immediate.
    //   `EDGE_VALUES` does not contain it — it contains
    //   `0x0000_0000_8000_0000`, which is why the `add` row **does** reach ZF
    //   both ways — so this is a `2^-64` event, which no draw budget this
    //   suite could carry will see. That one is the generator's limit and not
    //   the architecture's, and it is recorded here rather than quietly
    //   dropped: the one-line fix is an entry in `EDGE_VALUES`, which was left
    //   alone because changing that table reshuffles every draw of every case
    //   in the harness.
    //
    // And one row where the architecture pins all six at once. `cmpxchg rax,
    // rcx` compares the accumulator with **itself**, so the subtraction the
    // flags come from is `RAX - RAX` on every possible draw: zero, with CF, AF,
    // SF and OF clear and ZF and PF set, whatever was drawn. That is the whole
    // point of the row — the equal branch is the one that is otherwise reached
    // by luck — and it is exactly the shape `sbb r64,rsame` already has above:
    // the flags are still compared, they simply cannot be two-sided.
    let cases = with_reach(cases, |c| match c.name.as_str() {
        "add rax,imm32" => AF,
        "sub rax,imm32" => AF | ZF,
        "cmpxchg rax,r64 (dest is the accumulator)" => CF | PF | AF | ZF | SF | OF,
        _ => 0,
    });
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Shifts and rotates. The count comes from CL, whose low bits the generator
// biases toward 0, 1, 31, 32, 63 and 64 — so the shift-by-zero case (which
// must leave *every* flag alone, and got that wrong before `f421740`) and the
// count-masking boundaries are all hit routinely.
//
// OF is only architecturally defined for a count of 1. For the single shifts
// that means the CL forms leave it out and the `,1` forms keep it, which is
// what the masks below say. For the **double** shifts it used to mean the same
// thing, and that was the error: `Case::double_shift` now decides OF per draw,
// so a `SHLD`/`SHRD` whose drawn count lands on 1 has the flag compared instead
// of excluded. The old sentence here — "the CL forms compare it only where the
// shift leaves it alone by definition (the rotates)" — described a roster in
// which the one family whose OF rule had a bug in it was the family that never
// compared OF.
// ---------------------------------------------------------------------------

#[test]
fn shifts_and_rotates() {
    let cases = vec![
        // Logical/arithmetic shifts: AF undefined always, OF undefined unless
        // the count is 1.
        Case::new("shl r64,cl", asm(|a| a.shl(rax, cl)))
            .defined(CF | PF | ZF | SF)
            .cl_shift(64)
            .of_by_count(64, 0xFF),
        Case::new("shl r32,cl", asm(|a| a.shl(eax, cl)))
            .defined(CF | PF | ZF | SF)
            .cl_shift(32)
            .of_by_count(32, 0xFF),
        Case::new("shl r16,cl", asm(|a| a.shl(ax, cl)))
            .defined(CF | PF | ZF | SF)
            .cl_shift(16)
            .of_by_count(16, 0xFF),
        Case::new("shl r8,cl", asm(|a| a.shl(al, cl)))
            .defined(CF | PF | ZF | SF)
            .cl_shift(8)
            .of_by_count(8, 0xFF),
        Case::new("shr r64,cl", asm(|a| a.shr(rax, cl)))
            .defined(CF | PF | ZF | SF)
            .cl_shift(64)
            .of_by_count(64, 0xFF),
        Case::new("shr r32,cl", asm(|a| a.shr(eax, cl)))
            .defined(CF | PF | ZF | SF)
            .cl_shift(32)
            .of_by_count(32, 0xFF),
        Case::new("shr r16,cl", asm(|a| a.shr(ax, cl)))
            .defined(CF | PF | ZF | SF)
            .cl_shift(16)
            .of_by_count(16, 0xFF),
        Case::new("shr r8,cl", asm(|a| a.shr(al, cl)))
            .defined(CF | PF | ZF | SF)
            .cl_shift(8)
            .of_by_count(8, 0xFF),
        Case::new("sar r64,cl", asm(|a| a.sar(rax, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(64, 0xFF),
        Case::new("sar r32,cl", asm(|a| a.sar(eax, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(32, 0xFF),
        Case::new("sar r16,cl", asm(|a| a.sar(ax, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(16, 0xFF),
        Case::new("sar r8,cl", asm(|a| a.sar(al, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(8, 0xFF),
        // Count of exactly 1: OF becomes defined.
        Case::new("shl r64,1", asm(|a| a.shl(rax, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("shl r32,1", asm(|a| a.shl(eax, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("shl r8,1", asm(|a| a.shl(al, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("shr r64,1", asm(|a| a.shr(rax, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("shr r32,1", asm(|a| a.shr(eax, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("shr r8,1", asm(|a| a.shr(al, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("sar r64,1", asm(|a| a.sar(rax, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("sar r32,1", asm(|a| a.sar(eax, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("sar r8,1", asm(|a| a.sar(al, 1i32))).defined(CF | PF | ZF | SF | OF),
        // Fixed counts straddling the mask boundary.
        Case::new("shl r32,31", asm(|a| a.shl(eax, 31i32))).defined(CF | PF | ZF | SF),
        Case::new("shl r64,63", asm(|a| a.shl(rax, 63i32))).defined(CF | PF | ZF | SF),
        Case::new("shr r16,15", asm(|a| a.shr(ax, 15i32))).defined(CF | PF | ZF | SF),
        Case::new("sar r8,7", asm(|a| a.sar(al, 7i32))).defined(CF | PF | ZF | SF),
        // Rotates: SF/ZF/AF/PF are *unaffected*, so comparing them checks that
        // remu64 leaves them alone. OF is defined only for a count of 1.
        Case::new("rol r64,cl", asm(|a| a.rol(rax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(64, 0xFF),
        Case::new("rol r32,cl", asm(|a| a.rol(eax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(32, 0xFF),
        Case::new("rol r16,cl", asm(|a| a.rol(ax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(16, 0xFF),
        Case::new("rol r8,cl", asm(|a| a.rol(al, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(8, 0xFF),
        Case::new("ror r64,cl", asm(|a| a.ror(rax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(64, 0xFF),
        Case::new("ror r32,cl", asm(|a| a.ror(eax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(32, 0xFF),
        Case::new("ror r16,cl", asm(|a| a.ror(ax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(16, 0xFF),
        Case::new("ror r8,cl", asm(|a| a.ror(al, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(8, 0xFF),
        Case::new("rol r64,1", asm(|a| a.rol(rax, 1i32))),
        Case::new("rol r8,1", asm(|a| a.rol(al, 1i32))),
        Case::new("ror r64,1", asm(|a| a.ror(rax, 1i32))),
        Case::new("ror r8,1", asm(|a| a.ror(al, 1i32))),
        // Rotate-through-carry: the incoming CF is part of the datapath, so
        // these exercise carry plumbing the plain rotates do not.
        Case::new("rcl r64,cl", asm(|a| a.rcl(rax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(64, 0xFF),
        Case::new("rcl r32,cl", asm(|a| a.rcl(eax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(32, 0xFF),
        Case::new("rcl r16,cl", asm(|a| a.rcl(ax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(16, 0xFF),
        Case::new("rcl r8,cl", asm(|a| a.rcl(al, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(8, 0xFF),
        Case::new("rcr r64,cl", asm(|a| a.rcr(rax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(64, 0xFF),
        Case::new("rcr r32,cl", asm(|a| a.rcr(eax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(32, 0xFF),
        Case::new("rcr r16,cl", asm(|a| a.rcr(ax, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(16, 0xFF),
        Case::new("rcr r8,cl", asm(|a| a.rcr(al, cl)))
            .defined(CF | PF | AF | ZF | SF)
            .of_by_count(8, 0xFF),
        Case::new("rcl r64,1", asm(|a| a.rcl(rax, 1i32))),
        Case::new("rcl r8,1", asm(|a| a.rcl(al, 1i32))),
        Case::new("rcr r64,1", asm(|a| a.rcr(rax, 1i32))),
        Case::new("rcr r8,1", asm(|a| a.rcr(al, 1i32))),
        // Double-precision shifts: AF undefined, OF undefined unless count 1.
        //
        // `.of_by_count(w, 0xFF)` is what makes that second clause a rule the
        // oracle applies rather than a sentence in a comment. Before it, every
        // row here said `.defined(CF | PF | ZF | SF)` and stopped — so OF, the
        // one flag the SDM pins for this family beyond CF/PF/ZF/SF, was never
        // compared, and `execute_shrd`'s OF was wrong in all three arms for as
        // long as the roster existed (`ae06a7e`). The count is drawn, so the
        // flag is in the comparison for the draws that land on 1 (defined: the
        // sign change of the destination) and on 0 (defined: preserved, the
        // instruction is a no-op), and out of it for the rest.
        Case::new("shld r64,r64,cl", asm(|a| a.shld(rax, rbx, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(64, 0xFF),
        Case::new("shld r32,r32,cl", asm(|a| a.shld(eax, ebx, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(32, 0xFF),
        Case::new("shld r16,r16,cl", asm(|a| a.shld(ax, bx, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(16, 0xFF)
            .cl_max(16),
        Case::new("shrd r64,r64,cl", asm(|a| a.shrd(rax, rbx, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(64, 0xFF),
        Case::new("shrd r32,r32,cl", asm(|a| a.shrd(eax, ebx, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(32, 0xFF),
        Case::new("shrd r16,r16,cl", asm(|a| a.shrd(ax, bx, cl)))
            .defined(CF | PF | ZF | SF)
            .of_by_count(16, 0xFF)
            .cl_max(16),
        Case::new("shld r64,r64,7", asm(|a| a.shld(rax, rbx, 7i32))).defined(CF | PF | ZF | SF),
        Case::new("shrd r32,r32,17", asm(|a| a.shrd(eax, ebx, 17i32))).defined(CF | PF | ZF | SF),
        // And the count of 1 written into the encoding, at both mnemonics and
        // all three widths. The CL rows above reach a count of 1 often — the
        // generator biases the low bits of the drawn count toward 0, 1, 31 and
        // 32 — but "often" is a property of the generator, and the flag whose
        // absence hid `ae06a7e` should not be compared only when a draw is kind.
        // These six compare OF on **every** iteration, with no per-draw rule
        // involved, which is what makes them the rows that cannot silently stop
        // testing it. OF is in the mask unconditionally; AF stays out, which is
        // the family's own exclusion and is the SDM's "AF is undefined".
        Case::new("shld r64,r64,1", asm(|a| a.shld(rax, rbx, 1i32)))
            .defined(CF | PF | ZF | SF | OF),
        Case::new("shld r32,r32,1", asm(|a| a.shld(eax, ebx, 1i32)))
            .defined(CF | PF | ZF | SF | OF),
        Case::new("shld r16,r16,1", asm(|a| a.shld(ax, bx, 1i32))).defined(CF | PF | ZF | SF | OF),
        Case::new("shrd r64,r64,1", asm(|a| a.shrd(rax, rbx, 1i32)))
            .defined(CF | PF | ZF | SF | OF),
        Case::new("shrd r32,r32,1", asm(|a| a.shrd(eax, ebx, 1i32)))
            .defined(CF | PF | ZF | SF | OF),
        Case::new("shrd r16,r16,1", asm(|a| a.shrd(ax, bx, 1i32))).defined(CF | PF | ZF | SF | OF),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Logic. AF is undefined for the whole family; CF and OF are architecturally
// cleared, so they stay in the comparison.
// ---------------------------------------------------------------------------

#[test]
fn logical_ops() {
    let defined = CF | PF | ZF | SF | OF;
    let cases = vec![
        Case::new("and r64,r64", asm(|a| a.and(rax, rbx))).defined(defined),
        Case::new("and r32,r32", asm(|a| a.and(eax, ebx))).defined(defined),
        Case::new("and r16,r16", asm(|a| a.and(ax, bx))).defined(defined),
        Case::new("and r8,r8", asm(|a| a.and(al, bl))).defined(defined),
        Case::new("or r64,r64", asm(|a| a.or(rax, rbx))).defined(defined),
        Case::new("or r32,r32", asm(|a| a.or(eax, ebx))).defined(defined),
        Case::new("or r8,r8", asm(|a| a.or(al, bl))).defined(defined),
        Case::new("xor r64,r64", asm(|a| a.xor(rax, rbx))).defined(defined),
        Case::new("xor r32,r32", asm(|a| a.xor(eax, ebx))).defined(defined),
        Case::new("xor r8,r8", asm(|a| a.xor(al, bl))).defined(defined),
        Case::new("test r64,r64", asm(|a| a.test(rax, rbx))).defined(defined),
        Case::new("test r32,r32", asm(|a| a.test(eax, ebx))).defined(defined),
        Case::new("test r8,r8", asm(|a| a.test(al, bl))).defined(defined),
        Case::new("and rax,imm32", asm(|a| a.and(rax, -256i32))).defined(defined),
        Case::new("or eax,imm32", asm(|a| a.or(eax, 0x0F0Fi32))).defined(defined),
        // NOT writes no flags at all: this is purely a preservation check.
        Case::new("not r64", asm(|a| a.not(rax))),
        Case::new("not r32", asm(|a| a.not(eax))),
        Case::new("not r8", asm(|a| a.not(al))),
    ];
    // CF and OF are pinned for this family — the SDM says "The OF and CF flags
    // are cleared" for AND/OR/XOR/TEST, so a draw that set either would be a
    // divergence and not a reach. They stay in the comparison; they are just
    // not two-sided. The three `not` cases declare the full arithmetic set and
    // write none of it, so for them every flag is a *preserved input* and
    // reaching both answers is what shows the preservation was tested against
    // both — the same claim, from the other side.
    //
    // Plus two rows whose own immediate pins a third flag. `and rax,imm32`
    // masks with `-256`, so the result's low byte is always `0x00` and PF —
    // the parity of that byte — is always 1. `or eax,imm32` ORs in `0x0F0F`,
    // which is not zero, so the result never is and ZF is always 0. Both are
    // the architecture's answer for those operands, not the generator's luck.
    let cases = with_reach(cases, |c| {
        CF | OF
            | match c.name.as_str() {
                "and rax,imm32" => PF,
                "or eax,imm32" => ZF,
                _ => 0,
            }
    });
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Bit test / scan / count. These define very little: BT* only CF, BSF/BSR only
// ZF (and leave the destination *unmodified* on a zero source, which is the
// part emulators usually get wrong).
// ---------------------------------------------------------------------------

#[test]
fn bit_ops() {
    let cases = vec![
        // CF | ZF, not CF. The SDM's flag line for the whole BT family is "the
        // CF flag contains the value of the selected bit. The ZF flag is
        // unaffected. The OF, SF, AF, and PF flags are undefined" — so ZF is
        // architecturally pinned, by preservation, and excluding it deleted the
        // one check that an implementation which computed a ZF from the read
        // operand (the obvious thing to do if the write-back went through a
        // shared arithmetic helper) would fail. `final_forms.rs`'s
        // `bit_test_forms` has said `CF | ZF` since it was written; these rows
        // said `CF`, and the two files disagreed about the same instruction.
        // Measured on the host: entering `bt`/`bts` with all six set leaves
        // PF, AF, ZF, SF and OF exactly as they were and replaces only CF.
        Case::new("bt r64,r64", asm(|a| a.bt(rax, rbx))).defined(CF | ZF),
        Case::new("bt r32,r32", asm(|a| a.bt(eax, ebx))).defined(CF | ZF),
        Case::new("bt r16,r16", asm(|a| a.bt(ax, bx))).defined(CF | ZF),
        Case::new("bts r64,r64", asm(|a| a.bts(rax, rbx))).defined(CF | ZF),
        Case::new("btr r64,r64", asm(|a| a.btr(rax, rbx))).defined(CF | ZF),
        Case::new("btc r64,r64", asm(|a| a.btc(rax, rbx))).defined(CF | ZF),
        Case::new("bts r32,r32", asm(|a| a.bts(eax, ebx))).defined(CF | ZF),
        Case::new("btr r32,r32", asm(|a| a.btr(eax, ebx))).defined(CF | ZF),
        Case::new("btc r32,r32", asm(|a| a.btc(eax, ebx))).defined(CF | ZF),
        Case::new("bt r64,imm8", asm(|a| a.bt(rax, 63i32))).defined(CF | ZF),
        Case::new("bts r32,imm8", asm(|a| a.bts(eax, 31i32))).defined(CF | ZF),
        Case::new("bsf r64,r64", asm(|a| a.bsf(rax, rbx))).defined(ZF),
        Case::new("bsf r32,r32", asm(|a| a.bsf(eax, ebx))).defined(ZF),
        Case::new("bsf r16,r16", asm(|a| a.bsf(ax, bx))).defined(ZF),
        Case::new("bsr r64,r64", asm(|a| a.bsr(rax, rbx))).defined(ZF),
        Case::new("bsr r32,r32", asm(|a| a.bsr(eax, ebx))).defined(ZF),
        Case::new("bsr r16,r16", asm(|a| a.bsr(ax, bx))).defined(ZF),
        Case::new("tzcnt r64,r64", asm(|a| a.tzcnt(rax, rbx))).defined(CF | ZF),
        Case::new("tzcnt r32,r32", asm(|a| a.tzcnt(eax, ebx))).defined(CF | ZF),
        Case::new("lzcnt r64,r64", asm(|a| a.lzcnt(rax, rbx))).defined(CF | ZF),
        Case::new("lzcnt r32,r32", asm(|a| a.lzcnt(eax, ebx))).defined(CF | ZF),
        // POPCNT is the exception: it defines all six (ZF from the result, the
        // rest cleared).
        Case::new("popcnt r64,r64", asm(|a| a.popcnt(rax, rbx))),
        Case::new("popcnt r32,r32", asm(|a| a.popcnt(eax, ebx))),
        Case::new("popcnt r16,r16", asm(|a| a.popcnt(ax, bx))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// CRC32 (SSE4.2). Every register/register-source width combination the
// mnemonic covers: the destination is always r32 or r64, and the source can
// independently be r/m8, r/m16, r/m32 (r32 destination only) or r/m64 (r64
// destination only). The destination doubles as the running accumulator —
// the same "reads its own destination" shape as `sbb r64,rsame` above — so
// the harness's per-draw random GPR fill already exercises that without any
// special-casing. CRC32 defines no flags, so the default flag mask just
// checks both engines left them alone. Memory-operand forms aren't covered
// here (`Case`/`asm` only builds register/immediate operands); see
// `tests/crc32_test.rs` for those, plus a from-scratch host-intrinsic check
// of the algorithm itself.
// ---------------------------------------------------------------------------

#[test]
fn crc32c() {
    if !crate::strings::host_has_sse42() {
        return;
    }
    let cases = vec![
        Case::new("crc32 r32,r8", asm(|a| a.crc32(eax, bl))),
        Case::new("crc32 r32,r16", asm(|a| a.crc32(eax, bx))),
        Case::new("crc32 r32,r32", asm(|a| a.crc32(eax, ebx))),
        Case::new("crc32 r64,r8", asm(|a| a.crc32(rax, bl))),
        Case::new("crc32 r64,r64", asm(|a| a.crc32(rax, rbx))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Multiplication. Only CF and OF are defined; the interesting part is the
// full-width result landing correctly in RDX:RAX, which the register
// comparison covers regardless of flags. DIV/IDIV are absent on purpose — a
// #DE inside the JIT stub would take the test process down.
// ---------------------------------------------------------------------------

#[test]
fn multiply() {
    let cases = vec![
        Case::new("mul r64", asm(|a| a.mul(rbx))).defined(CF | OF),
        Case::new("mul r32", asm(|a| a.mul(ebx))).defined(CF | OF),
        Case::new("mul r16", asm(|a| a.mul(bx))).defined(CF | OF),
        Case::new("mul r8", asm(|a| a.mul(bl))).defined(CF | OF),
        Case::new("imul r64", asm(|a| a.imul(rbx))).defined(CF | OF),
        Case::new("imul r32", asm(|a| a.imul(ebx))).defined(CF | OF),
        Case::new("imul r16", asm(|a| a.imul(bx))).defined(CF | OF),
        Case::new("imul r8", asm(|a| a.imul(bl))).defined(CF | OF),
        Case::new("imul r64,r64", asm(|a| a.imul_2(rax, rbx))).defined(CF | OF),
        Case::new("imul r32,r32", asm(|a| a.imul_2(eax, ebx))).defined(CF | OF),
        Case::new("imul r16,r16", asm(|a| a.imul_2(ax, bx))).defined(CF | OF),
        Case::new("imul r64,r64,imm", asm(|a| a.imul_3(rax, rbx, -3i32))).defined(CF | OF),
        Case::new("imul r32,r32,imm", asm(|a| a.imul_3(eax, ebx, 0x1234i32))).defined(CF | OF),
        // The six rows below exist to put the three-operand product **exactly
        // on** the boundary that decides CF and OF, which is the one place the
        // rest of this roster cannot reach.
        //
        // `overflow` is `result > max_positive || result < min_negative`, with
        // `max_positive = (1 << (n-1)) - 1` and `min_negative = -(1 << (n-1))`.
        // Every other three-operand row multiplies a drawn register by a *fixed*
        // immediate (-3, 0x1234, -76, 0x9C4D, -0x5A4B3C2D), and no drawn value
        // times any of those lands on `±2^(n-1)` or one away from it — so the
        // thresholds were only ever compared far from where they are defined.
        // Measured, not guessed: a mutation run of `arithmetic.rs` moved that
        // `- 1` to `+ 1`, and moved `>` to `>=` and `<` to `<=`, and the whole
        // suite stayed green on all four. The two-operand form's identical
        // lines were caught, because there both factors are drawn and a draw
        // can land the product on the boundary by itself.
        //
        // An immediate of **1** makes the product the drawn source itself, so a
        // draw of the width's `INT_MAX` lands on `max_positive` and a draw of
        // its `INT_MIN` lands on `min_negative` — both are in `EDGE_VALUES`, so
        // both arrive within a few draws rather than being waited for. Those
        // two are the rows where the comparison must come out **false**, which
        // is what `>=` and `<=` get wrong.
        //
        // An immediate of **-1** negates the source, so a draw of `INT_MIN`
        // produces exactly `+2^(n-1)` — one past `max_positive`, the smallest
        // product that does not fit. That is the row where the comparison must
        // come out **true**, which is what widening `max_positive` to
        // `2^(n-1)+1` or `2^(n-1)` gets wrong.
        //
        // Both immediates encode as `imm8`, and the resulting encodings are the
        // ones the rows above already assemble, so this adds no census coverage
        // — it adds the *inputs* the existing rows never produced.
        Case::new("imul r16,r16,imm(+1)", asm(|a| a.imul_3(ax, bx, 1i32))).defined(CF | OF),
        Case::new("imul r32,r32,imm(+1)", asm(|a| a.imul_3(eax, ebx, 1i32))).defined(CF | OF),
        Case::new("imul r64,r64,imm(+1)", asm(|a| a.imul_3(rax, rbx, 1i32))).defined(CF | OF),
        Case::new("imul r16,r16,imm(-1)", asm(|a| a.imul_3(ax, bx, -1i32))).defined(CF | OF),
        Case::new("imul r32,r32,imm(-1)", asm(|a| a.imul_3(eax, ebx, -1i32))).defined(CF | OF),
        Case::new("imul r64,r64,imm(-1)", asm(|a| a.imul_3(rax, rbx, -1i32))).defined(CF | OF),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Data movement. None of these write flags, so every comparison is a
// preservation check — and they pin down the 64-bit-mode operand-size rules
// (a 32-bit destination zero-extends, an 8/16-bit one does not).
// ---------------------------------------------------------------------------

#[test]
fn flag_preserving_moves() {
    let cases = vec![
        Case::new("mov r64,r64", asm(|a| a.mov(rax, rbx))),
        Case::new("mov r32,r32", asm(|a| a.mov(eax, ebx))),
        Case::new("mov r16,r16", asm(|a| a.mov(ax, bx))),
        Case::new("mov r8,r8", asm(|a| a.mov(al, bl))),
        Case::new("mov r8h,r8h", asm(|a| a.mov(ah, bh))),
        Case::new("movzx r64,r8", asm(|a| a.movzx(rax, bl))),
        Case::new("movzx r64,r16", asm(|a| a.movzx(rax, bx))),
        Case::new("movzx r32,r8", asm(|a| a.movzx(eax, bl))),
        Case::new("movsx r64,r8", asm(|a| a.movsx(rax, bl))),
        Case::new("movsx r64,r16", asm(|a| a.movsx(rax, bx))),
        Case::new("movsx r64,r32", asm(|a| a.movsxd(rax, ebx))),
        Case::new("movsx r32,r8", asm(|a| a.movsx(eax, bl))),
        Case::new("bswap r64", asm(|a| a.bswap(rax))),
        Case::new("bswap r32", asm(|a| a.bswap(eax))),
        Case::new("xchg r64,r64", asm(|a| a.xchg(rax, rbx))),
        Case::new("xchg r32,r32", asm(|a| a.xchg(eax, ebx))),
        Case::new("xchg r8,r8", asm(|a| a.xchg(al, bl))),
        // And the same register twice. `xchg rax, rax` is the identity and
        // `xchg al, al` is too, but `xchg ecx, ecx` is **not**: a 32-bit
        // operation zeroes bits 63:32 of its destination, and here both
        // operands are that destination. Measured on the host, `xchg ecx, ecx`
        // on `0x1122_3344_5566_7788` leaves `0x0000_0000_5566_7788`. An
        // implementation that read both operands, swapped them and wrote them
        // back through a path that skipped the zero-extension *because the two
        // values were equal* would pass every distinct-register row here and
        // fail this one. `xchg eax, eax` is deliberately absent: at bitness 64
        // those bytes are `90`, which is `NOP` and does not zero anything.
        Case::new("xchg r64,r64 (same)", asm(|a| a.xchg(rax, rax))),
        Case::new("xchg r32,r32 (same)", asm(|a| a.xchg(ecx, ecx))),
        Case::new("xchg r8,r8 (same)", asm(|a| a.xchg(al, al))),
        // CMOVcc and SETcc read the flags the arithmetic cases produce, so a
        // condition-code table that disagrees with hardware shows up here.
        Case::new("cmove r64,r64", asm(|a| a.cmove(rax, rbx))),
        Case::new("cmovne r64,r64", asm(|a| a.cmovne(rax, rbx))),
        Case::new("cmovb r64,r64", asm(|a| a.cmovb(rax, rbx))),
        Case::new("cmovbe r32,r32", asm(|a| a.cmovbe(eax, ebx))),
        Case::new("cmovl r64,r64", asm(|a| a.cmovl(rax, rbx))),
        Case::new("cmovle r32,r32", asm(|a| a.cmovle(eax, ebx))),
        Case::new("cmovs r64,r64", asm(|a| a.cmovs(rax, rbx))),
        Case::new("cmovo r64,r64", asm(|a| a.cmovo(rax, rbx))),
        Case::new("cmovp r32,r32", asm(|a| a.cmovp(eax, ebx))),
        Case::new("seto r8", asm(|a| a.seto(al))),
        Case::new("sets r8", asm(|a| a.sets(al))),
        Case::new("setz r8", asm(|a| a.sete(al))),
        Case::new("setb r8", asm(|a| a.setb(al))),
        Case::new("setbe r8", asm(|a| a.setbe(al))),
        Case::new("setl r8", asm(|a| a.setl(al))),
        Case::new("setle r8", asm(|a| a.setle(al))),
        Case::new("setp r8", asm(|a| a.setp(al))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The generator is the part that decides whether any of this finds anything.
/// If it stopped producing boundary values the suite would keep passing while
/// testing nothing interesting, so assert that the interesting values show up.
#[test]
fn generator_reaches_the_boundaries() {
    use crate::state::{Rng, gen_value};

    let mut rng = Rng::new(1);
    let mut seen_zero = false;
    let mut seen_all_ones = false;
    let mut seen_sign_bit = false;
    let mut seen_shift_boundary = false;

    for _ in 0..4096 {
        let v = gen_value(&mut rng);
        seen_zero |= v == 0;
        seen_all_ones |= v == u64::MAX;
        seen_sign_bit |= v == 0x8000_0000_0000_0000;
        seen_shift_boundary |= matches!(v & 0xFF, 0 | 1 | 31 | 32 | 63 | 64);
    }

    assert!(seen_zero, "generator never produced zero");
    assert!(
        seen_all_ones,
        "generator never produced an all-ones operand, the exact shape of the \
         ADC carry-out bug"
    );
    assert!(seen_sign_bit, "generator never produced the sign boundary");
    assert!(
        seen_shift_boundary,
        "generator never produced a shift-count boundary"
    );
}

// ---------------------------------------------------------------------------
// ADX — `ADCX` and `ADOX`, whose entire reason to exist is which flags they
// leave alone.
//
// # Why a flag mask is deliberately *not* declared here
//
// Every case below keeps `Case::new`'s default, the full arithmetic set, and
// that default is what makes these cases mean anything. `gen_state` draws CF,
// PF, AF, ZF, SF and OF at random for every iteration and hands the same six to
// both engines, and the comparison then holds all six against the hardware
// afterwards. So for `ADCX`: CF is compared as a *result*, and PF, AF, ZF, SF
// and OF are compared as *preserved inputs* — five flags seeded to something
// distinctive on essentially every draw and asserted to survive. Narrowing the
// mask to `.defined(CF)` would delete exactly the property that separates a
// correct `ADCX` from a call to `execute_adc`, and the roster would pass either
// way. That is the mistake this comment exists to prevent.
//
// # What the host said
//
// Measured before any of this was written, entering with PF, AF, ZF, SF and OF
// all set: `adcx rax, rbx` came out with all five still set and only CF
// replaced; `adox rax, rbx` came out with CF still set and only OF replaced;
// and the same `adc` came out with all six rewritten. `adox` entered with CF
// set and OF clear added nothing — it does not read CF at all. The 32-bit forms
// zero-extended their destination to 64 bits.
// ---------------------------------------------------------------------------

/// How many ADX cases skipped for lack of the host feature. Same reasoning as
/// `AVX_SKIPPED` in `avx.rs`: a skip that leaves no trace is a run that
/// verified nothing and said so nowhere.
static ADX_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this host can execute `ADCX`/`ADOX` at all. The oracle runs the
/// instruction on the host, so without the feature the stub takes `#UD` and the
/// test process with it — this is not an optimisation.
fn host_has_adx() -> bool {
    adx_check(
        std::arch::is_x86_feature_detected!("adx"),
        std::env::var("REMU64_REQUIRE_ADX").as_deref() == Ok("1"),
    )
}

/// The decision behind the above, taking its inputs as arguments so the
/// strict-mode panic path can be exercised on a host that *has* the feature —
/// there is otherwise no way to prove that path works. Mirrors `avx_check`.
fn adx_check(present: bool, strict: bool) -> bool {
    if present {
        return true;
    }
    ADX_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_ADX=1 but this host reports no ADX support: the \
             ADCX/ADOX comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no ADX, so those cases cannot run");
    false
}

#[cfg(test)]
mod adx_check_tests {
    use super::*;

    /// The path a host without ADX would take with the opt-in set.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = ADX_SKIPPED.load(std::sync::atomic::Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| adx_check(false, true));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            ADX_SKIPPED.load(std::sync::atomic::Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no feature, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!adx_check(false, false));
    }

    /// The opt-in must never fire when the feature is actually present.
    #[test]
    fn present_short_circuits_before_the_strict_check() {
        assert!(adx_check(true, true));
    }
}

/// All four encodings — `Adcx_r32_rm32`, `Adcx_r64_rm64`, `Adox_r32_rm32`,
/// `Adox_r64_rm64` — in their register and memory-source forms.
///
/// The memory forms read the shared scratch window, which the harness refills
/// with fresh noise every iteration and hands byte for byte to both engines, so
/// the loaded operand is a real per-draw value rather than a constant.
///
/// The 32-bit cases are also where zero-extension is decided: RAX's upper 32
/// bits are drawn and non-zero on nearly every iteration, and a `write_operand`
/// that merged instead of zero-extending leaves them there.
#[test]
fn adcx_adox_single_chains() {
    if !host_has_adx() {
        return;
    }
    let cases = vec![
        Case::new("adcx r64,r64", asm(|a| a.adcx(rax, rbx))),
        Case::new("adcx r32,r32", asm(|a| a.adcx(eax, ebx))),
        Case::new("adox r64,r64", asm(|a| a.adox(rax, rbx))),
        Case::new("adox r32,r32", asm(|a| a.adox(eax, ebx))),
        Case::new(
            "adcx r64,m64",
            asm(|a| a.adcx(rax, qword_ptr(rsp + X87_SRC_B))),
        ),
        Case::new(
            "adcx r32,m32",
            asm(|a| a.adcx(eax, dword_ptr(rsp + X87_SRC_B))),
        ),
        Case::new(
            "adox r64,m64",
            asm(|a| a.adox(rax, qword_ptr(rsp + X87_SRC_B))),
        ),
        Case::new(
            "adox r32,m32",
            asm(|a| a.adox(eax, dword_ptr(rsp + X87_SRC_B))),
        ),
        // The carry-out edge reached by construction rather than waited for:
        // doubling a drawn value carries out exactly when its top bit is set,
        // which `gen_value`'s edge draws make roughly half of them.
        Case::new("adcx r64,rsame", asm(|a| a.adcx(rax, rax))),
        Case::new("adox r64,rsame", asm(|a| a.adox(rax, rax))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The two chains interleaved, which is the only shape that can see them
/// sharing a flag by mistake.
///
/// A roster of single instructions cannot. Each one is compared against the
/// hardware on its own, so an `ADCX` that also wrote OF is caught — OF is in
/// the compared set — but an `ADOX` that *read* CF instead of OF produces the
/// right answer on every draw where the drawn CF and OF happen to agree, which
/// is half of them. Here the flags each instruction sees are the ones the
/// previous instructions left, so the two chains have to stay separated across
/// four instructions rather than one.
///
/// Read it as a bignum inner loop, which is what it is: RAX/RSI carry one limb
/// chain through CF and RCX/R8 carry a second through OF, and neither saves
/// flags between limbs, because with ADX neither has to.
///
/// The two sequences differ only in which chain goes first, so an
/// implementation whose mistake happens to be masked by one ordering has the
/// other to answer.
#[test]
fn adcx_adox_interleave_without_disturbing_each_other() {
    if !host_has_adx() {
        return;
    }
    let cases = vec![
        Case::new(
            "adcx/adox interleaved",
            asm(|a| {
                a.adcx(rax, rbx)?;
                a.adox(rcx, rdx)?;
                a.adcx(rsi, rdi)?;
                a.adox(r8, r9)
            }),
        ),
        Case::new(
            "adox/adcx interleaved",
            asm(|a| {
                a.adox(rax, rbx)?;
                a.adcx(rcx, rdx)?;
                a.adox(rsi, rdi)?;
                a.adcx(r8, r9)
            }),
        ),
        // The other half of the independence claim: an ordinary ADC between the
        // two ADX instructions rewrites *both* CF and OF, so both chains
        // restart from it. This is the case that would fail if remu64's ADC
        // were the one that had stopped writing a flag, which is what makes the
        // pair above evidence about ADX rather than about the comparison.
        Case::new(
            "adcx/adc/adox interleaved",
            asm(|a| {
                a.adcx(rax, rbx)?;
                a.adc(rcx, rdx)?;
                a.adox(rsi, rdi)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The encodings are asserted, not intended — `clmul.rs` has the argument for
/// why. Four `Code` variants, each reached through both a register and a
/// memory-source form, which is what "four encodings" means here: the memory
/// forms are the same variants with a different ModRM, not four more.
#[test]
fn the_adx_roster_covers_the_encodings_it_claims() {
    use iced_x86::{Code, Decoder, DecoderOptions};

    let expected: [(&str, Vec<u8>, Code); 8] = [
        (
            "adcx r64,r64",
            asm(|a| a.adcx(rax, rbx)),
            Code::Adcx_r64_rm64,
        ),
        (
            "adcx r32,r32",
            asm(|a| a.adcx(eax, ebx)),
            Code::Adcx_r32_rm32,
        ),
        (
            "adox r64,r64",
            asm(|a| a.adox(rax, rbx)),
            Code::Adox_r64_rm64,
        ),
        (
            "adox r32,r32",
            asm(|a| a.adox(eax, ebx)),
            Code::Adox_r32_rm32,
        ),
        (
            "adcx r64,m64",
            asm(|a| a.adcx(rax, qword_ptr(rsp + X87_SRC_B))),
            Code::Adcx_r64_rm64,
        ),
        (
            "adcx r32,m32",
            asm(|a| a.adcx(eax, dword_ptr(rsp + X87_SRC_B))),
            Code::Adcx_r32_rm32,
        ),
        (
            "adox r64,m64",
            asm(|a| a.adox(rax, qword_ptr(rsp + X87_SRC_B))),
            Code::Adox_r64_rm64,
        ),
        (
            "adox r32,m32",
            asm(|a| a.adox(eax, dword_ptr(rsp + X87_SRC_B))),
            Code::Adox_r32_rm32,
        ),
    ];

    for (label, bytes, want) in expected {
        let mut decoder = Decoder::with_ip(64, &bytes, 0x1000, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(
            inst.len(),
            bytes.len(),
            "`{label}` assembled to more than one instruction"
        );
        assert_eq!(
            inst.code(),
            want,
            "`{label}` assembled to the wrong encoding"
        );
    }
}

fn host_supports_movbe() -> bool {
    if !std::arch::is_x86_feature_detected!("movbe") {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_MOVBE").as_deref(),
            Ok("1"),
            "required MOVBE hardware differential unavailable"
        );
        eprintln!("MOVBE hardware differential skipped: host lacks MOVBE");
        return false;
    }
    true
}

/// Keep the 64-bit verdict independent of whether the host can run Mode32.
#[test]
fn movbe_loads_and_stores() {
    if !host_supports_movbe() {
        return;
    }
    let mut h = Harness::new();
    h.run_all(vec![
        Case::new(
            "movbe ax,m16",
            asm(|a| a.movbe(ax, word_ptr(rsp + X87_SRC_B + 1))),
        ),
        Case::new(
            "movbe eax,m32",
            asm(|a| a.movbe(eax, dword_ptr(rsp + X87_SRC_B + 1))),
        ),
        Case::new(
            "movbe rax,m64",
            asm(|a| a.movbe(rax, qword_ptr(rsp + X87_SRC_B + 1))),
        ),
        Case::new(
            "movbe m16,ax",
            asm(|a| a.movbe(word_ptr(rsp + X87_SRC_B + 1), ax)),
        ),
        Case::new(
            "movbe m32,eax",
            asm(|a| a.movbe(dword_ptr(rsp + X87_SRC_B + 1), eax)),
        ),
        Case::new(
            "movbe m64,rax",
            asm(|a| a.movbe(qword_ptr(rsp + X87_SRC_B + 1), rax)),
        ),
    ]);
    h.finish();
}

#[test]
fn mode32_movbe_loads_and_stores() {
    if !host_supports_movbe() || !crate::mode32::host_supports_mode32() {
        return;
    }
    let mut h = Harness::new();
    h.run_all(mode32_movbe_cases());
    h.finish();
}

fn mode32_movbe_cases() -> Vec<Case> {
    vec![
        Case::mode32(
            "mode32 movbe ax,m16",
            crate::asm32(|a| a.movbe(ax, word_ptr(esp + X87_SRC_B + 1))),
        ),
        Case::mode32(
            "mode32 movbe m16,ax",
            crate::asm32(|a| a.movbe(word_ptr(esp + X87_SRC_B + 1), ax)),
        ),
        Case::mode32(
            "mode32 movbe eax,m32",
            crate::asm32(|a| a.movbe(eax, dword_ptr(esp + X87_SRC_B + 1))),
        ),
        Case::mode32(
            "mode32 movbe m32,eax",
            crate::asm32(|a| a.movbe(dword_ptr(esp + X87_SRC_B + 1), eax)),
        ),
    ]
}

/// Check the inputs and the emulator separately from the native comparator.
/// The stack base is fixed for this test; the case name still selects the
/// same random stream as the hardware-backed run. MOVBE leaves flags alone.
#[test]
fn mode32_movbe_draws_match_a_byte_model() {
    use crate::{
        DEFAULT_SEED, Rng, STACK_HI, STACK_LO, STACK_OFF, apply_pins, gen_state, narrow_to_mode32,
        remu, seed_for,
    };
    const DATA: u64 = 0x40_0000;
    let stack_pointer = DATA + STACK_OFF as u64;
    let at = (STACK_OFF as i32 + X87_SRC_B + 1) as usize - STACK_LO;
    for (case, (width, store)) in
        mode32_movbe_cases()
            .into_iter()
            .zip([(2, false), (2, true), (4, false), (4, true)])
    {
        let mut rng = Rng::new(seed_for(DEFAULT_SEED, &case.name));
        let mut stack = vec![0u8; STACK_HI - STACK_LO];
        for draw in 0..256 {
            let mut input = narrow_to_mode32(&gen_state(
                &mut rng,
                stack_pointer,
                case.lanes,
                case.kind,
                false,
            ));
            apply_pins(&case, &mut input);
            for chunk in stack.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes()[..chunk.len()]);
            }
            assert!(
                input.gpr[..8].iter().all(|r| *r <= u64::from(u32::MAX)),
                "{} draw {draw}: non-32-bit input",
                case.name
            );
            assert_eq!(input.gpr[8..], [0; 8], "{} draw {draw}", case.name);
            assert_eq!(input.xmm[8..], [0; 8], "{} draw {draw}", case.name);
            assert_eq!(input.ymm_hi, [0; 16], "{} draw {draw}", case.name);

            let mut wanted = input;
            let mut memory = stack.clone();
            let mut reg = input.gpr[0].to_le_bytes();
            if store {
                for (dst, &src) in memory[at..at + width]
                    .iter_mut()
                    .zip(reg[..width].iter().rev())
                {
                    *dst = src;
                }
            } else {
                for (dst, &src) in reg[..width]
                    .iter_mut()
                    .zip(memory[at..at + width].iter().rev())
                {
                    *dst = src;
                }
                wanted.gpr[0] = u64::from_le_bytes(reg);
            }
            let (got, bytes, ip) = remu::run_mode32(&case.insn, &input, DATA, &stack).unwrap();
            assert_eq!(got.gpr, wanted.gpr, "{} draw {draw}", case.name);
            assert_eq!(got.rflags, wanted.rflags, "{} draw {draw}", case.name);
            assert_eq!(got.xmm, wanted.xmm, "{} draw {draw}", case.name);
            assert_eq!(got.mxcsr, wanted.mxcsr, "{} draw {draw}", case.name);
            assert_eq!(ip, remu::CODE_BASE + case.insn.len() as u64);
            assert!(
                bytes == memory,
                "{} draw {draw}: memory mismatch",
                case.name
            );
        }
    }
}
