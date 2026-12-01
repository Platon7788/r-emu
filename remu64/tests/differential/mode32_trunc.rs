//! The 47 CODE32 near-branch encodings at 16-bit operand size, plus `INTO`.
//!
//! Each subject **takes** its transfer on every draw, so EIP is truncated
//! below 64 KiB, the fetch is unmapped on both engines, and the comparison is
//! the pair of refusals. Untaken `Jcc`/`LOOP` would complete without
//! truncating and would not be these rows' content.
//!
//! The net that makes the hardware half a value is `veh.rs`; remu64's half is
//! `mode32_near_branch_test.rs`. This file is the comparison of the two.

#![cfg(test)]

use iced_x86::{Code, Decoder, DecoderOptions};

#[cfg(not(target_env = "msvc"))]
use crate::mode32::host_supports_mode32;
use crate::state::{RAX_INDEX, RCX_INDEX};
use crate::{CF, Case, Harness, OF, PF, SF, ZF};

/// Displacement small enough to leave a one-instruction blob and land, after
/// the `AND 0000FFFFH`, below `0x10000`.
const REL8: u8 = 4;
const REL16: [u8; 2] = [4, 0];

fn verify32(bytes: &[u8], name: &str, expect: Code) {
    let mut decoder = Decoder::new(32, bytes, DecoderOptions::NONE);
    decoder.set_ip(0);
    let insn = decoder.decode();
    assert_eq!(
        insn.code(),
        expect,
        "{name}: decoded {:?}, expected {expect:?}",
        insn.code()
    );
}

fn taken_flags(cc: u8) -> (u64, u64) {
    match cc {
        0 => (OF, 0),
        1 => (0, OF),
        2 => (CF, 0),
        3 => (0, CF),
        4 => (ZF, 0),
        5 => (0, ZF),
        6 => (CF, 0),
        7 => (0, CF | ZF),
        8 => (SF, 0),
        9 => (0, SF),
        10 => (PF, 0),
        11 => (0, PF),
        12 => (SF, OF),
        13 => (0, SF | OF),
        14 => (ZF, 0),
        15 => (0, ZF | SF | OF),
        _ => unreachable!("cc {cc}"),
    }
}

const CONDITIONS: [(&str, Code, Code); 16] = [
    ("jo", Code::Jo_rel8_16, Code::Jo_rel16),
    ("jno", Code::Jno_rel8_16, Code::Jno_rel16),
    ("jb", Code::Jb_rel8_16, Code::Jb_rel16),
    ("jae", Code::Jae_rel8_16, Code::Jae_rel16),
    ("je", Code::Je_rel8_16, Code::Je_rel16),
    ("jne", Code::Jne_rel8_16, Code::Jne_rel16),
    ("jbe", Code::Jbe_rel8_16, Code::Jbe_rel16),
    ("ja", Code::Ja_rel8_16, Code::Ja_rel16),
    ("js", Code::Js_rel8_16, Code::Js_rel16),
    ("jns", Code::Jns_rel8_16, Code::Jns_rel16),
    ("jp", Code::Jp_rel8_16, Code::Jp_rel16),
    ("jnp", Code::Jnp_rel8_16, Code::Jnp_rel16),
    ("jl", Code::Jl_rel8_16, Code::Jl_rel16),
    ("jge", Code::Jge_rel8_16, Code::Jge_rel16),
    ("jle", Code::Jle_rel8_16, Code::Jle_rel16),
    ("jg", Code::Jg_rel8_16, Code::Jg_rel16),
];

#[test]
fn the_sixteen_bit_near_branches_fault_on_the_taken_path() {
    #[cfg(not(target_env = "msvc"))]
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();

    for (cc, (mnemonic, short, near)) in CONDITIONS.into_iter().enumerate() {
        let (set, clear) = taken_flags(cc as u8);
        let rel8 = vec![0x66, 0x70 + cc as u8, REL8];
        let name = format!("mode32 {mnemonic} rel8_16 taken");
        verify32(&rel8, &name, short);
        cases.push(Case::mode32(name, rel8).pin_rflags(set, clear).faulting());
        let mut rel16 = vec![0x66, 0x0F, 0x80 + cc as u8];
        rel16.extend_from_slice(&REL16);
        let name = format!("mode32 {mnemonic} rel16 taken");
        verify32(&rel16, &name, near);
        cases.push(Case::mode32(name, rel16).pin_rflags(set, clear).faulting());
    }

    for (name, bytes, code) in [
        (
            "mode32 jmp rel16 taken",
            vec![0x66, 0xE9, REL16[0], REL16[1]],
            Code::Jmp_rel16,
        ),
        (
            "mode32 jmp rel8_16 taken",
            vec![0x66, 0xEB, REL8],
            Code::Jmp_rel8_16,
        ),
        (
            "mode32 call rel16 taken",
            vec![0x66, 0xE8, REL16[0], REL16[1]],
            Code::Call_rel16,
        ),
    ] {
        verify32(&bytes, name, code);
        cases.push(Case::mode32(name, bytes).faulting());
    }

    for (name, bytes, code) in [
        (
            "mode32 jmp ax taken",
            vec![0x66, 0xFF, 0xE0],
            Code::Jmp_rm16,
        ),
        (
            "mode32 call ax taken",
            vec![0x66, 0xFF, 0xD0],
            Code::Call_rm16,
        ),
    ] {
        verify32(&bytes, name, code);
        cases.push(Case::mode32(name, bytes).pin_gpr(RAX_INDEX, 0).faulting());
    }

    {
        let bytes = vec![0x66, 0xC3];
        verify32(&bytes, "mode32 retnw", Code::Retnw);
        cases.push(
            Case::mode32("mode32 retnw taken", bytes)
                .zeroing(0, 2)
                .faulting(),
        );
        let bytes = vec![0x66, 0xC2, 0x00, 0x00];
        verify32(&bytes, "mode32 retnw imm16", Code::Retnw_imm16);
        cases.push(
            Case::mode32("mode32 retnw imm16 taken", bytes)
                .zeroing(0, 2)
                .faulting(),
        );
    }

    for (name, bytes, code, addr16) in [
        (
            "mode32 loop rel8_16",
            vec![0x66, 0xE2, REL8],
            Code::Loop_rel8_16_ECX,
            false,
        ),
        (
            "mode32 loop rel8_16 cx",
            vec![0x66, 0x67, 0xE2, REL8],
            Code::Loop_rel8_16_CX,
            true,
        ),
        (
            "mode32 loope rel8_16",
            vec![0x66, 0xE1, REL8],
            Code::Loope_rel8_16_ECX,
            false,
        ),
        (
            "mode32 loope rel8_16 cx",
            vec![0x66, 0x67, 0xE1, REL8],
            Code::Loope_rel8_16_CX,
            true,
        ),
        (
            "mode32 loopne rel8_16",
            vec![0x66, 0xE0, REL8],
            Code::Loopne_rel8_16_ECX,
            false,
        ),
        (
            "mode32 loopne rel8_16 cx",
            vec![0x66, 0x67, 0xE0, REL8],
            Code::Loopne_rel8_16_CX,
            true,
        ),
    ] {
        verify32(&bytes, name, code);
        let mut c = Case::mode32(name, bytes).pin_gpr(RCX_INDEX, 2);
        if name.contains("loope") {
            c = c.pin_rflags(ZF, 0);
        }
        if name.contains("loopne") {
            c = c.pin_rflags(0, ZF);
        }
        let _ = addr16;
        cases.push(c.faulting());
    }

    {
        let bytes = vec![0x66, 0xE3, REL8];
        verify32(&bytes, "mode32 jecxz rel8_16", Code::Jecxz_rel8_16);
        cases.push(
            Case::mode32("mode32 jecxz rel8_16 taken", bytes)
                .pin_gpr(RCX_INDEX, 0)
                .faulting(),
        );
        let bytes = vec![0x66, 0x67, 0xE3, REL8];
        verify32(&bytes, "mode32 jcxz rel8_16", Code::Jcxz_rel8_16);
        cases.push(
            Case::mode32("mode32 jcxz rel8_16 taken", bytes)
                .pin_gpr(RCX_INDEX, 0)
                .faulting(),
        );
    }

    assert_eq!(cases.len(), 47, "the residue was 47 encodings");

    let mut h = Harness::new();
    #[cfg(target_env = "msvc")]
    {
        h.fixed_branch = Some(crate::veh::FixedWorker::branches());
    }
    h.run_all(cases);
    #[cfg(target_env = "msvc")]
    if let Some(mut w) = h.fixed_branch.take() {
        let expected = h.iters.checked_mul(47).unwrap();
        w.finish(expected);
        assert_eq!(h.comparisons, expected);
        eprintln!("PE32 Branch16: 47 original forms; {expected} taken fetches compared");
    }
    h.finish();
}

/// `INTO` with OF set: `#OF` on the hardware, `FaultsInUserMode` in remu64.
/// OF is pinned so the encoding cannot fall through as a NOP on any draw.
#[test]
fn into_with_overflow_flag_set_faults() {
    #[cfg(not(target_env = "msvc"))]
    if !host_supports_mode32() {
        return;
    }
    let bytes = vec![0xCE];
    verify32(&bytes, "into", Code::Into);
    let mut h = Harness::new();
    h.run_all(vec![
        Case::mode32("mode32 into of-set", bytes)
            .pin_rflags(OF, 0)
            .faulting(),
    ]);
    h.finish();
}
