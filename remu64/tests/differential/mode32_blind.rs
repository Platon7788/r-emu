//! Mode32 semantics the twin rule cannot see, run in the mode against silicon.
//!
//! # The blind spot, and what this file does about it
//!
//! X9's twin rule closes a `CODE32` row by composing two of this suite's own
//! measurements: the `CODE64` twin's hardware comparison, and a probe showing
//! remu64 executes the same bytes identically at Mode32 and Mode64. The probe
//! compares **remu64 with remu64**, so any behaviour the SDM defines
//! *differently per mode* is invisible to it by construction.
//! `mode32_residue.rs` found the first two — `FXSAVE` and `XSAVE` do not
//! touch `XMM8`–`XMM15` outside 64-bit mode, both handlers did, and both were
//! twin-covered for the life of the rule. This file hunts the rest: every
//! family below is one whose `Code` is the same at both bitnesses and whose
//! meaning is not.
//!
//! # The `67` prefix at bitness 32 is 16-bit addressing
//!
//! In 64-bit mode `67` moves the address size from 64 to 32; in 32-bit mode
//! it moves it from 32 to **16**. iced reports both under the same `Code` —
//! `67 A4` is `Movsb_m8_m8` at either bitness — so the census cannot tell
//! them apart, and the twin probe ran the 64-bit case's bytes. What a 16-bit
//! address means for each family here:
//!
//! * **String operations** read `SI`/`DI` and repeat on `CX`. The excursion's
//!   data page sits above 512 MiB, so a 16-bit pointer can never reach it and
//!   every `67`-prefixed string operation **faults on the first element on
//!   both engines**. That is the comparison, and it pins the thing that
//!   matters: that remu64 truncates the pointers to 16 bits rather than using
//!   the full `ESI`/`EDI` and *succeeding*. A repeated form runs with `CX`
//!   pinned to 1, because a drawn zero count would repeat nothing and fault
//!   nowhere — `DivPlan`'s rule read backwards.
//! * **`XLATB`** reads `[BX + AL]`, a ModRM operand names `BX`/`BP`/`SI`/`DI`
//!   with no SIB byte at all, and `MASKMOVDQU` stores through `DI`. All of
//!   them address the first 64 KiB, which neither engine maps, and all of
//!   them fault on both.
//!
//! **Every faulting case pins its pointer register to an address inside the
//! shared data page** — [`INSIDE`] bytes above its base, which is
//! granularity-aligned so the low 16 bits stay below 64 KiB. That is what
//! lets the case fail: with a drawn 32-bit `ESI`, an engine that ignored the
//! `67` would address a random page, find it unmapped, and refuse for the
//! wrong reason — green, and blind. With the pin, the 32-bit reading
//! *succeeds* on remu64 and the 16-bit one faults, and only the latter is
//! what the silicon did. The brief suggested pinning `BX` to zero for
//! `XLATB`; zero cannot fail for the same reason, so it is pinned the same
//! way as the rest.
//!
//! The `moffs` forms (`67 A0`–`A3`) are **not** here, for the mirror-image
//! reason: their 16-bit absolute address is the whole of the operand, so
//! there is no register an engine could misread and no reading of the bytes
//! that reaches mapped memory. Both engines refuse `[1234h]` whatever they
//! think the address size is, and a case that cannot fail is the defect
//! CLAUDE.md's rule 4 names rather than coverage.
//! * **`LEA`** is the one member of the family that computes a 16-bit
//!   address without dereferencing it, so it is the one whose *value* the
//!   hardware can be asked for. Every one of the eight 16-bit ModRM forms runs
//!   here with a displacement that lets the sum wrap at 64 KiB on about half
//!   the draws, and [`Mode32Reach::Address16`] requires both the wrapping and
//!   the non-wrapping draw to have happened, because an implementation that
//!   computed the address at 32 bits agrees with the 16-bit one on every draw
//!   that does not wrap.
//!
//! # `POPFD` at CPL 3
//!
//! Not a per-mode rule, but the brief that produced this file asked for it
//! and the host is at CPL 3 in both modes: the SDM's `POPF` pseudocode for
//! `CPL > 0` leaves `IF` alone when `CPL > IOPL`, leaves `IOPL`, `VIP`,
//! `VIF` and `VM` alone always, and clears `RF` on the 32- and 64-bit pops
//! (the 16-bit pop's image stops below it). Every `POPF` image this suite had
//! ever handed either engine carried `IF` set and `IOPL` zero — the values a
//! user thread runs with — so the rule had never been asked. The cases here
//! pop an image with `IF` clear and `IOPL` 3 and push the result back, and
//! the stack comparison reads the answer byte for byte. The `RF` clear is the
//! one part of the rule this comparison cannot see: `PUSHFD` stores `RF` as 0
//! on both engines, so no image here carries bit 16, and
//! `tests/popf_rf_clear_test.rs` pins that half by hand.
//!
//! # `CLI` / `STI` at CPL 3
//!
//! The same privilege, the other way round: `POPF` keeps `IF` at CPL 3, and
//! `CLI`/`STI` -- `FA`/`FB`, the same bytes at every bitness -- raise `#GP(0)`
//! there rather than touching it, on both engines now and on only one of them
//! before these rows (`faults.rs` has the `CODE64` pair and the story).
//!
//! # The families concluded not to differ, one sentence each
//!
//! * **`PUSH`/`POP Sreg`, `IRET`, `JMP`/`CALL r/m16`, `RET imm16`** — run in
//!   the mode already by `mode32_forms.rs`, `mode32_residue.rs` and
//!   `mode32_trunc.rs`.
//! * **`SYSCALL`** — refused outside 64-bit mode by `execute_syscall`, and
//!   `tests/syscall_mode_test.rs` pins the refusal; there is no second half
//!   to compare.
//! * **`MOVSXD r32, r/m32`** — no `CODE64` twin (`63 /r` is `ARPL` at
//!   bitness 32), so it was never twin-covered and `decode.rs` runs it.
//! * **`ENTER`/`LEAVE` and the 16-bit stack forms** — measured by
//!   `mode_probe.rs::the_sixteen_bit_stack_forms_do_not_diverge`: an operand
//!   size of 16 moves the stack pointer by two in both modes.
//! * **`LAHF`/`SAHF`** — the same eight bits in every mode; the SDM's only
//!   per-mode sentence is the CPUID gate on the 64-bit encoding, which is a
//!   decode question the surface file answers.
//! * **`BSWAP r16`** — result undefined per the SDM; exempt, and the
//!   exemption in `final_forms.rs` says why a case cannot exist.
//! * **`CMPXCHG8B`** — the same eight bytes through `EDX:EAX` and `ECX:EBX`
//!   in every mode; only the 16-byte form is 64-bit-only, and it is a
//!   different `Code`.
//! * **`MASKMOVQ`** — an MMX operand, which remu64 refuses by CPUID; the
//!   SSE2 `MASKMOVDQU` is here instead, under `67`.
//! * **Segment overrides on a string source** — a `CS`/`DS`/`ES`/`SS` base
//!   is zero on both engines in every mode, and an `FS`/`GS` base is host
//!   state remu64 does not model (`oracle.rs`'s segment-register exemption).
//!
//! # `VZEROUPPER` / `VZEROALL`: a family that differs, split two ways
//!
//! The SDM confines both to `YMM0`–`YMM7` outside 64-bit mode, and both
//! handlers zeroed all sixteen in every mode — twin-covered and wrong, the
//! `FXSAVE` shape exactly. The excursion carries no upper halves and no
//! `YMM8`–`YMM15`, so the part that was wrong is invisible to a hardware
//! comparison, and its pin is hand-written: `tests/vzero_mode32_scope_test.rs`.
//! What the comparison here *can* see is the low half of `XMM0`–`XMM7`, which
//! `VZEROUPPER` must keep and `VZEROALL` must clear — enough to separate the
//! two from each other, and enough to make each row a case's own subject in
//! the mode. The two rows have to be, because once the handlers followed the
//! rule the census's twin probe found remu64 differing between the modes and
//! **refused to twin-cover them** (`probe-rejected: CPU state differs`),
//! which is the mechanism working: a per-mode rule the probe can see is a
//! row the rule must not close.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions, OpKind, Register};

#[cfg(not(target_env = "msvc"))]
use crate::mode32::host_supports_mode32;
use crate::mode32::subject32;
use crate::state::{RBP_INDEX, RBX_INDEX, RCX_INDEX, RDI_INDEX, RSI_INDEX};
use crate::{Case, Harness, Mode32Reach, asm32};

/// Offset of the pinned pointer inside the shared data page: inside the
/// compared stack window, and below 64 KiB when the page's granularity-
/// aligned base is dropped. See the module header.
const INSIDE: u64 = 0x800;

/// Decode one instruction at bitness 32 and hand it back, so a case can pin
/// the *operand kinds* the bytes decode to and not just the `Code`. The
/// `Code` is the same at every address size — that is the whole blind spot —
/// so `subject32`'s check is necessary and not sufficient here.
fn decode32(bytes: &[u8], name: &str) -> iced_x86::Instruction {
    let mut decoder = Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE);
    let insn = decoder.decode();
    assert!(!insn.is_invalid(), "{name}: does not decode as 32-bit code");
    assert_eq!(
        insn.len(),
        bytes.len(),
        "{name}: the blob is more than one instruction"
    );
    insn
}

/// The 16-bit implicit operand kinds — what a `67` prefix at bitness 32 has
/// to have produced for the case to be the one its name says.
fn assert_addr16_implicit(bytes: &[u8], name: &str) {
    let insn = decode32(bytes, name);
    let kinds: Vec<OpKind> = (0..insn.op_count()).map(|i| insn.op_kind(i)).collect();
    let narrow = kinds.iter().any(|k| {
        matches!(
            k,
            OpKind::MemorySegSI | OpKind::MemoryESDI | OpKind::MemorySegDI
        )
    });
    let wide = kinds.iter().any(|k| {
        matches!(
            k,
            OpKind::MemorySegESI
                | OpKind::MemoryESEDI
                | OpKind::MemorySegEDI
                | OpKind::MemorySegRSI
                | OpKind::MemoryESRDI
                | OpKind::MemorySegRDI
        )
    });
    assert!(
        narrow && !wide,
        "{name}: {bytes:02x?} decodes with operands {kinds:?}, which is not 16-bit addressing"
    );
}

/// A ModRM memory operand whose address size is 16: the base and index are
/// 16-bit registers (or absent) and the displacement is the width a 16-bit
/// address allows. No `moffs` form runs here — the module header says why —
/// so the base-and-index shape is the only one this has to accept.
fn assert_addr16_modrm(bytes: &[u8], name: &str) {
    let insn = decode32(bytes, name);
    let (base, index) = (insn.memory_base(), insn.memory_index());
    assert!(
        base == Register::None || base.is_gpr16(),
        "{name}: {bytes:02x?} decodes with base {base:?}, which is not 16-bit addressing"
    );
    // `XLAT`'s index is `AL` at every address size — the zero-extended byte
    // the SDM adds — so an 8-bit index is the one shape allowed beside a
    // 16-bit one here.
    assert!(
        index == Register::None || index.is_gpr16() || index == Register::AL,
        "{name}: {bytes:02x?} decodes with index {index:?}, which is not 16-bit addressing"
    );
    assert!(
        insn.memory_displ_size() <= 2,
        "{name}: displacement is {} bytes wide",
        insn.memory_displ_size()
    );
    assert!(
        insn.memory_displacement64() <= 0xFFFF,
        "{name}: displacement {:#x} is not a 16-bit address",
        insn.memory_displacement64()
    );
}

// ---------------------------------------------------------------------------
// String operations under `67`
// ---------------------------------------------------------------------------

/// The eight string operations the brief names, by opcode byte.
const STRING_OPS: [(&str, u8, Code); 8] = [
    ("movsb", 0xA4, Code::Movsb_m8_m8),
    ("movsd", 0xA5, Code::Movsd_m32_m32),
    ("stosb", 0xAA, Code::Stosb_m8_AL),
    ("stosd", 0xAB, Code::Stosd_m32_EAX),
    ("lodsb", 0xAC, Code::Lodsb_AL_m8),
    ("lodsd", 0xAD, Code::Lodsd_EAX_m32),
    ("scasb", 0xAE, Code::Scasb_AL_m8),
    ("cmpsb", 0xA6, Code::Cmpsb_m8_m8),
];

/// Every string operation under `67`, bare and repeated, faults on the first
/// element on both engines: a 16-bit `SI`/`DI` cannot name the data page.
#[test]
fn the_string_operations_under_67_address_sixteen_bits() {
    #[cfg(not(target_env = "msvc"))]
    if !host_supports_mode32() {
        return;
    }
    let mut h = Harness::new();
    #[cfg(target_env = "msvc")]
    {
        h.fixed_addr16 = Some(crate::veh::FixedWorker::addr16_strings());
    }
    let inside = h.mode32_data_base() + INSIDE;
    let pinned = |case: Case| case.pin_gpr(RSI_INDEX, inside).pin_gpr(RDI_INDEX, inside);
    let mut cases = Vec::new();
    for (mnemonic, op, code) in STRING_OPS {
        let kind = if matches!(op, 0xaa | 0xab) {
            remu64::AccessKind::Write
        } else {
            remu64::AccessKind::Read
        };
        let bare = vec![0x67, op];
        let name = format!("mode32 a16 {mnemonic}");
        subject32(&bare, &name, &[code]);
        assert_addr16_implicit(&bare, &name);
        cases.push(pinned(Case::mode32(name, bare)).faulting_at(kind, inside & 0xffff));

        let repeated = vec![0x67, 0xF3, op];
        let prefix = if matches!(op, 0xAE | 0xA6) {
            "repe"
        } else {
            "rep"
        };
        let name = format!("mode32 a16 {prefix} {mnemonic}, cx=1");
        subject32(&repeated, &name, &[code]);
        assert_addr16_implicit(&repeated, &name);
        cases.push(
            pinned(Case::mode32(name, repeated))
                .pin_gpr(RCX_INDEX, 1)
                .faulting_at(kind, inside & 0xffff),
        );

        if matches!(op, 0xAE | 0xA6) {
            let repne = vec![0x67, 0xF2, op];
            let name = format!("mode32 a16 repne {mnemonic}, cx=1");
            subject32(&repne, &name, &[code]);
            assert_addr16_implicit(&repne, &name);
            cases.push(
                pinned(Case::mode32(name, repne))
                    .pin_gpr(RCX_INDEX, 1)
                    .faulting_at(kind, inside & 0xffff),
            );
        }
    }
    assert_eq!(cases.len(), 18, "eight bare, eight repe/rep, two repne");
    h.run_all(cases);
    #[cfg(target_env = "msvc")]
    if let Some(mut w) = h.fixed_addr16.take() {
        let expected = h.iters.checked_mul(18).unwrap();
        w.finish(expected);
        assert_eq!(h.comparisons, expected);
        eprintln!("PE32 Addr16Strings: 18 original forms; {expected} subject faults compared");
    }
    h.finish();
}

// ---------------------------------------------------------------------------
// The other implicit and explicit 16-bit addresses
// ---------------------------------------------------------------------------

/// These three scalar rows each have a single known low data address. A
/// failure fetching code, using the stack instead of the source, or refusing
/// an unsupported instruction cannot establish the address calculation.
fn pinned_addr16_accesses(inside: u64) -> Vec<Case> {
    use remu64::AccessKind::{Read, Write};
    let mut cases = Vec::new();
    for (name, bytes, code, pins, kind, disp) in [
        (
            "mode32 a16 mov eax,[bx]",
            vec![0x67, 0x8B, 0x07],
            Code::Mov_r32_rm32,
            vec![(RBX_INDEX, inside)],
            Read,
            0,
        ),
        (
            "mode32 a16 mov [bp+10h],eax",
            vec![0x67, 0x89, 0x46, 0x10],
            Code::Mov_rm32_r32,
            vec![(RBP_INDEX, inside)],
            Write,
            0x10,
        ),
        (
            "mode32 a16 push dword [bx+si]",
            vec![0x67, 0xFF, 0x30],
            Code::Push_rm32,
            vec![(RBX_INDEX, inside), (RSI_INDEX, 0)],
            Read,
            0,
        ),
    ] {
        subject32(&bytes, name, &[code]);
        assert_addr16_modrm(&bytes, name);
        let mut case = Case::mode32(name, bytes);
        for (reg, value) in pins {
            case = case.pin_gpr(reg, value);
        }
        cases.push(case.faulting_at(kind, (inside + disp) & 0xffff));
    }

    cases
}

#[test]
fn pinned_addr16_fault_rows_check_the_guest_without_a_native_excursion() {
    use crate::{
        apply_pins, fault_divergence,
        oracle::{STACK_HI, STACK_LO, STACK_OFF},
        state::X86State,
    };
    let page = vec![0u8; STACK_HI - STACK_LO];
    let mut comparisons = 0;
    for base in [0x2010_0000, 0x7fff_0000] {
        let cases = pinned_addr16_accesses(base + INSIDE);
        assert_eq!(cases.len(), 3);
        for (case, (kind, byte)) in cases.iter().zip([(0, 0x800), (1, 0x810), (0, 0x800)]) {
            // A declared access-to-byte contract, not a captured native result.
            let host = crate::fault_access_controls::event(Some((kind, byte)));
            for draw in 0..32 {
                let mut input = X86State::zeroed();
                for (i, reg) in input.gpr[..8].iter_mut().enumerate() {
                    *reg = u64::from(
                        (draw as u32)
                            .wrapping_mul(0xd9ac_10bf)
                            .rotate_left(i as u32),
                    );
                }
                input.gpr[4] = base + STACK_OFF as u64;
                apply_pins(case, &mut input);
                let err = crate::remu::run_mode32(&case.insn, &input, base, &page)
                    .err()
                    .expect("data byte is not mapped");
                assert_eq!(fault_divergence(case, Some(host), Some(&err)), None);
                let wrong = crate::fault_access_controls::event(Some((kind, byte + 1)));
                assert!(fault_divergence(case, Some(wrong), Some(&err)).is_some());
                comparisons += 1;
            }
        }
    }
    assert_eq!(comparisons, 192);
}

/// `XLATB`, three ModRM forms and `MASKMOVDQU`, each under `67` at bitness
/// 32, each with its base pointer pinned inside the data page, each faulting
/// on both engines.
///
/// `MASKMOVDQU` is a two-instruction blob: `PCMPEQB xmm1, xmm1` first, so the
/// mask is all ones and the store is architectural rather than a property of
/// the drawn `XMM1`. `MOV [bp+10h]` is the one form that addresses through
/// `SS`, whose base is zero on both engines like every other. `[bx+si]` pins
/// `ESI` to zero so that the 32-bit misreading is `EBX` alone and lands in
/// the page.
#[test]
fn the_implicit_and_explicit_addresses_under_67_fault_below_64k() {
    #[cfg(not(target_env = "msvc"))]
    if !host_supports_mode32() {
        return;
    }
    let mut h = Harness::new();
    #[cfg(target_env = "msvc")]
    {
        h.fixed_addr16 = Some(crate::veh::FixedWorker::addr16_memory());
    }
    let inside = h.mode32_data_base() + INSIDE;
    let mut cases = Vec::new();

    let xlat = vec![0x67, 0xD7];
    subject32(&xlat, "mode32 a16 xlatb", &[Code::Xlat_m8]);
    assert_addr16_modrm(&xlat, "mode32 a16 xlatb");
    cases.push(
        Case::mode32("mode32 a16 xlatb", xlat)
            .pin_gpr(RBX_INDEX, inside)
            .faulting(),
    );

    cases.extend(pinned_addr16_accesses(inside));

    let maskmov = asm32(|a| {
        a.pcmpeqb(xmm1, xmm1)?;
        a.db(&[0x67, 0x66, 0x0F, 0xF7, 0xC1])
    });
    let name = "mode32 pcmpeqb xmm1,xmm1; a16 maskmovdqu xmm0,xmm1";
    subject32(
        &maskmov,
        name,
        &[Code::Pcmpeqb_xmm_xmmm128, Code::Maskmovdqu_rDI_xmm_xmm],
    );
    assert_addr16_implicit(&maskmov[maskmov.len() - 5..], name);
    cases.push(
        Case::mode32(name, maskmov)
            .pin_gpr(RDI_INDEX, inside)
            .faulting(),
    );

    assert_eq!(cases.len(), 5);
    h.run_all(cases);
    #[cfg(target_env = "msvc")]
    if let Some(mut w) = h.fixed_addr16.take() {
        let expected = h.iters.checked_mul(5).unwrap();
        w.finish(expected);
        assert_eq!(h.comparisons, expected);
        eprintln!("PE32 Addr16Memory: 5 original forms; {expected} subject faults compared");
    }
    h.finish();
}

// ---------------------------------------------------------------------------
// LEA: the 16-bit effective address, observed
// ---------------------------------------------------------------------------

/// The eight 16-bit ModRM `r/m` forms, each with the displacement that lets
/// the sum wrap at 64 KiB on about half the draws, plus the `disp16`-only
/// form (a constant, which needs no reach), the `disp8` form (sign-extended:
/// `[bx+si-1]` wraps whenever `BX + SI` is at least `0x10001`), and two
/// 16-bit-destination forms.
#[test]
fn lea_under_67_computes_a_sixteen_bit_address() {
    const BX: Option<usize> = Some(RBX_INDEX);
    const BP: Option<usize> = Some(RBP_INDEX);
    const SI: Option<usize> = Some(RSI_INDEX);
    const DI: Option<usize> = Some(RDI_INDEX);
    let mut cases = Vec::new();
    for (name, bytes, code, regs, disp) in [
        (
            "mode32 lea eax,[bx+si]",
            vec![0x67, 0x8D, 0x00],
            Code::Lea_r32_m,
            [BX, SI],
            0i32,
        ),
        (
            "mode32 lea eax,[bx+di]",
            vec![0x67, 0x8D, 0x01],
            Code::Lea_r32_m,
            [BX, DI],
            0,
        ),
        (
            "mode32 lea eax,[bp+si]",
            vec![0x67, 0x8D, 0x02],
            Code::Lea_r32_m,
            [BP, SI],
            0,
        ),
        (
            "mode32 lea eax,[bp+di]",
            vec![0x67, 0x8D, 0x03],
            Code::Lea_r32_m,
            [BP, DI],
            0,
        ),
        (
            "mode32 lea eax,[si+8000h]",
            vec![0x67, 0x8D, 0x84, 0x00, 0x80],
            Code::Lea_r32_m,
            [SI, None],
            0x8000,
        ),
        (
            "mode32 lea eax,[di+8000h]",
            vec![0x67, 0x8D, 0x85, 0x00, 0x80],
            Code::Lea_r32_m,
            [DI, None],
            0x8000,
        ),
        (
            "mode32 lea eax,[bp+8000h]",
            vec![0x67, 0x8D, 0x86, 0x00, 0x80],
            Code::Lea_r32_m,
            [BP, None],
            0x8000,
        ),
        (
            "mode32 lea eax,[bx+8000h]",
            vec![0x67, 0x8D, 0x87, 0x00, 0x80],
            Code::Lea_r32_m,
            [BX, None],
            0x8000,
        ),
        (
            "mode32 lea eax,[bx+si-1]",
            vec![0x67, 0x8D, 0x40, 0xFF],
            Code::Lea_r32_m,
            [BX, SI],
            -1,
        ),
        (
            "mode32 lea ax,[bx+si]",
            vec![0x66, 0x67, 0x8D, 0x00],
            Code::Lea_r16_m,
            [BX, SI],
            0,
        ),
        (
            "mode32 lea ax,[di+8000h]",
            vec![0x66, 0x67, 0x8D, 0x85, 0x00, 0x80],
            Code::Lea_r16_m,
            [DI, None],
            0x8000,
        ),
    ] {
        subject32(&bytes, name, &[code]);
        assert_addr16_modrm(&bytes, name);
        cases.push(Case::mode32(name, bytes).reaching(Mode32Reach::Address16 { regs, disp }));
    }
    // The `disp16`-only form has no register in it and no draw to reach: the
    // answer is the constant `0xF234`, and the comparison is that both engines
    // produce it rather than a sign-extended or 32-bit reading of the field.
    let bytes = vec![0x67, 0x8D, 0x06, 0x34, 0xF2];
    subject32(&bytes, "mode32 lea eax,[0F234h]", &[Code::Lea_r32_m]);
    assert_addr16_modrm(&bytes, "mode32 lea eax,[0F234h]");
    cases.push(Case::mode32("mode32 lea eax,[0F234h]", bytes));

    assert_eq!(cases.len(), 12);
    crate::run_fixed_group(crate::FixedGroup::Lea16, cases);
}

// ---------------------------------------------------------------------------
// The register-number bits that do not exist at bitness 32
// ---------------------------------------------------------------------------

/// `VEX.vvvv[3]` and `is4[7]` — the bits that select `XMM8`–`XMM15` in
/// 64-bit mode, and that select nothing in 32-bit mode, where the register
/// file has eight entries (Vol. 2A §2.3.5.6 defines the `vvvv` field; the
/// `VBLENDVPS`/`VPBLENDVB` pages say the immediate's bit 7 is ignored in
/// 32-bit mode). iced reads both through its `reg15_mask` — three bits at
/// bitness 32 — so each of these decodes to **the same `Code`** as its 64-bit
/// twin with one register number differing, exactly the shape the twin rule
/// cannot see. Whether the silicon reads the fields the same way is what the
/// run measures rather than what this comment quotes.
///
/// Two encodings, both comparing cases: a 3-byte VEX `VPXOR xmm0, v, xmm2`
/// with `vvvv` = 1001, and a `VPBLENDVB` with `is4` = `90h`. At bitness 32
/// each reads `XMM1` where its 64-bit reading is `XMM9`, and the decode
/// assertions pin both readings. remu64 holds sixteen registers in every
/// mode and the excursion never carries `XMM9`, so an engine that indexed
/// its register file by the raw field would XOR zero with `XMM2`, or blend
/// by zero, and diverge on almost every draw — and a host that refused the
/// encoding would show as an undeclared fault, which is the other finding
/// this case can make. The `VPXOR`'s second source is `XMM2` and not `XMM1`
/// on purpose: `x ^ x` is zero whichever register `x` is, so a case that
/// XORed the misread register with itself could not see the misreading
/// (rule 3 found that shape: an injection that mapped `XMM1` to slot 9
/// left the first version of this case green).
///
/// The 2-byte VEX cannot pose the question: at bitness 32 the byte after
/// `C5` is also a ModRM, and a clear bit 6 — which is where `vvvv[3]` would
/// live — makes it `LDS`, not VEX. That is a different `Code`, and the
/// census sees those without help.
#[test]
fn the_high_register_bits_are_masked_at_bitness_32() {
    if !crate::avx::host_has_avx() {
        return;
    }
    let mut cases = Vec::new();
    for (name, bytes, code, op) in [
        (
            "mode32 vex3 vpxor xmm0,xmm1,xmm2 (vvvv=1001)",
            vec![0xC4, 0xE1, 0x31, 0xEF, 0xC2],
            Code::VEX_Vpxor_xmm_xmm_xmmm128,
            1,
        ),
        (
            "mode32 vpblendvb xmm0,xmm1,xmm2,xmm1 (is4=90h)",
            vec![0xC4, 0xE3, 0x71, 0x4C, 0xC2, 0x90],
            Code::VEX_Vpblendvb_xmm_xmm_xmmm128_xmm,
            3,
        ),
    ] {
        subject32(&bytes, name, &[code]);
        let at32 = decode32(&bytes, name);
        assert_eq!(
            at32.op_register(op),
            Register::XMM1,
            "{name}: operand {op} decodes as {:?} at bitness 32, where the register number has three bits",
            at32.op_register(op)
        );
        let mut at64 = Decoder::with_ip(64, &bytes, 0, DecoderOptions::NONE);
        let at64 = at64.decode();
        assert_eq!(at64.code(), code, "{name} at bitness 64");
        assert_eq!(
            at64.op_register(op),
            Register::XMM9,
            "{name}: the same bytes name XMM9 at bitness 64, which is what makes this a per-mode reading"
        );
        cases.push(Case::mode32(name, bytes));
    }
    crate::run_fixed_group(crate::FixedGroup::VexDecode, cases);
}

// ---------------------------------------------------------------------------
// VZEROUPPER / VZEROALL in the mode
// ---------------------------------------------------------------------------

/// Both bare, at bitness 32. What is compared is the low half of
/// `XMM0`–`XMM7` — preserved by one, zeroed by the other — and the GPRs and
/// flags neither touches. See the module header for what is not, and where
/// that is pinned instead.
#[test]
fn vzeroupper_and_vzeroall_in_the_mode() {
    if !crate::avx::host_has_avx() {
        return;
    }
    let upper = vec![0xC5, 0xF8, 0x77];
    subject32(&upper, "mode32 vzeroupper", &[Code::VEX_Vzeroupper]);
    let all = vec![0xC5, 0xFC, 0x77];
    subject32(&all, "mode32 vzeroall", &[Code::VEX_Vzeroall]);
    crate::run_fixed_group(
        crate::FixedGroup::VexZero,
        vec![
            Case::mode32("mode32 vzeroupper", upper),
            Case::mode32("mode32 vzeroall", all),
        ],
    );
}

// ---------------------------------------------------------------------------
// POPFD at CPL 3
// ---------------------------------------------------------------------------

/// `IF` clear, `IOPL` 3, bit 1 set, everything else clear: the image a
/// user-mode `POPFD` must **not** install `IF` or `IOPL` from.
const IMAGE_PRIVILEGED: i32 = 0x3002;
/// The same with the six status flags set, so the case also shows the bits
/// the instruction *does* install arriving beside the ones it does not.
const IMAGE_PRIVILEGED_ALL_SET: i32 = IMAGE_PRIVILEGED | 0x8D5;

/// `push imm32; popfd; pushfd` — the popped image goes through `EFLAGS` and
/// comes back onto the stack, where the byte-for-byte comparison reads it.
/// `TF`, `AC` and `NT` are never in the image: a trap flag would single-step
/// the host process, `AC` would enable alignment checking under a `CR0.AM`
/// this OS sets, and `NT` is a task-switch request.
#[test]
fn popfd_at_cpl3_leaves_if_and_iopl_alone() {
    let build = |image: i32| {
        asm32(move |a| {
            a.push(image)?;
            a.popfd()?;
            a.pushfd()
        })
    };
    let popfw = asm32(|a| {
        a.db(&[0x66, 0x68])?;
        a.db(&(IMAGE_PRIVILEGED as u16).to_le_bytes())?;
        a.db(&[0x66, 0x9D])?;
        a.pushfd()
    });
    let mut cases = Vec::new();
    for (name, bytes, subjects) in [
        (
            "mode32 push 3002h; popfd; pushfd",
            build(IMAGE_PRIVILEGED),
            vec![Code::Pushd_imm32, Code::Popfd, Code::Pushfd],
        ),
        (
            "mode32 push 38D7h; popfd; pushfd",
            build(IMAGE_PRIVILEGED_ALL_SET),
            vec![Code::Pushd_imm32, Code::Popfd, Code::Pushfd],
        ),
        (
            "mode32 push word 3002h; popfw; pushfd",
            popfw,
            vec![Code::Push_imm16, Code::Popfw, Code::Pushfd],
        ),
    ] {
        subject32(&bytes, name, &subjects);
        cases.push(Case::mode32(name, bytes));
    }
    crate::run_fixed_group(crate::FixedGroup::PopFlags, cases);
}

// ---------------------------------------------------------------------------
// CLI / STI at CPL 3
// ---------------------------------------------------------------------------

/// `CLI` and `STI` in the mode, each refused by both engines on every draw.
///
/// `faults.rs`'s `the_interrupt_flag_instructions` one mode down, for the
/// reason the header gives: the bytes are the same at either bitness, so the
/// twin rule would have closed the `CODE32` rows from the `CODE64` pair --
/// and the twin probe compares remu64 with remu64, so an engine that flipped
/// `IF` in both modes would have agreed with itself. `subject32` is what says
/// each blob is the instruction and nothing else.
#[test]
fn cli_and_sti_fault_at_cpl3_in_the_mode() {
    #[cfg(not(target_env = "msvc"))]
    if !host_supports_mode32() {
        return;
    }
    let cli = vec![0xFA];
    subject32(&cli, "mode32 cli at CPL 3", &[Code::Cli]);
    let sti = vec![0xFB];
    subject32(&sti, "mode32 sti at CPL 3", &[Code::Sti]);

    let mut h = Harness::new();
    h.run_all(vec![
        Case::mode32("mode32 cli at CPL 3", cli).faulting(),
        Case::mode32("mode32 sti at CPL 3", sti).faulting(),
    ]);
    h.finish();
}

/// Independently assemble and reobserve the fixed programs behind the public
/// 256-bit register capture. Neither a low-only comparison nor a zero input
/// can distinguish all three results.
#[cfg(target_env = "msvc")]
#[test]
fn fixed_upper_capture_matches_live_registers_and_private_stack() {
    use crate::{
        X86State,
        fixed_whp::{Profile, WhpWorker},
    };
    if !crate::avx::host_has_avx() {
        return;
    }
    let Some(mut worker) = WhpWorker::try_build(Profile::Avx) else {
        return;
    };
    let mut receipt = String::new();
    let hex = |x: u128| {
        x.to_le_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    for seed in 0..2 {
        let mut input = X86State::zeroed();
        input.gpr[..8].copy_from_slice(&[4, 5, 6, 0x20000400, 0x20000c00, 8, 7, 9]);
        input.rflags = 0xad7;
        input.mxcsr = 0x1f80;
        for (i, dst) in input.xmm[..8].iter_mut().enumerate() {
            *dst = u128::from_le_bytes(std::array::from_fn(|j| {
                (17 + (16 * i + j) * 29 + seed * 71) as u8
            }));
        }
        for op in 0..3 {
            let code = asm32(|a| {
                let lo = [xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7];
                let wide = [ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7];
                for i in 0..8 {
                    a.vinsertf128(wide[i], wide[i], lo[(i + 1) % 8], 1u32)?;
                }
                match op {
                    0 => a.nop()?,
                    1 => a.vzeroupper()?,
                    _ => a.vzeroall()?,
                }
                for (i, y) in wide.into_iter().enumerate() {
                    a.vextractf128(xmmword_ptr(esp - 0x600 + (i as i32) * 16), y, 1u32)?;
                }
                Ok(())
            });
            let window = vec![0xa5; 3072];
            let (observed, bytes) = worker.observe(603 + op, &code, &input, &window);
            let mut expected = window;
            for i in 0..8 {
                let lo = input.xmm[i];
                let hi = input.xmm[(i + 1) % 8];
                let pos = 0x200 + i * 16;
                let top = u128::from_le_bytes(bytes[pos..pos + 16].try_into().unwrap());
                assert_eq!(
                    [observed.xmm[i], top],
                    [if op < 2 { lo } else { 0 }, if op == 0 { hi } else { 0 }]
                );
                expected[pos..pos + 16].copy_from_slice(&top.to_le_bytes());
                use std::fmt::Write as _;
                writeln!(
                    receipt,
                    "{seed} {op} {i} {} {} {} {}",
                    hex(lo),
                    hex(hi),
                    hex(observed.xmm[i]),
                    hex(top)
                )
                .unwrap();
            }
            assert_eq!(bytes, expected);
            assert_eq!(&observed.gpr[..8], &input.gpr[..8]);
            assert_eq!(
                (observed.rflags, observed.mxcsr),
                (input.rflags, input.mxcsr)
            );
        }
    }
    worker.finish(6);
    assert_eq!(
        receipt,
        include_str!("../fixtures/vex_upper32/witness.txt")
            .lines()
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    );
}
