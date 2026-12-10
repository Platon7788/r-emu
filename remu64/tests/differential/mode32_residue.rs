//! The last nine `CODE32` rows the twin rule could not reach, run in the mode.
//!
//! # What was left, and why the rule stopped there
//!
//! After `x87_mode32.rs`, `mode32_forms.rs` and `mode32_trunc.rs` the census's
//! `CODE32` residue was eleven rows, in three classes the gap list generates:
//!
//! * **`not-straight-line`** — `Ud2`, `Iretd`, `Iretw`. Their `CODE64` twins
//!   are `faults.rs`'s subjects, but a faulting case is a pair of refusals
//!   rather than a state the mode-equivalence probe can run and compare, so
//!   the rule declines them by construction. They are `.faulting()` cases here,
//!   which `mode32_trunc.rs` made legal at Mode32 by arming the excursion net.
//! * **`twin-scaffolding-only`** — `Ldmxcsr_m32`, `Xsave_mem`, `Xsavec_mem`,
//!   `Xrstor_mem`, and the two `EVEX_Vpcmpeqb_kr_k1_*` rows. Each `CODE64` twin
//!   is a **deliberate** sequence: `LDMXCSR` alone would load the scratch
//!   page's noise into MXCSR and `#GP` the host on a reserved bit; the XSAVE
//!   family writes memory that only a second save makes comparable; and the
//!   two mask-destination compares write `k1`, which no engine's state transfer
//!   carries, so a merge-masked `VPXORQ` follows each to bring the mask into a
//!   register the harness reads. The census's usual fix — make the twin a
//!   subject — is not available to any of them, for the reason `x87_mode32.rs`
//!   gives for x87. So the same sequences run here at bitness 32.
//! * **`no-twin-row`** — `Sgdt_m1632_16` and `Sidt_m1632_16`, the `66`-prefixed
//!   descriptor-table stores that exist only at `CODE32`. Not here: they read
//!   the kernel's live GDT/IDT base on the host against remu64's zeroed one,
//!   on every draw, which is `oracle.rs`'s `reads_host_state_remu64_does_not_model`
//!   argument with a `66` in front of it. That exemption now names them.
//!
//! # What a Mode32 run of a shared handler measures
//!
//! The same three things `x87_mode32.rs`'s header lists — the 32-bit
//! effective-address path, that the handler dispatches at all in the mode,
//! and the state transfer's edges — plus one this family has of its own:
//! **the SDM says `XSAVE` and `XRSTOR` behave differently outside 64-bit
//! mode.** Neither saves nor restores `XMM8`–`XMM15` or the upper halves of
//! `YMM8`–`YMM15` there; the bytes of the legacy region and of component 2
//! that would hold them are left as they were. The twin rule cannot see that:
//! its probe compares remu64 with remu64. The page comparison here can — every
//! byte of both save areas is drawn noise that a save either overwrote or did
//! not, on both engines, and the comparison is byte for byte.
//!
//! # The two shapes that had to change to run here
//!
//! * There are eight `YMM` registers at bitness 32 and the excursion carries
//!   no upper halves (`gen_state` is called with `wide = false`), so the first
//!   save would otherwise record whatever the host's `YMM0`–`YMM7` uppers
//!   happened to hold against remu64's zeros. Every trip therefore **loads all
//!   eight `YMM`s from drawn noise before the first save**, from a different
//!   256 bytes than the ones [`destroy32`] later reloads them from, so the
//!   restore still has something to be distinguished from.
//! * The legacy region's `FCS` and `FDS` words are erased along with `FIP`:
//!   in compatibility mode the host's code selector is the excursion's own
//!   `COMPAT32_CS` and its data selector the process's, neither of which
//!   remu64 has a value for. `x87_mode32.rs`'s [`erase_env_and_fip`] does the
//!   same for the environment image on the way out.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Encoder, Instruction, OpKind, Register};

use crate::mode32::subject32;
use crate::x87_mode32::erase_env_and_fip;
use crate::{Case, X87_DST, X87_SRC_A, X87_SRC_B, asm32};

// ---------------------------------------------------------------------------
// The faulting rows
// ---------------------------------------------------------------------------

/// `UD2`, `IRETD` and the 16-bit `IRET`, each refused by both engines on every
/// draw.
///
/// `faults.rs` one mode down. The `IRET` frames plant a null CS by
/// [`Case::zeroing`] at the slot each width reads — `+4` for `IRETD`'s
/// four-byte slots, `+2` for `IRET`'s two-byte ones — so each blob is the
/// instruction and nothing else, and the rows are a case's own subject rather
/// than scaffolding behind a `mov`.
#[test]
fn the_faulting_rows_fault_in_the_mode() {
    let ud2 = vec![0x0F, 0x0B];
    subject32(&ud2, "mode32 ud2", &[Code::Ud2]);
    let iretd = vec![0xCF];
    subject32(&iretd, "mode32 iretd", &[Code::Iretd]);
    let iretw = vec![0x66, 0xCF];
    subject32(&iretw, "mode32 iretw", &[Code::Iretw]);

    crate::run_fixed_group(
        crate::FixedGroup::ArchitecturalFault,
        vec![
            Case::mode32("mode32 ud2", ud2).faulting(),
            Case::mode32("mode32 iretd (null CS in the frame)", iretd)
                .zeroing(4, 4)
                .faulting(),
            Case::mode32("mode32 iret (16-bit, null CS in the frame)", iretw)
                .zeroing(2, 2)
                .faulting(),
        ],
    );
}

// ---------------------------------------------------------------------------
// LDMXCSR
// ---------------------------------------------------------------------------

/// The MXCSR image `final_forms.rs` and `vex_vector_forms.rs` load: the
/// default rounding with sticky status bits and every exception masked, so no bit
/// outside `MXCSR_MASK` is set and the host does not `#GP`.
const MXCSR_IMAGE: i32 = 0x1FB5;

/// `LDMXCSR m32` as the write-load-store sequence its `CODE64` twin is, over
/// `[esp+disp]`. The store is what puts the loaded value into the comparison.
#[test]
fn ldmxcsr_loads_in_the_mode() {
    let bytes = asm32(|a| {
        a.mov(dword_ptr(esp + X87_SRC_B), MXCSR_IMAGE)?;
        a.ldmxcsr(dword_ptr(esp + X87_SRC_B))?;
        a.stmxcsr(dword_ptr(esp + X87_DST))
    });
    let name = "mode32 ldmxcsr [esp] then stmxcsr";
    subject32(&bytes, name, &[Code::Ldmxcsr_m32, Code::Stmxcsr_m32]);
    crate::run_fixed_group(crate::FixedGroup::Mxcsr, vec![Case::mode32(name, bytes)]);
}

// ---------------------------------------------------------------------------
// The two mask-destination compares
// ---------------------------------------------------------------------------

/// `evex_forms.rs`'s per-row gate, for the features these two rows need:
/// `AVX512BW` for the byte compare and `AVX512VL` for its 128- and 256-bit
/// forms. Its `host_has` is loud under the same `REMU64_REQUIRE_*` variables.
fn host_has_avx512bw_and_vl() -> bool {
    crate::evex_forms::host_has(crate::evex_forms::AVX512BW)
        && crate::evex_forms::host_has(crate::evex_forms::AVX512VL)
}

/// `VPCMPEQB k1, xmm2, xmm1` (or the `ymm` form) followed by
/// `VPXORQ xmm0{k1}, xmm3, xmm4`, at bitness 32.
///
/// The same two instructions as the `CODE64` case, and the same observation:
/// `k1` decides which quadwords of `XMM0` are overwritten, so the mask reaches
/// a register the harness compares. At Mode32 the excursion carries no upper
/// halves, so the `ymm` row observes `k1`'s low two bits through `XMM0` where
/// its 64-bit twin observes four — stated rather than glossed, as the
/// `evex_forms.rs` header states the same limit one mode up.
fn masked_compare32(wide: bool) -> Vec<u8> {
    let (compare, xor) = if wide {
        (
            Instruction::with3(
                Code::EVEX_Vpcmpeqb_kr_k1_ymm_ymmm256,
                Register::K1,
                Register::YMM2,
                Register::YMM1,
            ),
            Instruction::with3(
                Code::EVEX_Vpxorq_ymm_k1z_ymm_ymmm256b64,
                Register::YMM0,
                Register::YMM3,
                Register::YMM4,
            ),
        )
    } else {
        (
            Instruction::with3(
                Code::EVEX_Vpcmpeqb_kr_k1_xmm_xmmm128,
                Register::K1,
                Register::XMM2,
                Register::XMM1,
            ),
            Instruction::with3(
                Code::EVEX_Vpxorq_xmm_k1z_xmm_xmmm128b64,
                Register::XMM0,
                Register::XMM3,
                Register::XMM4,
            ),
        )
    };
    let compare = compare.expect("build the masked compare");
    let mut xor = xor.expect("build the masked VPXORQ");
    xor.set_op_mask(Register::K1);
    assert_eq!(compare.op0_kind(), OpKind::Register);

    let mut encoder = Encoder::new(32);
    let mut out = Vec::new();
    for inst in [compare, xor] {
        encoder
            .encode(&inst, out.len() as u64)
            .unwrap_or_else(|e| panic!("encoding {:?} at bitness 32: {e}", inst.code()));
        out.extend_from_slice(&encoder.take_buffer());
    }
    out
}

#[test]
fn the_mask_destination_compares_in_the_mode() {
    if !crate::avx::host_has_avx() || !host_has_avx512bw_and_vl() {
        return;
    }
    let xmm = masked_compare32(false);
    subject32(
        &xmm,
        "mode32 vpcmpeqb k1, xmm",
        &[
            Code::EVEX_Vpcmpeqb_kr_k1_xmm_xmmm128,
            Code::EVEX_Vpxorq_xmm_k1z_xmm_xmmm128b64,
        ],
    );
    let ymm = masked_compare32(true);
    subject32(
        &ymm,
        "mode32 vpcmpeqb k1, ymm",
        &[
            Code::EVEX_Vpcmpeqb_kr_k1_ymm_ymmm256,
            Code::EVEX_Vpxorq_ymm_k1z_ymm_ymmm256b64,
        ],
    );
    crate::run_fixed_group(
        crate::FixedGroup::MaskCompare,
        vec![
            Case::mode32(
                "mode32 evex Vpcmpeqb_kr_k1_xmm_xmmm128 then masked vpxorq",
                xmm,
            ),
            Case::mode32(
                "mode32 evex Vpcmpeqb_kr_k1_ymm_ymmm256 then masked vpxorq",
                ymm,
            ),
        ],
    );
}

// ---------------------------------------------------------------------------
// XSAVE, XSAVEC, XRSTOR
// ---------------------------------------------------------------------------

/// The layout is `xsave.rs`'s, at the same offsets from the entry stack pointer.
///
/// The one addition is [`XS_PRELOAD`]: the 256 bytes the eight `YMM`s are
/// loaded from before the first save. [`XS_NOISE`]'s second half is where
/// [`destroy32`] reloads them from, so the two loads read different drawn
/// bytes and a restore that did nothing stays visible in every register.
const XS_PRELOAD: i32 = -0x800;
const XS_NOISE: i32 = XS_PRELOAD + 0x100;
const XS_ENV: i32 = -0x600;
const XS_CW: i32 = -0x520;
const XS_DESTROY_MXCSR_SRC: i32 = -0x518;
const XS_MXCSR: i32 = -0x510;
const XS_AREA1: i32 = -0x500;
const XS_AREA2: i32 = XS_AREA1 + 0x340;
const XS_PLANTED_MXCSR: i32 = 0x1FA0;
const XS_DESTROY_MXCSR: i32 = 0x1F90;
const XSTATE_BV: i32 = 512;
const XCOMP_BV: i32 = 520;
const HEADER_RESERVED: i32 = 528;
const C_ALL: u32 = 7;
/// `x87.rs::CW_LOADABLE`: a control word this host's `FLDCW` keeps unchanged
/// and that is not the reset value.
const CW_LOADABLE: i32 = 0x0F7F;

const YMMS: [AsmRegisterYmm; 8] = [ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7];

fn request32(a: &mut CodeAssembler, rfbm: u32) -> Result<(), IcedError> {
    a.mov(eax, rfbm as i32)?;
    a.mov(edx, 0i32)
}

/// `xsave.rs::plant_header` over ESP.
fn plant_header32(a: &mut CodeAssembler, at: i32, bv: u32) -> Result<(), IcedError> {
    a.mov(dword_ptr(esp + (at + XSTATE_BV)), bv as i32)?;
    a.mov(dword_ptr(esp + (at + XSTATE_BV + 4)), 0i32)?;
    a.mov(dword_ptr(esp + (at + XCOMP_BV)), 0i32)?;
    a.mov(dword_ptr(esp + (at + XCOMP_BV + 4)), 0i32)?;
    for off in (HEADER_RESERVED..HEADER_RESERVED + 48).step_by(4) {
        a.mov(dword_ptr(esp + (at + off)), 0i32)?;
    }
    Ok(())
}

/// Blank the legacy-region fields the two engines cannot agree on in this
/// mode: `FIP`, `FCS`, and `FDS` with their reserved halves. See the header.
fn erase_incomparable_xsave_fields32(a: &mut CodeAssembler, at: i32) -> Result<(), IcedError> {
    a.mov(dword_ptr(esp + (at + 8)), 0i32)?;
    a.mov(dword_ptr(esp + (at + 12)), 0i32)?;
    a.mov(dword_ptr(esp + (at + 20)), 0i32)
}

fn fill_the_stack32(a: &mut CodeAssembler) -> Result<(), IcedError> {
    for i in 0..8 {
        let src = if i % 2 == 0 { X87_SRC_A } else { X87_SRC_B };
        a.fld(qword_ptr(esp + src))?;
    }
    Ok(())
}

/// `xsave.rs::destroy` with eight `YMM`s and a different noise window.
fn destroy32(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fninit()?;
    for _ in 0..3 {
        a.fld(qword_ptr(esp + X87_SRC_B))?;
    }
    a.mov(dword_ptr(esp + XS_DESTROY_MXCSR_SRC), XS_DESTROY_MXCSR)?;
    a.ldmxcsr(dword_ptr(esp + XS_DESTROY_MXCSR_SRC))?;
    for (i, y) in YMMS.into_iter().enumerate() {
        a.vmovups(y, ymmword_ptr(esp + (XS_NOISE + 32 * i as i32)))?;
    }
    Ok(())
}

/// One round trip at full request: save, destroy, restore, save again, then
/// store MXCSR and the environment for the comparison.
fn trip32(compacted: bool) -> Vec<u8> {
    asm32(move |a| {
        for (i, y) in YMMS.into_iter().enumerate() {
            a.vmovups(y, ymmword_ptr(esp + (XS_PRELOAD + 32 * i as i32)))?;
        }
        a.mov(word_ptr(esp + XS_CW), CW_LOADABLE)?;
        a.fldcw(word_ptr(esp + XS_CW))?;
        fill_the_stack32(a)?;

        a.mov(dword_ptr(esp + (XS_AREA1 + 24)), XS_PLANTED_MXCSR)?;
        plant_header32(a, XS_AREA1, 0)?;
        request32(a, C_ALL)?;
        if compacted {
            a.xsavec(ptr(esp + XS_AREA1))?;
        } else {
            a.xsave(ptr(esp + XS_AREA1))?;
        }
        erase_incomparable_xsave_fields32(a, XS_AREA1)?;

        destroy32(a)?;

        request32(a, C_ALL)?;
        a.xrstor(ptr(esp + XS_AREA1))?;

        plant_header32(a, XS_AREA2, 0)?;
        request32(a, C_ALL)?;
        if compacted {
            a.xsavec(ptr(esp + XS_AREA2))?;
        } else {
            a.xsave(ptr(esp + XS_AREA2))?;
        }
        erase_incomparable_xsave_fields32(a, XS_AREA2)?;

        a.stmxcsr(dword_ptr(esp + XS_MXCSR))?;
        a.fnstenv(ptr(esp + XS_ENV))?;
        erase_env_and_fip(a, XS_ENV, true)
    })
}

/// `xsave.rs::the_extended_save_area`'s two 32-bit-operand trips, in the mode.
///
/// Gated on the selected protected-mode reference and AVX, which the `YMM` loads
/// and component 2 need; `xsave.rs` itself runs under `avx::run`'s gate for
/// the same reason.
#[test]
fn the_extended_save_area_in_the_mode() {
    if !crate::avx::host_has_avx() {
        return;
    }
    crate::run_fixed_group(crate::FixedGroup::ExtendedSave, extended_save_cases());
}

fn extended_save_cases() -> Vec<Case> {
    let plain = trip32(false);
    subject32(
        &plain,
        "mode32 xsave; xrstor; xsave",
        &[Code::Xsave_mem, Code::Xrstor_mem],
    );
    let compacted = trip32(true);
    subject32(
        &compacted,
        "mode32 xsavec; xrstor; xsavec",
        &[Code::Xsavec_mem, Code::Xrstor_mem],
    );
    vec![
        Case::x87_mode32("mode32 xsave; xrstor; xsave, rfbm=7", 64, plain)
            .with_saved_mask(XS_AREA1)
            .with_saved_mask(XS_AREA2),
        Case::x87_mode32("mode32 xsavec; xrstor; xsavec, rfbm=7", 64, compacted)
            .with_saved_mask(XS_AREA1)
            .with_saved_mask(XS_AREA2),
    ]
}

// ---------------------------------------------------------------------------
// FXSAVE, FXRSTOR — twin-covered, and the twin rule cannot see this
// ---------------------------------------------------------------------------

/// `x87.rs::the_legacy_save_area`'s 32-bit-operand row, in the mode.
///
/// `Fxsave_m512byte` and `Fxrstor_m512byte` are not residue: their `CODE64`
/// twins are subjects and the mode-equivalence probe finds remu64 identical
/// in both modes. That is exactly the blind spot. The SDM's rule for `FXSAVE`
/// outside 64-bit mode is the XSAVE family's — `XMM8`–`XMM15` are not saved
/// and bytes 288–415 are left as they were — and a probe that compares remu64
/// with remu64 agrees with itself whatever remu64 does there. So the case
/// runs here against the silicon, and the erasure is the 64-bit case's plus
/// the selector words the header explains.
#[test]
fn the_legacy_save_area_in_the_mode() {
    crate::run_fixed_group(crate::FixedGroup::LegacySave, vec![legacy_save_case()]);
}

fn legacy_save_case() -> Case {
    const X87_FX: i32 = -0x500;
    const X87_FX2: i32 = X87_FX + 0x200;
    fn erase(a: &mut CodeAssembler, at: i32) -> Result<(), IcedError> {
        a.mov(dword_ptr(esp + at + 8), 0i32)?;
        a.mov(dword_ptr(esp + at + 12), 0i32)?;
        a.mov(dword_ptr(esp + at + 20), 0i32)?;
        for offset in (416..512).step_by(4) {
            a.mov(dword_ptr(esp + at + offset), 0i32)?;
        }
        Ok(())
    }
    let bytes = asm32(|a| {
        fill_the_stack32(a)?;
        a.fxsave(ptr(esp + X87_FX))?;
        erase(a, X87_FX)?;
        a.fninit()?;
        a.fxrstor(ptr(esp + X87_FX))?;
        a.fxsave(ptr(esp + X87_FX2))?;
        erase(a, X87_FX2)
    });
    let name = "mode32 fxsave; fninit; fxrstor; fxsave";
    subject32(
        &bytes,
        name,
        &[Code::Fxsave_m512byte, Code::Fxrstor_m512byte],
    );
    Case::x87_mode32(name, 64, bytes)
        .with_saved_mask(X87_FX)
        .with_saved_mask(X87_FX2)
}

#[test]
fn both_saved_masks_are_checked_against_their_own_profile() {
    use crate::{STACK_HI, STACK_LO, X86State, compare, mxcsr_mask, remu};
    let state = X86State::zeroed();
    let host = mxcsr_mask::host_mxcsr_mask();
    for (case, second) in [(legacy_save_case(), 0x91c)]
        .into_iter()
        .chain(extended_save_cases().into_iter().map(|c| (c, 0xa5c)))
    {
        // Actual +28 fields in the two FXSAVE/XSAVE images, expressed in
        // scratch-page coordinates independently of the case declaration.
        let slots = [0x71c - STACK_LO, second - STACK_LO];
        let mut hw = vec![0xa5; STACK_HI - STACK_LO];
        let mut guest = hw.clone();
        for at in slots {
            hw[at..at + 4].copy_from_slice(&host.to_le_bytes());
            guest[at..at + 4].copy_from_slice(&0xffff_u32.to_le_bytes());
        }
        let check = |hw: &[u8], guest: &[u8]| {
            compare(
                &case,
                &state,
                &state,
                &state,
                hw,
                guest,
                remu::CODE_BASE + case.insn.len() as u64,
            )
        };
        assert_eq!(check(&hw, &guest), None, "{}", case.name);
        for at in slots {
            let originals = (hw[at], guest[at]);
            // Equal but wrong on both sides must fail even on hosts whose
            // real mask equals the guest mask. No range is simply skipped.
            hw[at] = 0;
            guest[at] = 0;
            assert!(check(&hw, &guest).unwrap().contains("MXCSR_MASK"));
            (hw[at], guest[at]) = originals;
            guest[at + 4] ^= 1;
            assert!(check(&hw, &guest).unwrap().contains("mem :"));
            guest[at + 4] ^= 1;
        }
    }
}

/// AND AX,imm16 used to occur only as a mask following FNSTSW. The x87
/// comparisons now observe the unmasked status instead. Exercise the exact
/// accumulator encoding as its own subject, including the unmodified high
/// half of EAX. Only AF is undefined for AND.
#[test]
fn and_ax_immediate_as_the_subject_in_mode32() {
    let bytes = vec![0x66, 0x25, 0xdf, 0xfd];
    subject32(&bytes, "mode32 and ax, imm16", &[Code::And_AX_imm16]);
    crate::run_fixed_group(
        crate::FixedGroup::WordAccumulatorLogic,
        vec![
            Case::mode32("mode32 and ax, imm16", bytes)
                .defined(crate::CF | crate::PF | crate::ZF | crate::SF | crate::OF),
        ],
    );
}

/// `CLFLUSH`/`CLFLUSHOPT byte ptr [esp-0x6e0]` as the subject in Mode32.
///
/// Their `CODE32` rows were twin-covered until 2026-12-10, when `faults.rs`
/// gave the `CODE64` twins a faulting blob (a flush of an unmapped line is a
/// byte load's fault). A pair of refusals is nothing the mode-equivalence
/// probe can compare, so the rows lost their twin and take a case of their
/// own here, as `Ud2`/`Iretd`/`Iretw` did. The line is inside the window, so
/// both engines complete the flush and the comparison is the whole state:
/// nothing may change but EIP.
#[test]
fn the_cache_line_flushes_complete_in_mode32() {
    let clflush = vec![0x0F, 0xAE, 0xBC, 0x24, 0x20, 0xF9, 0xFF, 0xFF];
    let mut clflushopt = vec![0x66];
    clflushopt.extend_from_slice(&clflush);
    subject32(&clflush, "mode32 clflush [esp-0x6e0]", &[Code::Clflush_m8]);
    subject32(
        &clflushopt,
        "mode32 clflushopt [esp-0x6e0]",
        &[Code::Clflushopt_m8],
    );
    crate::run_fixed_group(
        crate::FixedGroup::CacheFlush,
        vec![
            Case::mode32("mode32 clflush [esp-0x6e0]", clflush)
                .defined(crate::CF | crate::PF | crate::AF | crate::ZF | crate::SF | crate::OF),
            Case::mode32("mode32 clflushopt [esp-0x6e0]", clflushopt)
                .defined(crate::CF | crate::PF | crate::AF | crate::ZF | crate::SF | crate::OF),
        ],
    );
}
