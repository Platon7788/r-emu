//! **The vector VEX block** — the 68 `CODE64` encodings that dispatch in remu64
//! and had never been compared against hardware: the gathers, the mask-moves,
//! the `r64` mask-extraction forms, the memory forms of the plain VEX moves,
//! and the handful the census lists beside them.
//!
//! Taken from the census gap list rather than from a description of it, and the
//! split is measured rather than assumed:
//!
//! | group | rows |
//! | --- | --- |
//! | gathers — `VPGATHER{DD,DQ,QD,QQ}`, `VGATHER{DPS,DPD,QPS,QPD}` | 16 |
//! | mask-moves — `VMASKMOV{PS,PD}`, `VPMASKMOV{D,Q}`, load and store | 16 |
//! | mask extraction — `VPMOVMSKB`/`VMOVMSKPS`/`VMOVMSKPD`, the `r64` forms | 6 |
//! | plain moves — the memory forms of `VMOV{UPS,UPD,APS,APD,DQU,DQA}` and the two `0F11` scalar merges | 18 |
//! | the rest — `VPXOR` (2), `VBROADCASTSS/SD m` (3), `VDPPS`/`VDPPD` (3), `VEXTRACTPS r64` (1), `VPEXTRW r64m16` (1), `VLDMXCSR`/`VSTMXCSR` (2) | 12 |
//!
//! Every entry carries the `Code` variant it claims and
//! [`the_vector_roster_covers_the_encodings_it_claims`] decodes the bytes back
//! and checks it, because a roster whose whole subject is *which encoding ran*
//! is worthless if nobody checks which encoding ran. It earns its keep here
//! several times over: `a.vmovss_3(xmm0, xmm1, xmm2)` is
//! `VEX_Vmovss_xmm_xmm_xmm` — the `0F10` form, which is **covered** — where the
//! gap row is the `0F11` one, and `a.vpgatherdd(...)` takes two operands and is
//! the EVEX encoding, where the VEX row needs `vpgatherdd_3`.
//!
//! # The five properties, and where each is pinned
//!
//! ## 1. A gather consumes its mask
//!
//! This is the rule of the batch. Each element's mask bit is cleared as its
//! element is gathered and **the whole mask register ends up zero**, whatever
//! the mask held and whichever elements were enabled. An implementation that
//! leaves the mask alone produces exactly the right data in the destination and
//! the wrong state in the mask register, and a case that compares only the
//! destination cannot see it.
//!
//! **Every one of the sixteen gather cases compares it**, because `compare`
//! compares all sixteen XMM registers — and, for a `.wide()` case, all sixteen
//! YMM upper halves — bit for bit against the hardware, whatever else the case
//! defines. The mask register is XMM2/YMM2 in every row here, it is seeded with
//! a drawn value that is non-zero on essentially every draw, and it has to come
//! back zero. `.wide()` is what extends that to bits 255:128: for the
//! **128-bit** gathers the SDM says `MASK[MAXVL-1:128] := 0` as well, so
//! without a seeded upper half "zeroed the whole register" and "zeroed the low
//! 128 bits" would produce the same state and the comparison would decide
//! nothing. Every gather row is therefore `.wide()`, including the ones whose
//! destination is an XMM.
//!
//! And [`MaskPlan`]'s all-disabled draw is what makes the rule's *hardest* case
//! reachable: on a draw where no element is enabled, nothing is read and
//! nothing is written to the destination, and the mask register still has to be
//! cleared. An implementation that returned early on an empty mask is wrong
//! there and nowhere else.
//!
//! ## 2. A masked-off element is not loaded at all
//!
//! Not loaded and discarded — never read. So its address may be one that would
//! fault, and the gather must still succeed. [`Vsib::out_of_range`] is how that
//! is made observable rather than merely stated: every **disabled** element's
//! index is moved so that its address lands in the oracle's *second* page,
//! which the host has committed and which **remu64 never maps**. A gather that
//! reads a masked-off element does not then produce a wrong number — it
//! produces `EmulatorError::UnmappedMemory`, and the harness reports "remu64
//! refused to execute" against the very first draw that disables an element.
//!
//! The second page rather than an address in nobody's memory, deliberately: the
//! host stub runs in this process, so an address the *hardware* could fault on
//! would take the test process down instead of failing a case if the hardware
//! ever touched it. The second page is safe for the host to read and impossible
//! for remu64 to, which is exactly the asymmetry this trap needs.
//!
//! ## 3. Index width and data width are independent
//!
//! `VPGATHERDQ` has 32-bit indices selecting 64-bit data; `VPGATHERQD` has
//! 64-bit indices selecting 32-bit data. Getting the pairing wrong gives a
//! plausible answer read from the wrong addresses. All sixteen combinations of
//! index width, data width and vector length that the ISA has are in the roster
//! below, and each declares its own element count — which for the mixed-width
//! forms is the *smaller* of what the destination holds and what the index
//! supplies, so `VPGATHERQD xmm, vm64x, xmm` gathers two dwords and zeroes the
//! other two.
//!
//! ## 4. The scale multiplies the index and the displacement is added after
//!
//! A roster with scale 1 and displacement 0 exercises neither. Every gather row
//! here carries a displacement of [`GATHER_DISP`], and the sixteen rows between
//! them use all four scales — see [`gather_forms`], where each row's scale is
//! written beside its name. An implementation that ignored the scale, or the
//! displacement, computes an address that is still inside the shared window and
//! still readable, and reads the wrong bytes; the destination comparison is
//! what decides it.
//!
//! ## 5. The mask-moves have the same mask and do not consume it
//!
//! `VMASKMOV`/`VPMASKMOV` read the same per-element top bit and leave the mask
//! register alone — which the same all-sixteen-registers comparison pins, from
//! the other direction. Their **store** forms must not write the masked-off
//! elements at all, and the trap is that a store which writes zeros there looks
//! perfect in every register and wrong only in the page. The byte-for-byte
//! scratch-page comparison catches that **because the page is refilled with
//! fresh RNG bytes on every draw** — `run_case` redraws all 3 KiB of it each
//! iteration — so the bytes a wrong implementation would overwrite with zeros
//! are essentially never zero to begin with. That is stated here rather than
//! assumed because the whole check rests on it.
//!
//! # The alignment rule, and the half of it this file owns
//!
//! `VMOVAPS`/`VMOVAPD`/`VMOVDQA` require a 16- or 32-byte aligned address and
//! `#GP` otherwise; `VMOVUPS`/`VMOVUPD`/`VMOVDQU` do not.
//!
//! This paragraph used to say that the rule itself was **out of reach**, on
//! the grounds that a `#GP` inside the JITted stub takes the test process down
//! rather than failing a case. `veh.rs` made that false and `faults.rs`
//! now owns the refusing half: every `A` and `NT` form in this family, at both
//! widths, has a case there that runs it at a misaligned address and compares
//! the two refusals. The engine raises the `#GP` — see `data_transfer.rs`'s
//! `require_operand_alignment`.
//!
//! What this file owns is **the other direction, which is the one a roster of
//! refusals cannot see**: an engine that refused *every* address would satisfy
//! `faults.rs` completely and turn a working guest into a halt. So the rows
//! here are the addresses each form must **accept**:
//!
//! * the `U` forms at an address aligned to nothing ([`UNALIGNED_SRC`],
//!   [`UNALIGNED_DST`]) — an over-eager check applied to the whole family
//!   fails here;
//! * the **VEX.128** `A` forms at [`MIN_ALIGNED_SRC`]/[`MIN_ALIGNED_DST`],
//!   which are 16-byte aligned and **not** 32-byte aligned — a check that
//!   demanded 32 bytes at both widths fails here, and nowhere else in the
//!   suite, because every other aligned slot in this directory happens to be
//!   32-byte aligned;
//! * the **VEX.256** `A` forms at [`ALIGNED_SRC`]/[`ALIGNED_DST`], which are.
//!
//! [`the_aligned_forms_are_aligned_and_the_unaligned_ones_are_not`] asserts
//! that split rather than leaving it to the eye.
//!
//! # `VLDMXCSR` is the one row that cannot be a case's whole blob
//!
//! Two reasons, and both are properties of the tree rather than of this file.
//! A solo `VLDMXCSR` would load MXCSR from four bytes of the scratch page,
//! which is RNG noise: a reserved bit set there is `#GP` on the host and a dead
//! test process. And remu64's MXCSR is not part of the compared state at all
//! (`remu::run` never reads it back), so a load nothing observes would compare
//! nothing anyway. So that row is a three-instruction sequence — write a legal
//! image, load it, store it — where the store is what makes the load visible in
//! the page comparison. It leaves the gap list as a covered row, but as a
//! `SEQUENCE-ONLY` one; the census prints both numbers and this is one of them.
//!
//! # Naming
//!
//! No case name in this file appears anywhere else in this directory.
//! [`no_two_cases_in_this_file_share_a_name`] checks the file against itself;
//! the cross-file half is by construction, because every name here spells its
//! **operand form** (`"vmovaps m256,ymm aligned"`, `"vmovmskps r64,xmm"`) where
//! `avx.rs`'s register-to-register rows spell only the register class
//! (`"vmovaps ymm"`, `"vmovmskps xmm"`). That is not decoration: `seed_for`
//! derives a case's entire RNG stream from its name, so two cases sharing one
//! draw the identical inputs and the second buys nothing. Four waves on this
//! branch have found such a collision, one of them four-way.

#![cfg(test)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, MemoryOperand, Register};

use crate::avx::host_has_avx;
use crate::mode32::host_supports_mode32;
use crate::oracle::{DATA_SIZE, STACK_HI, STACK_LO, STACK_OFF};
use crate::stack32::verify_codes32;
use crate::{Case, Harness, LaneShape, MaskPlan, Vsib, X87_DST, X87_SRC_A, asm, asm32};

// ---------------------------------------------------------------------------
// Where in the shared page each group addresses.
//
// Every offset here is from the entry RSP, which is `data_base + STACK_OFF`,
// and every address any case below can name is checked against the two windows
// by `every_gathered_address_lands_where_this_file_says_it_does` and
// `the_aligned_forms_are_aligned_and_the_unaligned_ones_are_not` rather than
// being argued in prose.
// ---------------------------------------------------------------------------

/// A 32-byte-aligned source inside the shared scratch window: `data_base +
/// 0x500`. The **256-bit** `A` forms load from here.
const ALIGNED_SRC: i32 = X87_SRC_A;
/// A 32-byte-aligned destination: `data_base + 0x540`. The 256-bit `A` forms
/// store here, and the mask-move stores write here.
const ALIGNED_DST: i32 = X87_DST;
/// `data_base + 0x510`: **16-byte aligned and deliberately not 32-byte
/// aligned**, and where the VEX.**128** `A` loads point.
///
/// The narrowest address a 128-bit `VMOVAPS` is allowed to name, which is what
/// makes it worth having. Every other aligned slot in this directory is
/// 32-byte aligned by accident of where the x87 operand offsets landed, so an
/// engine that required 32 bytes at *both* widths — the plausible wrong edit,
/// since one constant serves both — would run green through all of them. Here
/// it goes red.
const MIN_ALIGNED_SRC: i32 = ALIGNED_SRC + 16;
/// `data_base + 0x550`, likewise, for the VEX.128 `A` stores.
const MIN_ALIGNED_DST: i32 = ALIGNED_DST + 16;
/// Seven bytes past [`ALIGNED_SRC`], which is aligned to nothing. The `U` forms
/// load from here, so that "unaligned is allowed" is a property the case
/// actually exercises rather than one it happens not to contradict.
const UNALIGNED_SRC: i32 = ALIGNED_SRC + 7;
/// Seven bytes past [`ALIGNED_DST`], likewise, for the `U` stores.
const UNALIGNED_DST: i32 = ALIGNED_DST + 7;

/// Where a gather's base register is pinned: the **low end of the shared
/// scratch window**, `data_base + STACK_LO`.
///
/// Derived from the oracle's own two constants rather than written as a number,
/// so that moving the window moves this with it instead of silently aiming
/// every gather at bytes nobody compares.
const GATHER_BASE: i32 = STACK_LO as i32 - STACK_OFF as i32;

/// The displacement every gather row carries. Non-zero on purpose: the
/// displacement is added *after* the scaled index, and a roster of zero
/// displacements never asks whether it was added at all.
const GATHER_DISP: i32 = 0x40;

/// The bits of a drawn index element an **enabled** element keeps.
///
/// 0..=255, which at the largest scale in the roster (8) spans 2 KiB — so every
/// enabled address lands between `data_base + 0x440` and `data_base + 0xC40`,
/// inside the window both engines are handed and well clear of both its ends.
const GATHER_IN_RANGE: u64 = 0xFF;

/// The index a **disabled** element is given, for a gather whose scale is
/// `scale`: enough to carry its address out of the page remu64 maps and into
/// the oracle's second page, which the host has committed and nothing compares.
///
/// It is a function of the scale because the scale is what turns an index into
/// a distance, and a single constant would land inside the mapped page for the
/// small scales and past the end of the allocation for the large ones. See the
/// module header, property 2, for what this buys.
fn gather_out_of_range(scale: u64) -> u64 {
    STACK_HI as u64 / scale
}

/// A legal MXCSR image that is **not** the one the harness installs: the
/// architectural default `0x1F80` with four sticky exception flags set.
///
/// Three constraints decide it, and all three matter. Every bit is inside
/// `MXCSR_MASK` (`0xFFFF` on this host, measured by `tests/mxcsr_mask_test.rs`),
/// so `LDMXCSR` cannot `#GP`. All six exception *masks* stay set, so nothing
/// downstream can raise `#XM`. And the rounding-control, flush-to-zero and
/// denormals-are-zero fields — the `MXCSR_MODE` bits `compare` requires to come
/// back unchanged — are all left at the default, so loading this image is
/// visible in the stored word without tripping the harness's own mode check.
const MXCSR_IMAGE: i32 = 0x1FB5;

// ---------------------------------------------------------------------------
// Host capability.
//
// The oracle runs the instruction on the host: without the feature the JITted
// stub takes #UD and the test process goes with it, so this gate is not an
// optimisation. AVX comes from `avx.rs`; AVX2 is a second bit and a second
// name, because a host can have AVX and not AVX2 and would otherwise be
// reported as missing something it has. Same shape as `bmi_forms.rs`'s two.
// ---------------------------------------------------------------------------

/// How many tests skipped for lack of AVX2 — in this file, and in
/// `vex_shift_count.rs`, whose ymm half gates on the same [`host_has_avx2`].
/// A skip that leaves no trace is a run that verified nothing and said so
/// nowhere.
static AVX2_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether this host can execute the AVX2 half of this file — every gather,
/// `VPMASKMOVD`/`VPMASKMOVQ`, and the 256-bit integer rows (`VPXOR ymm`,
/// `VPMOVMSKB ymm`).
pub(crate) fn host_has_avx2() -> bool {
    avx2_check(
        std::arch::is_x86_feature_detected!("avx2"),
        std::env::var("REMU64_REQUIRE_AVX2").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_has_avx2`], taking its inputs as arguments so the
/// strict-mode panic path can be exercised on a host that *has* AVX2 — there is
/// otherwise no way to prove that path works. Mirrors `avx.rs`'s `avx_check`
/// and `bmi_forms.rs`'s `bmi_check`.
fn avx2_check(present: bool, strict: bool) -> bool {
    if present {
        return true;
    }
    AVX2_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_AVX2=1 but this host reports no AVX2 support: the \
             gather, VPMASKMOV and 256-bit integer comparisons in this test did \
             not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no AVX2, so those cases cannot run");
    false
}

#[cfg(test)]
mod avx2_check_tests {
    use super::*;

    /// The path a host without AVX2 would take with the opt-in set.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = AVX2_SKIPPED.load(Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| avx2_check(false, true));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            AVX2_SKIPPED.load(Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no AVX2, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!avx2_check(false, false));
    }

    /// The opt-in must never fire when the feature is actually present.
    #[test]
    fn strict_mode_is_silent_when_the_feature_is_there() {
        assert!(avx2_check(true, true));
    }
}

// ---------------------------------------------------------------------------
// The roster shape.
// ---------------------------------------------------------------------------

/// One roster entry: the case, and the encoding it claims to be.
///
/// The case carries its own bytes, so the claim below is checked against the
/// very bytes both engines are handed rather than against a second copy of them
/// that could drift.
struct Form {
    case: Case,
    code: Code,
    /// Which instruction of the blob the claim is about, counted from zero.
    /// `None` means the last one, which is every row but the `VLDMXCSR`
    /// sequence — whose subject is its middle instruction, since the store that
    /// follows is what makes the load observable at all.
    subject: Option<usize>,
}

fn form(case: Case, code: Code) -> Form {
    Form {
        case,
        code,
        subject: None,
    }
}

/// A row whose subject is not the blob's last instruction. See [`Form::subject`].
fn form_at(case: Case, code: Code, subject: usize) -> Form {
    Form {
        case,
        code,
        subject: Some(subject),
    }
}

/// Run a batch that needs AVX only.
fn run(forms: Vec<Form>) {
    if !host_has_avx() {
        return;
    }
    run_forms(forms);
}

/// Run a batch that needs AVX2 as well.
fn run_avx2(forms: Vec<Form>) {
    if !host_has_avx() || !host_has_avx2() {
        return;
    }
    run_forms(forms);
}

fn run_forms(forms: Vec<Form>) {
    let mut h = Harness::new();
    h.run_all(forms.into_iter().map(|f| f.case).collect());
    h.finish();
}

// ---------------------------------------------------------------------------
// 1. The plain VEX moves, in their memory forms.
// ---------------------------------------------------------------------------

/// The memory load and store forms of the six plain VEX moves.
///
/// `avx.rs` covers the register-to-register direction of most of these; what is
/// left in the gap list, and what is here, is **which ModRM field holds the
/// destination** — `0F 28` against `0F 29`, `0F 6F` against `0F 7F`, `0F 10`
/// against `0F 11` — plus the four `xmm` load forms nothing had run.
///
/// Every row is `.wide()`, and for the 128-bit rows that is the point rather
/// than decoration: a VEX.128 load must zero bits 255:128 of its destination,
/// and with the upper halves entering as zero an implementation that zeroes and
/// one that leaves them alone produce the same state.
///
/// The stores are `Case::new` rather than `Case::packed`: the packed coverage
/// checks read XMM0, a store never writes it, and declaring them would assert
/// something about a register the instruction leaves alone. What checks a store
/// is the byte-for-byte scratch-page comparison every case already gets, against
/// a page refilled with fresh noise each iteration — which catches a store of
/// the wrong width, to the wrong address, or of the wrong half.
#[test]
fn plain_vex_moves_in_their_memory_forms() {
    run(plain_move_forms());
}

fn plain_move_forms() -> Vec<Form> {
    vec![
        // --- The aligned forms, at the narrowest address each width is
        // allowed to name: 16-byte-aligned-and-no-more for the 128-bit rows,
        // 32 for the 256-bit ones. `faults.rs` owns the refusing half of the
        // rule; these rows are the half that says the refusal is not
        // over-eager. See the module header.
        form(
            Case::packed(
                "vmovaps xmm,m128 16-byte aligned",
                32,
                asm(|a| a.vmovaps(xmm0, xmmword_ptr(rsp + MIN_ALIGNED_SRC))),
            )
            .wide(),
            Code::VEX_Vmovaps_xmm_xmmm128,
        ),
        form(
            Case::new(
                "vmovaps m128,xmm 16-byte aligned",
                asm(|a| a.vmovaps(xmmword_ptr(rsp + MIN_ALIGNED_DST), xmm0)),
            )
            .wide(),
            Code::VEX_Vmovaps_xmmm128_xmm,
        ),
        form(
            Case::new(
                "vmovaps m256,ymm aligned",
                asm(|a| a.vmovaps(ymmword_ptr(rsp + ALIGNED_DST), ymm0)),
            )
            .wide(),
            Code::VEX_Vmovaps_ymmm256_ymm,
        ),
        form(
            Case::new(
                "vmovapd m128,xmm 16-byte aligned",
                asm(|a| a.vmovapd(xmmword_ptr(rsp + MIN_ALIGNED_DST), xmm0)),
            )
            .wide(),
            Code::VEX_Vmovapd_xmmm128_xmm,
        ),
        form(
            Case::new(
                "vmovapd m256,ymm aligned",
                asm(|a| a.vmovapd(ymmword_ptr(rsp + ALIGNED_DST), ymm0)),
            )
            .wide(),
            Code::VEX_Vmovapd_ymmm256_ymm,
        ),
        form(
            Case::packed(
                "vmovdqa xmm,m128 16-byte aligned",
                32,
                asm(|a| a.vmovdqa(xmm0, xmmword_ptr(rsp + MIN_ALIGNED_SRC))),
            )
            .wide(),
            Code::VEX_Vmovdqa_xmm_xmmm128,
        ),
        form(
            Case::new(
                "vmovdqa m128,xmm 16-byte aligned",
                asm(|a| a.vmovdqa(xmmword_ptr(rsp + MIN_ALIGNED_DST), xmm0)),
            )
            .wide(),
            Code::VEX_Vmovdqa_xmmm128_xmm,
        ),
        form(
            Case::new(
                "vmovdqa m256,ymm aligned",
                asm(|a| a.vmovdqa(ymmword_ptr(rsp + ALIGNED_DST), ymm0)),
            )
            .wide(),
            Code::VEX_Vmovdqa_ymmm256_ymm,
        ),
        // --- The unaligned forms, at an address aligned to nothing.
        form(
            Case::packed(
                "vmovups xmm,m128 unaligned",
                32,
                asm(|a| a.vmovups(xmm0, xmmword_ptr(rsp + UNALIGNED_SRC))),
            )
            .wide(),
            Code::VEX_Vmovups_xmm_xmmm128,
        ),
        form(
            Case::new(
                "vmovups m128,xmm unaligned",
                asm(|a| a.vmovups(xmmword_ptr(rsp + UNALIGNED_DST), xmm0)),
            )
            .wide(),
            Code::VEX_Vmovups_xmmm128_xmm,
        ),
        form(
            Case::new(
                "vmovups m256,ymm unaligned",
                asm(|a| a.vmovups(ymmword_ptr(rsp + UNALIGNED_DST), ymm0)),
            )
            .wide(),
            Code::VEX_Vmovups_ymmm256_ymm,
        ),
        form(
            Case::new(
                "vmovupd m128,xmm unaligned",
                asm(|a| a.vmovupd(xmmword_ptr(rsp + UNALIGNED_DST), xmm0)),
            )
            .wide(),
            Code::VEX_Vmovupd_xmmm128_xmm,
        ),
        form(
            Case::new(
                "vmovupd m256,ymm unaligned",
                asm(|a| a.vmovupd(ymmword_ptr(rsp + UNALIGNED_DST), ymm0)),
            )
            .wide(),
            Code::VEX_Vmovupd_ymmm256_ymm,
        ),
        form(
            Case::packed(
                "vmovdqu xmm,m128 unaligned",
                32,
                asm(|a| a.vmovdqu(xmm0, xmmword_ptr(rsp + UNALIGNED_SRC))),
            )
            .wide(),
            Code::VEX_Vmovdqu_xmm_xmmm128,
        ),
        form(
            Case::new(
                "vmovdqu m128,xmm unaligned",
                asm(|a| a.vmovdqu(xmmword_ptr(rsp + UNALIGNED_DST), xmm0)),
            )
            .wide(),
            Code::VEX_Vmovdqu_xmmm128_xmm,
        ),
        form(
            Case::new(
                "vmovdqu m256,ymm unaligned",
                asm(|a| a.vmovdqu(ymmword_ptr(rsp + UNALIGNED_DST), ymm0)),
            )
            .wide(),
            Code::VEX_Vmovdqu_ymmm256_ymm,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 2. The 0F11 scalar merges.
// ---------------------------------------------------------------------------

/// `VMOVSS`/`VMOVSD` in the `0F 11` direction, register to register.
///
/// The `0F 10` twin is covered by `avx.rs`, and the two compute the identical
/// merge — lane 0 from the second source, the rest of the low 128 bits from the
/// first, bits 255:128 zeroed. What separates them is **which ModRM field holds
/// the destination**: `0F 10` takes it from `reg`, `0F 11` from `rm`. An
/// implementation that read the wrong field writes the wrong register, which
/// the all-sixteen-registers comparison decides on the first draw.
///
/// `code_asm` will not emit these — `vmovss_3` assembles the `0F 10` form, which
/// is a different `Code` and an already-covered row — so they are built through
/// `Instruction::with3` with the encoding named explicitly, and
/// [`the_vector_roster_covers_the_encodings_it_claims`] decodes the result back.
#[test]
fn the_0f11_scalar_merges_take_their_destination_from_modrm_rm() {
    run(scalar_merge_forms());
}

fn scalar_merge_forms() -> Vec<Form> {
    vec![
        form(
            Case::float(
                "vmovss xmm,xmm,xmm 0F11",
                32,
                asm(|a| {
                    a.add_instruction(
                        Instruction::with3(
                            Code::VEX_Vmovss_xmm_xmm_xmm_0F11,
                            Register::XMM0,
                            Register::XMM2,
                            Register::XMM1,
                        )
                        .expect("VEX_Vmovss_xmm_xmm_xmm_0F11 over three XMM registers"),
                    )
                }),
            )
            .wide(),
            Code::VEX_Vmovss_xmm_xmm_xmm_0F11,
        ),
        form(
            Case::float(
                "vmovsd xmm,xmm,xmm 0F11",
                64,
                asm(|a| {
                    a.add_instruction(
                        Instruction::with3(
                            Code::VEX_Vmovsd_xmm_xmm_xmm_0F11,
                            Register::XMM0,
                            Register::XMM2,
                            Register::XMM1,
                        )
                        .expect("VEX_Vmovsd_xmm_xmm_xmm_0F11 over three XMM registers"),
                    )
                }),
            )
            .wide(),
            Code::VEX_Vmovsd_xmm_xmm_xmm_0F11,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 3. VPXOR and the memory broadcasts.
// ---------------------------------------------------------------------------

/// `VPXOR` at both widths, and the three `VBROADCAST` forms whose source is
/// **memory** rather than a register.
///
/// The broadcasts declare [`LaneShape::Uniform`]: every lane of the result is
/// architecturally the same value, so the standing "some draw's lanes must have
/// differed" check would be wrong here and the declaration is checked in both
/// directions — a broadcast whose lanes *did* differ means the declared reason
/// is false.
///
/// `avx.rs` covers the register-source broadcasts, which are a different
/// encoding and a different CPUID feature (the `xmm` source forms are AVX2, the
/// memory ones AVX). What these add is the memory operand decode.
#[test]
fn vpxor_and_the_memory_broadcasts() {
    run_avx2(logic_and_broadcast_forms());
}

fn logic_and_broadcast_forms() -> Vec<Form> {
    vec![
        form(
            Case::packed("vpxor xmm,xmm,xmm", 32, asm(|a| a.vpxor(xmm0, xmm1, xmm2))).wide(),
            Code::VEX_Vpxor_xmm_xmm_xmmm128,
        ),
        form(
            Case::packed("vpxor ymm,ymm,ymm", 32, asm(|a| a.vpxor(ymm0, ymm1, ymm2))).wide(),
            Code::VEX_Vpxor_ymm_ymm_ymmm256,
        ),
        form(
            Case::packed(
                "vbroadcastss xmm,m32",
                32,
                asm(|a| a.vbroadcastss(xmm0, dword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .shaped(LaneShape::Uniform),
            Code::VEX_Vbroadcastss_xmm_m32,
        ),
        form(
            Case::packed(
                "vbroadcastss ymm,m32",
                32,
                asm(|a| a.vbroadcastss(ymm0, dword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .shaped(LaneShape::Uniform),
            Code::VEX_Vbroadcastss_ymm_m32,
        ),
        form(
            Case::packed(
                "vbroadcastsd ymm,m64",
                64,
                asm(|a| a.vbroadcastsd(ymm0, qword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .shaped(LaneShape::Uniform),
            Code::VEX_Vbroadcastsd_ymm_m64,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 4. The dot products.
// ---------------------------------------------------------------------------

/// `VDPPS` and `VDPPD`, whose `imm8` is two independent four-bit fields: the
/// high nibble selects which element products enter the sum, the low nibble
/// which destination elements receive it — the rest are set to zero.
///
/// The immediates are chosen so that neither field is all-ones or all-zeros, so
/// an implementation that ignored either half is separated from one that did
/// not: `0x5D` for `VDPPS` sums the products of elements 0 and 2 and writes the
/// result to destination elements 0, 2 and 3, leaving element 1 zero; `0x31` for
/// `VDPPD` sums both products and writes only element 0.
#[test]
fn the_dot_products_read_two_nibbles_of_their_immediate() {
    run(dot_product_forms());
}

fn dot_product_forms() -> Vec<Form> {
    vec![
        form(
            Case::float(
                "vdppd xmm imm 0x31",
                64,
                asm(|a| a.vdppd(xmm0, xmm1, xmm2, 0x31u32)),
            )
            // **Deliberately unbounded**, unlike its `VDPPS` neighbours.
            // `DPPD`'s tree is one multiply pair and one add, each an ordinary
            // IEEE operation whose NaN rule x86 fixes — and this silicon agrees
            // with the SDM about it, measured. So there is nothing here to
            // exempt, and constraining it hid a live bug: `dot_product` used
            // raw `*` and `+`, returning source 2's NaN where the hardware
            // returns source 1's. Found by the review of the commit that added
            // this row, with the constraint removed; green at 100k without it
            // once `dot_product` went through `sse_binary`.
            .wide(),
            Code::VEX_Vdppd_xmm_xmm_xmmm128_imm8,
        ),
        form(
            Case::float(
                "vdpps xmm imm 0x7D",
                32,
                asm(|a| a.vdpps(xmm0, xmm1, xmm2, 0x7Du32)),
            )
            .wide()
            .bounded_float_lanes(),
            Code::VEX_Vdpps_xmm_xmm_xmmm128_imm8,
        ),
        form(
            Case::float(
                "vdpps ymm imm 0x5D",
                32,
                asm(|a| a.vdpps(ymm0, ymm1, ymm2, 0x5Du32)),
            )
            .wide()
            .bounded_float_lanes(),
            Code::VEX_Vdpps_ymm_ymm_ymmm256_imm8,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 5. The mask-extraction forms with a 64-bit destination.
// ---------------------------------------------------------------------------

/// `VPMOVMSKB`, `VMOVMSKPS` and `VMOVMSKPD` into a **64-bit** register.
///
/// One bit per element, taken from that element's sign bit — bit 7 of each byte
/// for `VPMOVMSKB`, bit 31 or 63 for the two float forms — written to the low
/// end of the destination with **every bit above the element count zeroed**.
/// That zeroing is the property, and it is what the `r64` forms add over the
/// `r32` ones `avx.rs` already covers: a 32-bit write zero-extends by itself, so
/// an implementation that merged the mask into the low half by hand passes every
/// `r32` case and fails here.
///
/// The destination is RAX, which `gen_state` draws at random into every input
/// state, so it arrives holding something on essentially every draw and the
/// whole-64-bit GPR comparison decides the upper bits. The three lane widths
/// give three different answers — 16 or 32 bits for the byte form, 4 or 8 for
/// the single, 2 or 4 for the double — so a handler that took the lane count
/// from the mnemonic rather than from the source register's width is separated
/// as well.
#[test]
fn the_sign_mask_forms_zero_the_rest_of_a_64_bit_destination() {
    run_avx2(mask_extraction_forms());
}

fn mask_extraction_forms() -> Vec<Form> {
    vec![
        form(
            Case::float_to_gpr("vmovmskps r64,xmm", 32, asm(|a| a.vmovmskps(rax, xmm1))).wide(),
            Code::VEX_Vmovmskps_r64_xmm,
        ),
        form(
            Case::float_to_gpr("vmovmskps r64,ymm", 32, asm(|a| a.vmovmskps(rax, ymm1))).wide(),
            Code::VEX_Vmovmskps_r64_ymm,
        ),
        form(
            Case::float_to_gpr("vmovmskpd r64,xmm", 64, asm(|a| a.vmovmskpd(rax, xmm1))).wide(),
            Code::VEX_Vmovmskpd_r64_xmm,
        ),
        form(
            Case::float_to_gpr("vmovmskpd r64,ymm", 64, asm(|a| a.vmovmskpd(rax, ymm1))).wide(),
            Code::VEX_Vmovmskpd_r64_ymm,
        ),
        form(
            Case::float_to_gpr("vpmovmskb r64,xmm", 8, asm(|a| a.vpmovmskb(rax, xmm1)))
                .integer_sources()
                .wide(),
            Code::VEX_Vpmovmskb_r64_xmm,
        ),
        form(
            Case::float_to_gpr("vpmovmskb r64,ymm", 8, asm(|a| a.vpmovmskb(rax, ymm1)))
                .integer_sources()
                .wide(),
            Code::VEX_Vpmovmskb_r64_ymm,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 6. The two REX.W extract forms.
// ---------------------------------------------------------------------------

/// `VEXTRACTPS` with a 64-bit register destination and `VPEXTRW` with REX.W and
/// a memory destination.
///
/// Both are rows `avx.rs` explicitly could not reach. `VEXTRACTPS r64` is the
/// same zero-extension property as the sign masks above, one instruction along:
/// the dword the `imm8` selects goes into the low half and the rest of the
/// register must come back zero.
///
/// `VPEXTRW r64m16` is the row `avx.rs`'s header names as a gap in the roster
/// rather than in the semantics — `code_asm` assembles `vpextrw(word_ptr(..),
/// ..)` as the `r32m16` encoding, so this one is built through
/// `Instruction::with3` with the encoding named. It writes **two** bytes and no
/// more, which the byte-for-byte page comparison decides against a page refilled
/// with fresh noise each draw.
#[test]
fn the_rexw_extract_forms() {
    run(rexw_extract_forms());
}

fn rexw_extract_forms() -> Vec<Form> {
    vec![
        form(
            Case::float_to_gpr(
                "vextractps r64 idx 1",
                32,
                asm(|a| a.vextractps(rax, xmm1, 1u32)),
            )
            .wide(),
            Code::VEX_Vextractps_r64m32_xmm_imm8,
        ),
        form(
            Case::float_to_memory(
                "vpextrw m16 rexw idx 3",
                16,
                asm(|a| {
                    a.add_instruction(
                        Instruction::with3(
                            Code::VEX_Vpextrw_r64m16_xmm_imm8,
                            MemoryOperand::with_base_displ(Register::RSP, ALIGNED_DST as i64),
                            Register::XMM1,
                            3u32,
                        )
                        .expect("VEX_Vpextrw_r64m16_xmm_imm8 into [rsp+disp]"),
                    )
                }),
            )
            .integer_sources()
            .wide(),
            Code::VEX_Vpextrw_r64m16_xmm_imm8,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 7. MXCSR.
// ---------------------------------------------------------------------------

/// `VSTMXCSR` alone, and `VLDMXCSR` through the sequence that makes it visible.
///
/// `VSTMXCSR` is a case's whole blob: the harness installs `input.mxcsr` into
/// both engines before every draw, so the four bytes it writes are pinned, and
/// the page comparison decides both the value and that it wrote four bytes and
/// not eight.
///
/// `VLDMXCSR` cannot be. See the module header: a solo one would load MXCSR from
/// RNG noise, and a reserved bit set there is `#GP` on the host and a dead test
/// process; and remu64's MXCSR is not part of the compared state, so a load
/// nothing observes would compare nothing anyway. So the row is a sequence —
/// write [`MXCSR_IMAGE`], load it, store it — and the store is what puts the
/// loaded value into the page comparison.
#[test]
fn the_mxcsr_transfers() {
    run(mxcsr_forms());
}

fn mxcsr_forms() -> Vec<Form> {
    vec![
        form(
            Case::new(
                "vstmxcsr m32",
                asm(|a| a.vstmxcsr(dword_ptr(rsp + ALIGNED_DST))),
            ),
            Code::VEX_Vstmxcsr_m32,
        ),
        form_at(
            Case::new(
                "vldmxcsr m32 then store",
                asm(|a| {
                    a.mov(dword_ptr(rsp + ALIGNED_SRC), MXCSR_IMAGE)?;
                    a.vldmxcsr(dword_ptr(rsp + ALIGNED_SRC))?;
                    a.vstmxcsr(dword_ptr(rsp + ALIGNED_DST))
                }),
            ),
            Code::VEX_Vldmxcsr_m32,
            1,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 8. The mask-moves.
// ---------------------------------------------------------------------------

/// The mask register every masked row in this file uses. Neither the
/// destination (XMM0) nor, for a gather, the index (XMM1) — the architecture
/// makes an overlap `#UD` on a gather, so no case here may rely on one.
const MASK_REG: usize = 2;

/// A [`MaskPlan`] for a mask-move: a mask and no vector index.
fn mask_only(elem_bits: u32, elems: usize) -> MaskPlan {
    MaskPlan {
        mask_reg: MASK_REG,
        elem_bits,
        elems,
        vsib: None,
    }
}

/// `VMASKMOVPS`/`VMASKMOVPD` and `VPMASKMOVD`/`VPMASKMOVQ`, load and store, at
/// both widths.
///
/// The load direction sets a masked-off destination element to **zero**; the
/// store direction leaves a masked-off memory element **untouched**. Those are
/// different rules and the second is the trap: a store that writes zeros to the
/// masked-off lanes looks perfect in every register and wrong only in the page,
/// and the page comparison catches it only because the page is refilled with
/// fresh RNG bytes on every draw. Neither engine's mask register may move, which
/// the same all-sixteen-registers comparison pins — and which is where the
/// gathers below differ.
///
/// Every row declares a [`MaskPlan`], so [`crate::MaskTally`] requires the draws
/// to have reached a fully enabled mask, a fully disabled one and a mixture. The
/// fully disabled draw is the one where a store must write nothing at all.
#[test]
fn the_mask_moves_read_the_mask_and_do_not_consume_it() {
    run_avx2(mask_move_forms());
}

fn mask_move_forms() -> Vec<Form> {
    vec![
        // --- VMASKMOVPS / VMASKMOVPD: loads.
        form(
            Case::packed(
                "vmaskmovps xmm,xmm,m128",
                32,
                asm(|a| a.vmaskmovps(xmm0, xmm2, xmmword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .masked(mask_only(32, 4)),
            Code::VEX_Vmaskmovps_xmm_xmm_m128,
        ),
        form(
            Case::packed(
                "vmaskmovps ymm,ymm,m256",
                32,
                asm(|a| a.vmaskmovps(ymm0, ymm2, ymmword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .masked(mask_only(32, 8)),
            Code::VEX_Vmaskmovps_ymm_ymm_m256,
        ),
        form(
            Case::packed(
                "vmaskmovpd xmm,xmm,m128",
                64,
                asm(|a| a.vmaskmovpd(xmm0, xmm2, xmmword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .masked(mask_only(64, 2)),
            Code::VEX_Vmaskmovpd_xmm_xmm_m128,
        ),
        form(
            Case::packed(
                "vmaskmovpd ymm,ymm,m256",
                64,
                asm(|a| a.vmaskmovpd(ymm0, ymm2, ymmword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .masked(mask_only(64, 4)),
            Code::VEX_Vmaskmovpd_ymm_ymm_m256,
        ),
        // --- VMASKMOVPS / VMASKMOVPD: stores.
        form(
            Case::new(
                "vmaskmovps m128,xmm,xmm",
                asm(|a| a.vmaskmovps(xmmword_ptr(rsp + ALIGNED_DST), xmm2, xmm0)),
            )
            .wide()
            .masked(mask_only(32, 4)),
            Code::VEX_Vmaskmovps_m128_xmm_xmm,
        ),
        form(
            Case::new(
                "vmaskmovps m256,ymm,ymm",
                asm(|a| a.vmaskmovps(ymmword_ptr(rsp + ALIGNED_DST), ymm2, ymm0)),
            )
            .wide()
            .masked(mask_only(32, 8)),
            Code::VEX_Vmaskmovps_m256_ymm_ymm,
        ),
        form(
            Case::new(
                "vmaskmovpd m128,xmm,xmm",
                asm(|a| a.vmaskmovpd(xmmword_ptr(rsp + ALIGNED_DST), xmm2, xmm0)),
            )
            .wide()
            .masked(mask_only(64, 2)),
            Code::VEX_Vmaskmovpd_m128_xmm_xmm,
        ),
        form(
            Case::new(
                "vmaskmovpd m256,ymm,ymm",
                asm(|a| a.vmaskmovpd(ymmword_ptr(rsp + ALIGNED_DST), ymm2, ymm0)),
            )
            .wide()
            .masked(mask_only(64, 4)),
            Code::VEX_Vmaskmovpd_m256_ymm_ymm,
        ),
        // --- VPMASKMOVD / VPMASKMOVQ: loads.
        form(
            Case::packed(
                "vpmaskmovd xmm,xmm,m128",
                32,
                asm(|a| a.vpmaskmovd(xmm0, xmm2, xmmword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .masked(mask_only(32, 4)),
            Code::VEX_Vpmaskmovd_xmm_xmm_m128,
        ),
        form(
            Case::packed(
                "vpmaskmovd ymm,ymm,m256",
                32,
                asm(|a| a.vpmaskmovd(ymm0, ymm2, ymmword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .masked(mask_only(32, 8)),
            Code::VEX_Vpmaskmovd_ymm_ymm_m256,
        ),
        form(
            Case::packed(
                "vpmaskmovq xmm,xmm,m128",
                64,
                asm(|a| a.vpmaskmovq(xmm0, xmm2, xmmword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .masked(mask_only(64, 2)),
            Code::VEX_Vpmaskmovq_xmm_xmm_m128,
        ),
        form(
            Case::packed(
                "vpmaskmovq ymm,ymm,m256",
                64,
                asm(|a| a.vpmaskmovq(ymm0, ymm2, ymmword_ptr(rsp + ALIGNED_SRC))),
            )
            .wide()
            .masked(mask_only(64, 4)),
            Code::VEX_Vpmaskmovq_ymm_ymm_m256,
        ),
        // --- VPMASKMOVD / VPMASKMOVQ: stores.
        form(
            Case::new(
                "vpmaskmovd m128,xmm,xmm",
                asm(|a| a.vpmaskmovd(xmmword_ptr(rsp + ALIGNED_DST), xmm2, xmm0)),
            )
            .wide()
            .masked(mask_only(32, 4)),
            Code::VEX_Vpmaskmovd_m128_xmm_xmm,
        ),
        form(
            Case::new(
                "vpmaskmovd m256,ymm,ymm",
                asm(|a| a.vpmaskmovd(ymmword_ptr(rsp + ALIGNED_DST), ymm2, ymm0)),
            )
            .wide()
            .masked(mask_only(32, 8)),
            Code::VEX_Vpmaskmovd_m256_ymm_ymm,
        ),
        form(
            Case::new(
                "vpmaskmovq m128,xmm,xmm",
                asm(|a| a.vpmaskmovq(xmmword_ptr(rsp + ALIGNED_DST), xmm2, xmm0)),
            )
            .wide()
            .masked(mask_only(64, 2)),
            Code::VEX_Vpmaskmovq_m128_xmm_xmm,
        ),
        form(
            Case::new(
                "vpmaskmovq m256,ymm,ymm",
                asm(|a| a.vpmaskmovq(ymmword_ptr(rsp + ALIGNED_DST), ymm2, ymm0)),
            )
            .wide()
            .masked(mask_only(64, 4)),
            Code::VEX_Vpmaskmovq_m256_ymm_ymm,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 9. The gathers.
// ---------------------------------------------------------------------------

/// The base register every gather addresses through. RBX, pinned by
/// [`Case::pointing`] to [`GATHER_BASE`] on every draw.
const GATHER_BASE_REG: usize = 3;

/// The register holding a gather's vector index.
const INDEX_REG: usize = 1;

/// A [`MaskPlan`] for a gather: a mask, and the vector index its elements
/// decide the addresses of.
fn gather_plan(elem_bits: u32, elems: usize, idx_bits: u32, scale: u64) -> MaskPlan {
    MaskPlan {
        mask_reg: MASK_REG,
        elem_bits,
        elems,
        vsib: Some(Vsib {
            index_reg: INDEX_REG,
            idx_bits,
            in_range: GATHER_IN_RANGE,
            out_of_range: gather_out_of_range(scale),
        }),
    }
}

/// Wrap a gather case in the two things every one of them needs: a base
/// register pinned inside the shared window, and the [`MaskPlan`] that shapes
/// its mask and its index.
fn gather(
    name: &'static str,
    elem_bits: u32,
    bytes: Vec<u8>,
    elems: usize,
    idx_bits: u32,
    scale: u64,
    code: Code,
) -> Form {
    form(
        Case::packed(name, elem_bits, bytes)
            .wide()
            .pointing(GATHER_BASE_REG, GATHER_BASE)
            .masked(gather_plan(elem_bits, elems, idx_bits, scale)),
        code,
    )
}

/// All sixteen VEX gathers.
///
/// Read the roster as a table: each row's name carries its index width, its
/// data width, its vector length and its scale, and its arguments carry the
/// element count that pairing implies. The four scales all appear, so a handler
/// that ignored the scale field is separated by fifteen of the sixteen rows;
/// every row carries [`GATHER_DISP`], so one that ignored the displacement is
/// separated by all sixteen.
///
/// What each row pins beyond its own arithmetic, from the module header: the
/// mask register comes back **zero** (property 1, compared for every row);
/// a masked-off element is **not read** even though its address is in a page
/// remu64 does not map (property 2, reached on every draw that disables an
/// element); and the index and data widths are read independently (property 3,
/// which is the whole reason there are sixteen rows and not four).
#[test]
fn the_gathers_consume_their_mask_and_skip_what_it_disables() {
    run_avx2(gather_forms());
}

fn gather_forms() -> Vec<Form> {
    vec![
        // --- VPGATHERDD: 32-bit indices, 32-bit data.
        gather(
            "vpgatherdd xmm,vm32x,xmm scale 4",
            32,
            asm(|a| a.vpgatherdd_3(xmm0, dword_ptr(rbx + xmm1 * 4 + GATHER_DISP), xmm2)),
            4,
            32,
            4,
            Code::VEX_Vpgatherdd_xmm_vm32x_xmm,
        ),
        gather(
            "vpgatherdd ymm,vm32y,ymm scale 8",
            32,
            asm(|a| a.vpgatherdd_3(ymm0, dword_ptr(rbx + ymm1 * 8 + GATHER_DISP), ymm2)),
            8,
            32,
            8,
            Code::VEX_Vpgatherdd_ymm_vm32y_ymm,
        ),
        // --- VPGATHERDQ: 32-bit indices, 64-bit data. The index vector is an
        // XMM in *both* forms, which is what makes the 256-bit row gather four
        // qwords out of four dwords of index.
        gather(
            "vpgatherdq xmm,vm32x,xmm scale 8",
            64,
            asm(|a| a.vpgatherdq_3(xmm0, qword_ptr(rbx + xmm1 * 8 + GATHER_DISP), xmm2)),
            2,
            32,
            8,
            Code::VEX_Vpgatherdq_xmm_vm32x_xmm,
        ),
        gather(
            "vpgatherdq ymm,vm32x,ymm scale 4",
            64,
            asm(|a| a.vpgatherdq_3(ymm0, qword_ptr(rbx + xmm1 * 4 + GATHER_DISP), ymm2)),
            4,
            32,
            4,
            Code::VEX_Vpgatherdq_ymm_vm32x_ymm,
        ),
        // --- VPGATHERQD: 64-bit indices, 32-bit data. The destination is an
        // XMM in both forms; the vm64x row gathers two dwords and zeroes the
        // upper two, which is the mixed-width rule stated as a case.
        gather(
            "vpgatherqd xmm,vm64x,xmm scale 2",
            32,
            asm(|a| a.vpgatherqd_3(xmm0, dword_ptr(rbx + xmm1 * 2 + GATHER_DISP), xmm2)),
            2,
            64,
            2,
            Code::VEX_Vpgatherqd_xmm_vm64x_xmm,
        ),
        gather(
            "vpgatherqd xmm,vm64y,xmm scale 4",
            32,
            asm(|a| a.vpgatherqd_3(xmm0, dword_ptr(rbx + ymm1 * 4 + GATHER_DISP), xmm2)),
            4,
            64,
            4,
            Code::VEX_Vpgatherqd_xmm_vm64y_xmm,
        ),
        // --- VPGATHERQQ: 64-bit indices, 64-bit data.
        gather(
            "vpgatherqq xmm,vm64x,xmm scale 8",
            64,
            asm(|a| a.vpgatherqq_3(xmm0, qword_ptr(rbx + xmm1 * 8 + GATHER_DISP), xmm2)),
            2,
            64,
            8,
            Code::VEX_Vpgatherqq_xmm_vm64x_xmm,
        ),
        gather(
            "vpgatherqq ymm,vm64y,ymm scale 2",
            64,
            asm(|a| a.vpgatherqq_3(ymm0, qword_ptr(rbx + ymm1 * 2 + GATHER_DISP), ymm2)),
            4,
            64,
            2,
            Code::VEX_Vpgatherqq_ymm_vm64y_ymm,
        ),
        // --- VGATHERDPS: the float twin of VPGATHERDD, bit for bit.
        gather(
            "vgatherdps xmm,vm32x,xmm scale 4",
            32,
            asm(|a| a.vgatherdps_3(xmm0, dword_ptr(rbx + xmm1 * 4 + GATHER_DISP), xmm2)),
            4,
            32,
            4,
            Code::VEX_Vgatherdps_xmm_vm32x_xmm,
        ),
        gather(
            "vgatherdps ymm,vm32y,ymm scale 2",
            32,
            asm(|a| a.vgatherdps_3(ymm0, dword_ptr(rbx + ymm1 * 2 + GATHER_DISP), ymm2)),
            8,
            32,
            2,
            Code::VEX_Vgatherdps_ymm_vm32y_ymm,
        ),
        // --- VGATHERDPD.
        gather(
            "vgatherdpd xmm,vm32x,xmm scale 8",
            64,
            asm(|a| a.vgatherdpd_3(xmm0, qword_ptr(rbx + xmm1 * 8 + GATHER_DISP), xmm2)),
            2,
            32,
            8,
            Code::VEX_Vgatherdpd_xmm_vm32x_xmm,
        ),
        gather(
            "vgatherdpd ymm,vm32x,ymm scale 8",
            64,
            asm(|a| a.vgatherdpd_3(ymm0, qword_ptr(rbx + xmm1 * 8 + GATHER_DISP), ymm2)),
            4,
            32,
            8,
            Code::VEX_Vgatherdpd_ymm_vm32x_ymm,
        ),
        // --- VGATHERQPS. The scale-1 row: the SIB scale field's other value,
        // which no other row here encodes.
        gather(
            "vgatherqps xmm,vm64x,xmm scale 4",
            32,
            asm(|a| a.vgatherqps_3(xmm0, dword_ptr(rbx + xmm1 * 4 + GATHER_DISP), xmm2)),
            2,
            64,
            4,
            Code::VEX_Vgatherqps_xmm_vm64x_xmm,
        ),
        gather(
            "vgatherqps xmm,vm64y,xmm scale 1",
            32,
            asm(|a| a.vgatherqps_3(xmm0, dword_ptr(rbx + ymm1 * 1 + GATHER_DISP), xmm2)),
            4,
            64,
            1,
            Code::VEX_Vgatherqps_xmm_vm64y_xmm,
        ),
        // --- VGATHERQPD.
        gather(
            "vgatherqpd xmm,vm64x,xmm scale 2",
            64,
            asm(|a| a.vgatherqpd_3(xmm0, qword_ptr(rbx + xmm1 * 2 + GATHER_DISP), xmm2)),
            2,
            64,
            2,
            Code::VEX_Vgatherqpd_xmm_vm64x_xmm,
        ),
        gather(
            "vgatherqpd ymm,vm64y,ymm scale 4",
            64,
            asm(|a| a.vgatherqpd_3(ymm0, qword_ptr(rbx + ymm1 * 4 + GATHER_DISP), ymm2)),
            4,
            64,
            4,
            Code::VEX_Vgatherqpd_ymm_vm64y_ymm,
        ),
    ]
}

// ---------------------------------------------------------------------------
// The assertions that make the rest of this file mean anything.
// ---------------------------------------------------------------------------

/// Every case above assembles to the encoding it names, and the bytes decode
/// with nothing left over.
///
/// It matters more in this file than in most, three times over.
/// `a.vmovss_3(xmm0, xmm1, xmm2)` is the `0F 10` encoding, which is a
/// *different* `Code` from the `0F 11` gap row and one that is already covered,
/// so a roster that reached for it by accident would close nothing and nothing
/// but this test would say so. `a.vpgatherdd(dst, mem)` — the two-operand
/// spelling — is the **EVEX** encoding, an entirely different instruction from
/// one argument fewer. And `vpextrw(word_ptr(..), ..)` assembles the `r32m16`
/// form where the gap row is `r64m16`.
///
/// The claim is checked against the very bytes the case hands both engines, so
/// there is no second copy to drift. Every mismatch is collected rather than the
/// first one panicking: when this fails it usually fails for a whole group.
#[test]
fn the_vector_roster_covers_the_encodings_it_claims() {
    let mut wrong = Vec::new();
    for form in every_form() {
        let mut decoder = Decoder::with_ip(64, &form.case.insn, 0x1000, DecoderOptions::NONE);
        let mut decoded = Vec::new();
        let mut consumed = 0usize;
        while decoder.can_decode() {
            let inst = decoder.decode();
            consumed += inst.len();
            decoded.push(inst);
        }
        if consumed != form.case.insn.len() {
            wrong.push(format!(
                "  {}: {} bytes assembled but {consumed} decoded",
                form.case.name,
                form.case.insn.len(),
            ));
            continue;
        }
        let at = form.subject.unwrap_or(decoded.len().saturating_sub(1));
        match decoded.get(at) {
            Some(inst) if inst.code() == form.code => {}
            Some(inst) => wrong.push(format!(
                "  {}: claims {:?} at instruction {at} but that instruction is {:?}",
                form.case.name,
                form.code,
                inst.code()
            )),
            None => wrong.push(format!(
                "  {}: claims {:?} at instruction {at}, and the blob has only {}",
                form.case.name,
                form.code,
                decoded.len()
            )),
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{} vector case(s) do not assemble to the encoding they name:\n{}\n",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The 68 `CODE64` rows this batch is defined by, and no fewer.
///
/// The number is asserted rather than described: the batch is every `CODE64`
/// gap-list row whose `Code` begins `VEX_V`, and a roster that quietly lost one
/// would leave that row uncovered while every test here still passed. The
/// census's covered floor is the real ratchet, but it catches a loss as a number
/// nobody can attribute; this catches it by name.
///
/// 68 exactly, with no "already covered" additions: every row here was in the
/// gap list, and the `Code` variants `avx.rs` covers for the same mnemonics are
/// different encodings, which is the whole reason these were left over.
#[test]
fn the_roster_claims_sixty_eight_distinct_code64_encodings() {
    let claimed: BTreeSet<Code> = every_form().into_iter().map(|f| f.code).collect();
    assert_eq!(
        claimed.len(),
        68,
        "this file is the census's 68-row CODE64 vector-VEX gap batch; it now \
         claims {} distinct encodings",
        claimed.len()
    );
}

/// No two cases in this file share a name.
///
/// `seed_for` derives a case's entire RNG stream from its name, so two cases
/// with one name draw the *identical* input sequence: the second buys nothing,
/// and a divergence line cannot say which of the two produced it. Not
/// hypothetical and not rare — `avx.rs` carried `vmpsadbw ymm 0x38` under one
/// name in **four** separate tests, and `packed.rs` had `pminud` twice.
///
/// The cross-file half is by construction: every name here spells its operand
/// form, where `avx.rs`'s rows for the same mnemonics spell only the register
/// class. See the module header.
#[test]
fn no_two_cases_in_this_file_share_a_name() {
    let mut seen = BTreeSet::new();
    let mut repeated = Vec::new();
    for name in every_form().into_iter().map(|f| f.case.name) {
        if !seen.insert(name.clone()) {
            repeated.push(name);
        }
    }
    assert!(
        repeated.is_empty(),
        "these case names appear more than once, so they share an RNG stream: {repeated:?}"
    );
}

/// Every address a gather in this file can name lands where the file says it
/// does: an **enabled** element inside the shared scratch window both engines
/// compare, a **disabled** element inside the oracle's second page, which the
/// host has committed and remu64 never maps.
///
/// Arithmetic rather than prose, because getting it wrong in either direction
/// destroys the roster silently. An enabled address outside the window compares
/// bytes remu64 was never handed. A disabled address inside the window is an
/// address a wrong implementation could read *successfully*, which turns the
/// fault-safety trap into no trap at all. And a disabled address past the end of
/// the oracle's allocation is one the hardware itself would fault on if it ever
/// touched it, which would take the test process down instead of failing a case.
#[test]
fn every_gathered_address_lands_where_this_file_says_it_does() {
    // The non-index part of every gather address, as an offset into the data
    // page: the pinned base plus the displacement.
    let fixed = (STACK_OFF as i64 + GATHER_BASE as i64 + GATHER_DISP as i64) as u64;
    // The widest element any gather here reads.
    const WIDEST: u64 = 8;

    for scale in [1u64, 2, 4, 8] {
        let out = gather_out_of_range(scale);
        assert!(
            out > GATHER_IN_RANGE,
            "scale {scale}: OR-ing {out:#x} into a disabled element could be \
             undone by an in-range bit"
        );

        let enabled_lo = fixed;
        let enabled_hi = fixed + scale * GATHER_IN_RANGE + WIDEST;
        assert!(
            enabled_lo >= STACK_LO as u64 && enabled_hi <= STACK_HI as u64,
            "scale {scale}: an enabled element can address \
             [{enabled_lo:#x}, {enabled_hi:#x}), which leaves the compared \
             window [{STACK_LO:#x}, {STACK_HI:#x})"
        );

        let disabled_lo = fixed + scale * out;
        let disabled_hi = fixed + scale * (out | GATHER_IN_RANGE) + WIDEST;
        assert!(
            disabled_lo >= STACK_HI as u64 && disabled_hi <= DATA_SIZE as u64,
            "scale {scale}: a disabled element addresses \
             [{disabled_lo:#x}, {disabled_hi:#x}), which is not entirely inside \
             the second page [{STACK_HI:#x}, {DATA_SIZE:#x}) — the one window \
             the host has committed and remu64 has not mapped"
        );
    }
}

/// Each of the three slots is aligned exactly as much as the rows that address
/// it need, and no more.
///
/// `faults.rs` owns the refusing half of the alignment rule; this file's rows
/// are the addresses each form must **accept**, and this is where that split is
/// asserted rather than eyeballed. Three claims, and the middle one is the one
/// that did not exist before the rule was implemented:
///
/// * `ALIGNED_*` is 32-byte aligned, so a 256-bit `A` form may name it;
/// * `MIN_ALIGNED_*` is 16-byte aligned and **not** 32-byte aligned, so a
///   128-bit `A` form may name it and an engine that demanded 32 bytes at both
///   widths could not;
/// * `UNALIGNED_*` is aligned to nothing, so a `U` form run there is actually
///   run unaligned and an engine that checked the whole family could not.
///
/// The offsets are checked within the page, which decides the answer: the data
/// page comes from `VirtualAlloc` at an allocation-granularity boundary, so its
/// base is 64 KiB aligned and the alignment of `data_base + offset` is the
/// alignment of `offset`.
#[test]
fn the_aligned_forms_are_aligned_and_the_unaligned_ones_are_not() {
    for (what, offset) in [("ALIGNED_SRC", ALIGNED_SRC), ("ALIGNED_DST", ALIGNED_DST)] {
        let at = (STACK_OFF as i64 + offset as i64) as u64;
        assert_eq!(
            at % 32,
            0,
            "{what} is at {at:#x} in the data page, which a 256-bit VMOVAPS may \
             not name"
        );
    }
    for (what, offset) in [
        ("MIN_ALIGNED_SRC", MIN_ALIGNED_SRC),
        ("MIN_ALIGNED_DST", MIN_ALIGNED_DST),
    ] {
        let at = (STACK_OFF as i64 + offset as i64) as u64;
        assert_eq!(
            at % 16,
            0,
            "{what} is at {at:#x}, which a 128-bit VMOVAPS may not name — these \
             rows are supposed to be legal"
        );
        assert_ne!(
            at % 32,
            0,
            "{what} is at {at:#x}, which is 32-byte aligned — so an engine that \
             wrongly required 32 bytes of a 128-bit form would pass here, and \
             nothing else in this directory would catch it"
        );
    }
    for (what, offset) in [
        ("UNALIGNED_SRC", UNALIGNED_SRC),
        ("UNALIGNED_DST", UNALIGNED_DST),
    ] {
        let at = (STACK_OFF as i64 + offset as i64) as u64;
        assert_ne!(
            at % 16,
            0,
            "{what} is at {at:#x}, which is 16-byte aligned — so the unaligned \
             forms would never actually be run unaligned"
        );
    }
}

/// Every byte any case in this file reads or writes is inside the window both
/// engines are handed, except the gather addresses the test above accounts for.
///
/// The four fixed offsets, at the widest access any row makes through them: 32
/// bytes for the 256-bit moves and mask-moves.
#[test]
fn every_fixed_operand_is_inside_the_compared_window() {
    for (what, offset) in [
        ("ALIGNED_SRC", ALIGNED_SRC),
        ("ALIGNED_DST", ALIGNED_DST),
        ("MIN_ALIGNED_SRC", MIN_ALIGNED_SRC),
        ("MIN_ALIGNED_DST", MIN_ALIGNED_DST),
        ("UNALIGNED_SRC", UNALIGNED_SRC),
        ("UNALIGNED_DST", UNALIGNED_DST),
    ] {
        let lo = (STACK_OFF as i64 + offset as i64) as u64;
        let hi = lo + 32;
        assert!(
            lo >= STACK_LO as u64 && hi <= STACK_HI as u64,
            "{what} spans [{lo:#x}, {hi:#x}), which leaves the compared window \
             [{STACK_LO:#x}, {STACK_HI:#x})"
        );
    }
}

/// The union of every roster in this file, for the assertions above.
///
/// A function rather than a constant because each roster is built by running the
/// assembler, and a `const` cannot.
fn every_form() -> Vec<Form> {
    let mut all = Vec::new();
    all.extend(plain_move_forms());
    all.extend(scalar_merge_forms());
    all.extend(logic_and_broadcast_forms());
    all.extend(dot_product_forms());
    all.extend(mask_extraction_forms());
    all.extend(rexw_extract_forms());
    all.extend(mxcsr_forms());
    all.extend(mask_move_forms());
    all.extend(gather_forms());
    all
}

// ---------------------------------------------------------------------------
// 10. The CODE32 twins.
// ---------------------------------------------------------------------------

/// A 32-bit roster under construction: the cases, the distinct encodings they
/// claim, and their names.
///
/// The `Code` is checked at construction rather than by a separate test —
/// [`verify_codes32`] decodes the assembled bytes back **at bitness 32** and
/// panics unless they are exactly the encodings the row names. That is
/// `stack32.rs`'s, `shift_cond32.rs`'s and `bmi_forms.rs`'s design, and it
/// matters more in a 32-bit roster than in a 64-bit one: the same bytes can
/// decode as a different instruction at the two bitnesses, so a Mode32 case
/// built without that check is the one way this design fails silently. Here it
/// also catches the thing that makes a VEX roster different from an integer
/// one — `C4`/`C5` is `LES`/`LDS` in 32-bit mode unless the byte after it has
/// its top two bits set, and iced's 32-bit encoder is what has to get that
/// right.
#[derive(Default)]
struct Roster32 {
    cases: Vec<Case>,
    codes: BTreeSet<Code>,
    names: Vec<String>,
}

impl Roster32 {
    /// One single-instruction row, with the case built by `wrap` so a row can
    /// add its lane width, its mask plan or its pinned base register.
    fn row(
        &mut self,
        name: &str,
        code: Code,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
        wrap: impl FnOnce(Case) -> Case,
    ) {
        self.sequence(name, &[code], f, wrap);
    }

    /// A short sequence, for the one row that needs its operand built before the
    /// instruction under test runs.
    fn sequence(
        &mut self,
        name: &str,
        codes: &[Code],
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
        wrap: impl FnOnce(Case) -> Case,
    ) {
        let bytes = asm32(f);
        verify_codes32(&bytes, name, codes);
        for code in codes {
            self.codes.insert(*code);
        }
        self.names.push(name.to_string());
        self.cases.push(wrap(Case::mode32(name, bytes)));
    }
}

/// The 39 `CODE32` rows: the 32-bit twins of this batch that a
/// compatibility-mode excursion can actually carry.
///
/// **39 and not 68, and the boundary is measured rather than chosen.** A 32-bit
/// excursion transfers the low 128 bits of eight XMM registers and no YMM upper
/// half at all (`oracle::narrow_to_mode32`, `assert_mode32_expressible`), so
/// every 256-bit row of the 64-bit batch — the `ymm` moves, the `m256`
/// mask-moves, the `ymm` gathers, `VMOVMSKPS r,ymm` and its siblings,
/// `VDPPS ymm`, `VPXOR ymm`, `VBROADCASTSD` — has no case here and cannot have
/// one until that oracle grows a YMM transfer. Two 128-bit gathers go with them
/// for the same reason and not a different one: `VPGATHERQD xmm, vm64y` and
/// `VGATHERQPS xmm, vm64y` take their **index** from a YMM. And five rows are
/// `REX.W`-only encodings 32-bit mode does not have at all
/// (`VEX_Vmovmskp{s,d}_r64_xmm`, `VEX_Vpmovmskb_r64_xmm`,
/// `VEX_Vextractps_r64m32`, `VEX_Vpextrw_r64m16`); their 32-bit counterparts
/// are the `r32` and `rm32` encodings, which are separate gap-list rows and are
/// here under their own names.
///
/// # What this buys that the 64-bit rosters do not
///
/// Not the arithmetic: the handlers do not branch on `EngineMode`, they take
/// their widths from the decoded instruction, and every one of them is run
/// against the silicon above. `shift_cond32.rs` and `bmi_forms.rs` make that
/// argument at length and it is the same argument here. Three things *are* new:
///
/// * **the decode.** remu64 decodes at bitness 32 through a different iced
///   table, and `C4`/`C5` is where a VEX prefix stops being unambiguous.
///   `bmi_forms.rs` reached that for the integer VEX encodings; nothing had
///   reached it for a vector one, and nothing at all had decoded a **VSIB**
///   memory operand in this mode.
/// * **the 32-bit address computation for a vector memory operand**, which for
///   a gather is a code path with an explicit branch in it:
///   `execute_vgather`'s `addr_bits` returns 32 here and masks the computed
///   address to 32 bits, and no case in this suite had ever taken that branch.
/// * **the eight-register file.** Every row is written in terms of XMM0-XMM2
///   and EBX/ESP, and `compare` additionally checks that remu64 wrote nothing
///   to the eight XMMs and eight GPRs the mode does not have.
#[test]
fn the_vector_vex_forms_at_bitness_32() {
    if !host_supports_mode32() || !host_has_avx() || !host_has_avx2() {
        return;
    }
    let r = mode32_roster();
    let mut h = Harness::new();
    h.run_all(r.cases);
    h.finish();
}

/// The roster [`the_vector_vex_forms_at_bitness_32`] runs. Split out so the
/// whole-file assertions can see what it claims — and building it is itself an
/// assertion, because `Roster32::row` verifies every row's encoding at bitness
/// 32 as it goes.
fn mode32_roster() -> Roster32 {
    let mut r = Roster32::default();
    let plain = |c: Case| c.lane_width(32);

    // --- The plain moves, aligned and unaligned, through ESP.
    r.row(
        "vmovaps xmm0,[esp] 16-byte aligned",
        Code::VEX_Vmovaps_xmm_xmmm128,
        |a| a.vmovaps(xmm0, xmmword_ptr(esp + MIN_ALIGNED_SRC)),
        plain,
    );
    r.row(
        "vmovaps [esp],xmm0 16-byte aligned",
        Code::VEX_Vmovaps_xmmm128_xmm,
        |a| a.vmovaps(xmmword_ptr(esp + MIN_ALIGNED_DST), xmm0),
        plain,
    );
    r.row(
        "vmovapd [esp],xmm0 16-byte aligned",
        Code::VEX_Vmovapd_xmmm128_xmm,
        |a| a.vmovapd(xmmword_ptr(esp + MIN_ALIGNED_DST), xmm0),
        plain,
    );
    r.row(
        "vmovups xmm0,[esp] unaligned",
        Code::VEX_Vmovups_xmm_xmmm128,
        |a| a.vmovups(xmm0, xmmword_ptr(esp + UNALIGNED_SRC)),
        plain,
    );
    r.row(
        "vmovups [esp],xmm0 unaligned",
        Code::VEX_Vmovups_xmmm128_xmm,
        |a| a.vmovups(xmmword_ptr(esp + UNALIGNED_DST), xmm0),
        plain,
    );
    r.row(
        "vmovupd [esp],xmm0 unaligned",
        Code::VEX_Vmovupd_xmmm128_xmm,
        |a| a.vmovupd(xmmword_ptr(esp + UNALIGNED_DST), xmm0),
        plain,
    );
    r.row(
        "vmovdqa xmm0,[esp] 16-byte aligned",
        Code::VEX_Vmovdqa_xmm_xmmm128,
        |a| a.vmovdqa(xmm0, xmmword_ptr(esp + MIN_ALIGNED_SRC)),
        plain,
    );
    r.row(
        "vmovdqa [esp],xmm0 16-byte aligned",
        Code::VEX_Vmovdqa_xmmm128_xmm,
        |a| a.vmovdqa(xmmword_ptr(esp + MIN_ALIGNED_DST), xmm0),
        plain,
    );
    r.row(
        "vmovdqu xmm0,[esp] unaligned",
        Code::VEX_Vmovdqu_xmm_xmmm128,
        |a| a.vmovdqu(xmm0, xmmword_ptr(esp + UNALIGNED_SRC)),
        plain,
    );
    r.row(
        "vmovdqu [esp],xmm0 unaligned",
        Code::VEX_Vmovdqu_xmmm128_xmm,
        |a| a.vmovdqu(xmmword_ptr(esp + UNALIGNED_DST), xmm0),
        plain,
    );

    // --- The 0F11 scalar merges.
    r.row(
        "vmovss xmm0,xmm2,xmm1 0F11 at 32",
        Code::VEX_Vmovss_xmm_xmm_xmm_0F11,
        |a| {
            a.add_instruction(
                Instruction::with3(
                    Code::VEX_Vmovss_xmm_xmm_xmm_0F11,
                    Register::XMM0,
                    Register::XMM2,
                    Register::XMM1,
                )
                .expect("VEX_Vmovss_xmm_xmm_xmm_0F11 over three XMM registers"),
            )
        },
        plain,
    );
    r.row(
        "vmovsd xmm0,xmm2,xmm1 0F11 at 32",
        Code::VEX_Vmovsd_xmm_xmm_xmm_0F11,
        |a| {
            a.add_instruction(
                Instruction::with3(
                    Code::VEX_Vmovsd_xmm_xmm_xmm_0F11,
                    Register::XMM0,
                    Register::XMM2,
                    Register::XMM1,
                )
                .expect("VEX_Vmovsd_xmm_xmm_xmm_0F11 over three XMM registers"),
            )
        },
        |c| c.lane_width(64),
    );

    // --- VPXOR and the memory broadcast.
    r.row(
        "vpxor xmm0,xmm1,xmm2 at 32",
        Code::VEX_Vpxor_xmm_xmm_xmmm128,
        |a| a.vpxor(xmm0, xmm1, xmm2),
        plain,
    );
    r.row(
        "vbroadcastss xmm0,[esp]",
        Code::VEX_Vbroadcastss_xmm_m32,
        |a| a.vbroadcastss(xmm0, dword_ptr(esp + ALIGNED_SRC)),
        plain,
    );

    // --- The dot products, on the bounded operands the 64-bit rows explain.
    r.row(
        "vdppd xmm0,xmm1,xmm2,0x31 at 32",
        Code::VEX_Vdppd_xmm_xmm_xmmm128_imm8,
        |a| a.vdppd(xmm0, xmm1, xmm2, 0x31u32),
        // Unbounded, for the reason its 64-bit sibling gives.
        |c| c.lane_width(64),
    );
    r.row(
        "vdpps xmm0,xmm1,xmm2,0x5D at 32",
        Code::VEX_Vdpps_xmm_xmm_xmmm128_imm8,
        |a| a.vdpps(xmm0, xmm1, xmm2, 0x5Du32),
        |c| c.lane_width(32).bounded_float_lanes(),
    );

    // --- MXCSR.
    r.row(
        "vstmxcsr [esp]",
        Code::VEX_Vstmxcsr_m32,
        |a| a.vstmxcsr(dword_ptr(esp + ALIGNED_DST)),
        plain,
    );
    r.sequence(
        "vldmxcsr [esp] then store",
        &[
            Code::Mov_rm32_imm32,
            Code::VEX_Vldmxcsr_m32,
            Code::VEX_Vstmxcsr_m32,
        ],
        |a| {
            a.mov(dword_ptr(esp + ALIGNED_SRC), MXCSR_IMAGE)?;
            a.vldmxcsr(dword_ptr(esp + ALIGNED_SRC))?;
            a.vstmxcsr(dword_ptr(esp + ALIGNED_DST))
        },
        plain,
    );

    // --- The sign masks, into the 32-bit register this mode has.
    r.row(
        "vmovmskps eax,xmm1",
        Code::VEX_Vmovmskps_r32_xmm,
        |a| a.vmovmskps(eax, xmm1),
        plain,
    );
    r.row(
        "vmovmskpd eax,xmm1",
        Code::VEX_Vmovmskpd_r32_xmm,
        |a| a.vmovmskpd(eax, xmm1),
        |c| c.lane_width(64),
    );
    r.row(
        "vpmovmskb eax,xmm1",
        Code::VEX_Vpmovmskb_r32_xmm,
        |a| a.vpmovmskb(eax, xmm1),
        |c| c.lane_width(8),
    );

    // --- The extracts, likewise.
    r.row(
        "vextractps eax,xmm1,1",
        Code::VEX_Vextractps_rm32_xmm_imm8,
        |a| a.vextractps(eax, xmm1, 1u32),
        plain,
    );
    r.row(
        "vpextrw [esp],xmm1,3",
        Code::VEX_Vpextrw_r32m16_xmm_imm8,
        |a| a.vpextrw(word_ptr(esp + ALIGNED_DST), xmm1, 3u32),
        |c| c.lane_width(16),
    );

    // --- The 128-bit mask-moves.
    r.row(
        "vmaskmovps xmm0,xmm2,[esp]",
        Code::VEX_Vmaskmovps_xmm_xmm_m128,
        |a| a.vmaskmovps(xmm0, xmm2, xmmword_ptr(esp + ALIGNED_SRC)),
        |c| c.lane_width(32).masked(mask_only(32, 4)),
    );
    r.row(
        "vmaskmovps [esp],xmm2,xmm0",
        Code::VEX_Vmaskmovps_m128_xmm_xmm,
        |a| a.vmaskmovps(xmmword_ptr(esp + ALIGNED_DST), xmm2, xmm0),
        |c| c.lane_width(32).masked(mask_only(32, 4)),
    );
    r.row(
        "vmaskmovpd xmm0,xmm2,[esp]",
        Code::VEX_Vmaskmovpd_xmm_xmm_m128,
        |a| a.vmaskmovpd(xmm0, xmm2, xmmword_ptr(esp + ALIGNED_SRC)),
        |c| c.lane_width(64).masked(mask_only(64, 2)),
    );
    r.row(
        "vmaskmovpd [esp],xmm2,xmm0",
        Code::VEX_Vmaskmovpd_m128_xmm_xmm,
        |a| a.vmaskmovpd(xmmword_ptr(esp + ALIGNED_DST), xmm2, xmm0),
        |c| c.lane_width(64).masked(mask_only(64, 2)),
    );
    r.row(
        "vpmaskmovd xmm0,xmm2,[esp]",
        Code::VEX_Vpmaskmovd_xmm_xmm_m128,
        |a| a.vpmaskmovd(xmm0, xmm2, xmmword_ptr(esp + ALIGNED_SRC)),
        |c| c.lane_width(32).masked(mask_only(32, 4)),
    );
    r.row(
        "vpmaskmovd [esp],xmm2,xmm0",
        Code::VEX_Vpmaskmovd_m128_xmm_xmm,
        |a| a.vpmaskmovd(xmmword_ptr(esp + ALIGNED_DST), xmm2, xmm0),
        |c| c.lane_width(32).masked(mask_only(32, 4)),
    );
    r.row(
        "vpmaskmovq xmm0,xmm2,[esp]",
        Code::VEX_Vpmaskmovq_xmm_xmm_m128,
        |a| a.vpmaskmovq(xmm0, xmm2, xmmword_ptr(esp + ALIGNED_SRC)),
        |c| c.lane_width(64).masked(mask_only(64, 2)),
    );
    r.row(
        "vpmaskmovq [esp],xmm2,xmm0",
        Code::VEX_Vpmaskmovq_m128_xmm_xmm,
        |a| a.vpmaskmovq(xmmword_ptr(esp + ALIGNED_DST), xmm2, xmm0),
        |c| c.lane_width(64).masked(mask_only(64, 2)),
    );

    // --- The eight 128-bit gathers whose index is an XMM. This is where the
    // 32-bit address computation in `execute_vgather` is reached at all.
    let gather32 = |elem_bits: u32, elems: usize, idx_bits: u32, scale: u64| {
        move |c: Case| {
            c.lane_width(elem_bits)
                .pointing(GATHER_BASE_REG, GATHER_BASE)
                .masked(gather_plan(elem_bits, elems, idx_bits, scale))
        }
    };
    r.row(
        "vpgatherdd xmm0,[ebx+xmm1*4],xmm2",
        Code::VEX_Vpgatherdd_xmm_vm32x_xmm,
        |a| a.vpgatherdd_3(xmm0, dword_ptr(ebx + xmm1 * 4 + GATHER_DISP), xmm2),
        gather32(32, 4, 32, 4),
    );
    r.row(
        "vpgatherdq xmm0,[ebx+xmm1*8],xmm2",
        Code::VEX_Vpgatherdq_xmm_vm32x_xmm,
        |a| a.vpgatherdq_3(xmm0, qword_ptr(ebx + xmm1 * 8 + GATHER_DISP), xmm2),
        gather32(64, 2, 32, 8),
    );
    r.row(
        "vpgatherqd xmm0,[ebx+xmm1*2],xmm2",
        Code::VEX_Vpgatherqd_xmm_vm64x_xmm,
        |a| a.vpgatherqd_3(xmm0, dword_ptr(ebx + xmm1 * 2 + GATHER_DISP), xmm2),
        gather32(32, 2, 64, 2),
    );
    r.row(
        "vpgatherqq xmm0,[ebx+xmm1*8],xmm2",
        Code::VEX_Vpgatherqq_xmm_vm64x_xmm,
        |a| a.vpgatherqq_3(xmm0, qword_ptr(ebx + xmm1 * 8 + GATHER_DISP), xmm2),
        gather32(64, 2, 64, 8),
    );
    r.row(
        "vgatherdps xmm0,[ebx+xmm1*4],xmm2",
        Code::VEX_Vgatherdps_xmm_vm32x_xmm,
        |a| a.vgatherdps_3(xmm0, dword_ptr(ebx + xmm1 * 4 + GATHER_DISP), xmm2),
        gather32(32, 4, 32, 4),
    );
    r.row(
        "vgatherdpd xmm0,[ebx+xmm1*8],xmm2",
        Code::VEX_Vgatherdpd_xmm_vm32x_xmm,
        |a| a.vgatherdpd_3(xmm0, qword_ptr(ebx + xmm1 * 8 + GATHER_DISP), xmm2),
        gather32(64, 2, 32, 8),
    );
    r.row(
        "vgatherqps xmm0,[ebx+xmm1*4],xmm2",
        Code::VEX_Vgatherqps_xmm_vm64x_xmm,
        |a| a.vgatherqps_3(xmm0, dword_ptr(ebx + xmm1 * 4 + GATHER_DISP), xmm2),
        gather32(32, 2, 64, 4),
    );
    r.row(
        "vgatherqpd xmm0,[ebx+xmm1*2],xmm2",
        Code::VEX_Vgatherqpd_xmm_vm64x_xmm,
        |a| a.vgatherqpd_3(xmm0, qword_ptr(ebx + xmm1 * 2 + GATHER_DISP), xmm2),
        gather32(64, 2, 64, 2),
    );

    r
}

/// The 39 `CODE32` rows, asserted rather than described.
///
/// It runs on every host, gate or no gate: the rows are *built* without
/// executing anything, so a machine that cannot enter compatibility mode still
/// checks that the roster is the size it says and that every row assembles, at
/// bitness 32, to the encoding it names.
///
/// The distinct-encoding count is 40 rather than 39, and the extra one is named
/// here so nobody has to rediscover it: the `VLDMXCSR` sequence's preamble is a
/// `Mov_rm32_imm32`, which is not one of this batch's rows.
#[test]
fn the_roster_claims_thirty_nine_distinct_code32_rows() {
    let r = mode32_roster();
    assert_eq!(
        r.names.len(),
        39,
        "this file's CODE32 half is the 39 twins a compatibility-mode excursion \
         can carry; it now has {} rows",
        r.names.len()
    );
    assert_eq!(
        r.codes.len(),
        40,
        "39 rows plus the `Mov_rm32_imm32` preamble of the VLDMXCSR sequence is \
         40 distinct encodings; the roster now claims {}",
        r.codes.len()
    );
}

/// No two case names in this file share a name, across both bitnesses.
///
/// The 64-bit half is checked by [`no_two_cases_in_this_file_share_a_name`];
/// this adds the 32-bit rows, which spell **concrete** registers (`xmm0`,
/// `eax`, `[esp]`, `[ebx+xmm1*4]`) where the 64-bit rows spell operand classes
/// (`xmm,m128`, `r64,xmm`) — the convention `shift_cond32.rs` and
/// `bmi_forms.rs` already use against their 64-bit counterparts, and what keeps
/// the two halves' RNG streams apart.
#[test]
fn no_case_name_is_shared_between_the_two_bitnesses() {
    let mut seen = BTreeSet::new();
    let mut repeated = Vec::new();
    for name in every_form()
        .into_iter()
        .map(|f| f.case.name)
        .chain(mode32_roster().names)
    {
        if !seen.insert(name.clone()) {
            repeated.push(name);
        }
    }
    assert!(
        repeated.is_empty(),
        "these case names appear more than once, so they share an RNG stream: {repeated:?}"
    );
}
