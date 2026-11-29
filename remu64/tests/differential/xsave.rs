//! The XSAVE family — `XSAVE`, `XSAVE64`, `XSAVEC`, `XSAVEC64`, `XRSTOR` and
//! `XRSTOR64` — through the round trip that makes an 832-byte image
//! comparable, plus the one row of the family that cannot have a case and
//! carries a named exemption instead.
//!
//! # Why this file exists
//!
//! P1.14 set `CPUID.(01H):ECX` bit 26, which is the honest thing to do over
//! four instructions that dispatch — and which brought seven `CODE64`
//! `Executes` rows into the claimed set with no comparison behind any of them,
//! the first time since P1.12 that the `CODE64` gap list was not empty. This
//! file is the six that are writable. The seventh, `XGETBV`, is
//! [`ORACLE_EXEMPTIONS`] at the bottom.
//!
//! # The shape, and why nothing has to cross the oracle boundary
//!
//! `x87.rs`'s `the_legacy_save_area` is the precedent and this is the same
//! trick one layout wider: the sequence **builds** the state it saves, so the
//! comparison never depends on register state the harness did not hand both
//! engines. Every case is
//!
//! ```text
//! load a control word; fill the x87 stack; plant MXCSR and the header;
//! save; erase; destroy every component; restore;
//! plant the second header; save again; erase; store MXCSR; store the x87
//! environment
//! ```
//!
//! so one blob pins four things at once: what the save writes, what it does
//! **not** write, that the restore reads back what the save wrote, and that
//! the destroy in between really did move the state the restore then had to
//! reinstate.
//!
//! Three things make the state comparable that `the_legacy_save_area` did not
//! need:
//!
//! * **Every vector register is an input.** A case here is `.wide()`, so
//!   `gen_state` draws all sixteen XMM values *and* all sixteen upper halves
//!   and both engines are seeded with them. Component 1 and component 2 are
//!   therefore drawn data on both sides rather than whatever the host stub was
//!   handed, and each of the thirty-two 128-bit slots is a distinct value, so
//!   a handler that wrote the right bytes at the wrong offset has nowhere to
//!   hide.
//! * **The scratch page's noise is the canary.** The harness refills the whole
//!   compared window with fresh pseudorandom bytes every draw and hands the
//!   *same* bytes to both engines, so anything neither instruction writes
//!   matches by construction and anything one engine writes and the other does
//!   not is a divergence at that offset. That is why this file zeroes only the
//!   64-byte header — which `XRSTOR` genuinely requires to be well-formed —
//!   and leaves the other 768 bytes of each area as drawn noise. A save that
//!   wrote a component nobody asked for is caught by the noise it destroyed.
//! * **MXCSR and the x87 environment are stored on the way out**, at
//!   [`XS_MXCSR`] and [`XS_ENV`], so both land in the compared window. The
//!   x87 store is what lets a case observe component 0 without going through a
//!   second `XSAVE` — see "XINUSE" below, which is the reason that matters.
//!
//! # What is erased, and the bisection that decided it
//!
//! **`FIP[31:0]`, at +8 of each image, and nothing else.** remu64 tracks
//! neither an opcode nor a data pointer and says so at `execute_fxsave`; the
//! host writes the address of the last x87 instruction it executed, which is
//! its own code address and cannot mean anything in remu64's.
//!
//! That set is a measurement rather than an inheritance from
//! `the_legacy_save_area`. With **nothing** erased, the four round trips of
//! [`the_extended_save_area`] come back red as
//!
//! ```text
//! mem : 8 byte(s) differ over [0x708, 0xa4b], first at 0x708: hardware=0xa5 remu64=0x00
//! ```
//!
//! — 0x708 and 0xa48 are +8 of the two images, four bytes each, and **nothing
//! else in either 832-byte image differs at all**. So FOP at +6, `FIP[63:32]`
//! at +12 (zero on both sides, because the oracle's code page is placed below
//! 4 GiB on purpose), FDP and FDS at +16 and +20, the 96 reserved and
//! software-available bytes at 416..512, all 64 header bytes and all 256 bytes
//! of component 2 are **compared**, on every draw. Erasing +8 and nothing else
//! is green at 100,000 draws — 1.6 million comparisons over this file's sixteen
//! cases.
//!
//! # `XINUSE`, which is this family's own problem and is not erased
//!
//! `XSTATE_BV` is written as `XINUSE AND RFBM` (merged into the old value by
//! `XSAVE`, outright by `XSAVEC`), and remu64 reports `XINUSE` as **all-ones**
//! on purpose — see `system.rs`'s `execute_xsave`, which argues at length that
//! this is architecturally permitted and is the safe direction. The host does
//! not. Measured here, on the first run of the request-mask roster:
//!
//! * `xsave64 rfbm=6; xrstor64 rfbm=7; xsave64 rfbm=7` came back with
//!   `1 byte(s) differ ... at 0xc40: hardware=0x06 remu64=0x07` — 0xc40 is the
//!   second image's `XSTATE_BV`. The restore had put **component 0 into its
//!   initial configuration**, and the hardware then reported it as not in use;
//!   remu64 reported it as in use, as it reports everything.
//! * The same byte, the same way, for component 2 after
//!   `xsave rfbm=3; xrstor rfbm=7`.
//! * `XSAVEC` makes it louder rather than different: a component whose
//!   `XINUSE` bit is clear is **dropped from the image entirely**
//!   (`TO_BE_SAVED = RFBM AND XINUSE`), so the same experiment moved 265 and
//!   403 bytes rather than one.
//!
//! So the host's `XINUSE` is real tracking and remu64's is a constant, and the
//! two agree on every component that is *not* in its initial configuration.
//! The response is **not** to erase `XSTATE_BV` — that is the one header field
//! most worth comparing, and erasing it is exactly how a handler that ignores
//! `RFBM` survives. It is to keep the cases inside the region where the two
//! agree, and to say so as a rule that is checked rather than remembered:
//! [`Trip::blob`] asserts that a case's **second** request mask never names a
//! component the restore has just initialised. What such a component does
//! instead is show up in the register comparison (XMM and YMM are compared
//! directly, because every case is `.wide()`) and in the environment image at
//! [`XS_ENV`]. The initial configuration is therefore fully observed; it is
//! just not observed through `XSTATE_BV`, which cannot see it.
//!
//! # What this roster found in the engine
//!
//! Two live bugs, both about MXCSR, both from the same misreading: MXCSR is
//! not state component 1's, it belongs to components 1 and 2 jointly, and the
//! SDM therefore moves it when `RFBM[1] = 1` **or** `RFBM[2] = 1`. remu64
//! wrote it from inside component 1's arm and read it from inside component
//! 1's `XSTATE_BV` branch. Both are fixed in `system.rs`, under
//! `MXCSR_IS_ASKED_FOR`, and the cases that caught them are named there.
//!
//! The first attempt at this roster took the host process down with an access
//! violation before it could report anything, which is the same fact arriving
//! as a fault: `XRSTOR` reads MXCSR out of the image whenever either vector
//! component is requested and `#GP`s if the bytes set a reserved MXCSR bit, so
//! an image whose +24 was still scratch-page noise was a `#GP` inside the
//! stub. That is why every case here plants [`XS_PLANTED_MXCSR`] at +24 before
//! it saves — the planted word is also what makes the *load* rule observable,
//! so the fix and the crash have the same four bytes behind them.

use iced_x86::Code;
use iced_x86::code_asm::*;

use crate::x87::{CW_LOADABLE, erase_env_and_fip, fill_the_stack};
use crate::{Case, Harness, X87_SRC_B, asm};

// ---------------------------------------------------------------------------
// The slot map.
//
// The compared window is 0xC00 bytes wide -- `oracle::STACK_LO` to
// `oracle::STACK_HI`, with RSP at `STACK_OFF` -- so offsets from RSP run
// -0x800 to +0x400, and two 832-byte save areas take 0x680 of it. Nothing here
// overlaps anything else, and nothing overlaps `x87.rs`'s slots either --
// which is not required (a case owns the whole window for its own draw) but is
// cheap, and keeps a reader with both files open from having to check.
// ---------------------------------------------------------------------------

/// 512 bytes of the harness's per-draw stack noise, read as sixteen 32-byte
/// vectors by [`destroy`]. Overlaps `X87_SRC_A`/`X87_SRC_B`, deliberately:
/// those are drawn bytes handed to both engines like every other byte here,
/// and reading them costs nothing.
const XS_NOISE: i32 = -0x800;
/// Where the sequence stores the x87 environment on its way out: 28 bytes.
const XS_ENV: i32 = -0x600;
/// The control word a case loads before it saves.
const XS_CW: i32 = -0x520;
/// Where [`destroy`] reads the live MXCSR it installs.
const XS_DESTROY_MXCSR_SRC: i32 = -0x518;
/// Where the sequence stores MXCSR on its way out.
const XS_MXCSR: i32 = -0x510;
/// The first save area: 832 bytes — 512 legacy, a 64-byte header and 256 bytes
/// of component 2 — 64-byte aligned, as the instruction requires.
const XS_AREA1: i32 = -0x500;
/// The second one, for the round trip. `XS_AREA1 + 832`.
const XS_AREA2: i32 = XS_AREA1 + 0x340;

/// The three MXCSR values a case has in play at once, so the word it stores at
/// [`XS_MXCSR`] says which of three things happened rather than leaving two of
/// them looking alike.
///
/// * `MXCSR_DEFAULT` (`0x1F80`) is what the harness installs and what every
///   component's *initial configuration* is.
/// * [`XS_PLANTED_MXCSR`] is written into the image at +24 before the save, so
///   reading it back out means **the restore loaded MXCSR from the image**.
/// * [`XS_DESTROY_MXCSR`] is installed by [`destroy`], so reading *it* back
///   out means **the restore left MXCSR alone**.
///
/// All three are the same value in every bit `compare` looks at. Each differs
/// from `MXCSR_DEFAULT` in exactly one **sticky exception flag** — bit 5 for
/// the planted word, bit 4 for the destroyed one — and that is three separate
/// requirements at once. They must differ from each other and from the
/// default, or the three-way question has a two-way answer. They must not
/// touch rounding control, flush-to-zero or denormals-are-zero, because
/// `compare` checks that the hardware ran in the mode the harness installed
/// and would report a case that changed one. And they must not unmask an SSE
/// exception, because an unmasked exception inside the stub is a dead test
/// process rather than a failed case.
const XS_PLANTED_MXCSR: i32 = 0x1FA0;
/// See [`XS_PLANTED_MXCSR`].
const XS_DESTROY_MXCSR: i32 = 0x1F90;

// Offsets within the 64-byte XSAVE header, which starts at 512.
const XSTATE_BV: i32 = 512;
const XCOMP_BV: i32 = 520;
const HEADER_RESERVED: i32 = 528;

/// State components 0, 1 and 2, as request-mask bits.
const C_X87: u32 = 1;
const C_SSE: u32 = 2;
const C_YMM: u32 = 4;
const C_ALL: u32 = C_X87 | C_SSE | C_YMM;

/// Assemble a sequence that addresses the scratch page through RSP — the same
/// helper, and the same reason for it, as `x87.rs`'s.
fn seq(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    asm(f)
}

/// Which member of the save half a case runs, and at which width.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Save {
    Xsave,
    Xsave64,
    Xsavec,
    Xsavec64,
}

impl Save {
    fn emit(self, a: &mut CodeAssembler, at: i32) -> Result<(), IcedError> {
        match self {
            Save::Xsave => a.xsave(ptr(rsp + at)),
            Save::Xsave64 => a.xsave64(ptr(rsp + at)),
            Save::Xsavec => a.xsavec(ptr(rsp + at)),
            Save::Xsavec64 => a.xsavec64(ptr(rsp + at)),
        }
    }

    /// Whether this instruction writes the **compacted** format.
    fn compacted(self) -> bool {
        matches!(self, Save::Xsavec | Save::Xsavec64)
    }

    /// The `XSTATE_BV` this save leaves in the image, given what was planted
    /// there and what it was asked for.
    ///
    /// The two formats do not agree, which is the whole subject of
    /// [`the_header_a_save_leaves_behind`]: `XSAVE` **merges**
    /// (`OLD AND NOT RFBM` `OR` `XINUSE AND RFBM`) and `XSAVEC` **overwrites**
    /// (`TO_BE_SAVED`). With every component this roster saves left
    /// non-initial by construction, `XINUSE AND RFBM` is `RFBM` on both
    /// engines, which is what makes this function an answer rather than a
    /// guess.
    fn resulting_bv(self, planted: u32, rfbm: u32) -> u32 {
        if self.compacted() {
            rfbm
        } else {
            planted | rfbm
        }
    }
}

/// Which member of the restore half a case runs.
#[derive(Clone, Copy)]
enum Restore {
    Xrstor,
    Xrstor64,
}

impl Restore {
    fn emit(self, a: &mut CodeAssembler, at: i32) -> Result<(), IcedError> {
        match self {
            Restore::Xrstor => a.xrstor(ptr(rsp + at)),
            Restore::Xrstor64 => a.xrstor64(ptr(rsp + at)),
        }
    }
}

/// `EDX:EAX`, the request mask every member of the family reads.
///
/// A constant per use rather than a drawn value, and that is deliberate: a
/// case is *named* by the masks it asks for, so a divergence names the
/// components that were in play. `MOV r32, imm32` writes no flags, so this can
/// sit anywhere in a sequence.
fn request(a: &mut CodeAssembler, rfbm: u32) -> Result<(), IcedError> {
    a.mov(eax, rfbm as i32)?;
    a.mov(edx, 0i32)
}

/// Write the 64-byte header a save is about to merge into.
///
/// Not decoration and not tidiness: `XRSTOR` `#GP`s on an image whose 48
/// reserved bytes are not zero, or whose `XCOMP_BV` is non-zero in a
/// standard-format image, and **neither `XSAVE` nor `XSAVEC` writes those
/// bytes** (`system.rs` measured that on this host). So a guest that means to
/// build a well-formed image has to do this on silicon too, and a case that
/// skipped it would fault inside the stub rather than compare anything.
///
/// `XSTATE_BV` is planted rather than zeroed because the value a save finds
/// there is an *input* to `XSAVE` and not to `XSAVEC`.
fn plant_header(a: &mut CodeAssembler, at: i32, bv: u32) -> Result<(), IcedError> {
    a.mov(qword_ptr(rsp + (at + XSTATE_BV)), bv as i32)?;
    a.mov(qword_ptr(rsp + (at + XCOMP_BV)), 0i32)?;
    for off in (HEADER_RESERVED..HEADER_RESERVED + 48).step_by(8) {
        a.mov(qword_ptr(rsp + (at + off)), 0i32)?;
    }
    Ok(())
}

/// Blank the fields of a save image at `at` that two engines cannot agree on.
///
/// One field: `FIP[31:0]`. See this module's header for the bisection that
/// established it is the only one.
fn erase_incomparable_xsave_fields(a: &mut CodeAssembler, at: i32) -> Result<(), IcedError> {
    a.mov(dword_ptr(rsp + (at + 8)), 0i32)
}

/// Move all three components away from what the image holds, so a restore that
/// did nothing is visible in every one of them.
///
/// * **x87**: `FNINIT` and three loads, rather than `FNINIT` alone. A restore
///   that puts component 0 into its *initial* configuration has to be
///   distinguishable from one that did nothing, and after a bare `FNINIT` the
///   two are the same state. Three loads leave TOP at 5, three valid tags and
///   three non-zero register slots.
/// * **the vector registers**: sixteen 32-byte reads out of the drawn stack
///   noise, so each moves to a value that is distinct, non-zero (hence not any
///   component's initial configuration) and different from what the image
///   holds.
/// * **MXCSR**: [`XS_DESTROY_MXCSR`], which is neither the value in the image
///   nor the initial configuration. That is what turns "what did the restore
///   do to MXCSR" from a two-way question into a three-way one; see
///   [`XS_PLANTED_MXCSR`].
fn destroy(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fninit()?;
    for _ in 0..3 {
        a.fld(qword_ptr(rsp + X87_SRC_B))?;
    }
    a.mov(dword_ptr(rsp + XS_DESTROY_MXCSR_SRC), XS_DESTROY_MXCSR)?;
    a.ldmxcsr(dword_ptr(rsp + XS_DESTROY_MXCSR_SRC))?;
    for (i, y) in YMMS.into_iter().enumerate() {
        a.vmovups(y, ymmword_ptr(rsp + (XS_NOISE + 32 * i as i32)))?;
    }
    Ok(())
}

const YMMS: [AsmRegisterYmm; 16] = [
    ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm8, ymm9, ymm10, ymm11, ymm12, ymm13, ymm14,
    ymm15,
];

/// One round trip: which instructions, and the three request masks it draws.
///
/// Three masks and not one. The previous wave's mutation gate caught a real
/// survivor precisely because every test asked for all three components, so
/// `RFBM | 4` and `RFBM` were the same number in every case in the tree; a
/// case that never varies the mask cannot see a handler that ignores it. Here
/// the save, the restore and the second save each carry their own.
struct Trip {
    save: Save,
    restore: Restore,
    /// `XSTATE_BV` planted in the first area before the save runs — an input
    /// to `XSAVE`'s merge and ignored by `XSAVEC`'s overwrite.
    planted_bv: u32,
    save_rfbm: u32,
    restore_rfbm: u32,
    save2_rfbm: u32,
}

impl Trip {
    fn blob(&self) -> Vec<u8> {
        // The rule this file lives inside, checked rather than remembered.
        //
        // A component the restore requests and the image does not carry is set
        // to its *initial configuration*, and this host then reports it
        // through XINUSE as not in use while remu64 reports every component as
        // in use. So the second save must not name such a component, or the
        // case is comparing two engines' XINUSE rather than their XSAVE. The
        // initial configuration is still observed -- through the register
        // comparison and through the environment image -- see the module
        // header.
        let image_bv = self.save.resulting_bv(self.planted_bv, self.save_rfbm);
        let initialised = self.restore_rfbm & !image_bv;
        assert_eq!(
            self.save2_rfbm & initialised,
            0,
            "the second save asks for component(s) {:#x}, which the restore has just put into \
             their initial configuration -- this host reports those through XINUSE as not in use \
             and remu64 reports every component as in use, so XSTATE_BV would diverge for a \
             reason that is not a defect. Observe an initialised component in the registers or \
             in the environment image instead.",
            self.save2_rfbm & initialised
        );

        let (save, restore) = (self.save, self.restore);
        let (bv, r1, r2, r3) = (
            self.planted_bv,
            self.save_rfbm,
            self.restore_rfbm,
            self.save2_rfbm,
        );
        seq(move |a| {
            // A control word that is not the reset value, so component 0's
            // control word is a field a restore has to get right rather than a
            // constant it gets right by doing nothing.
            a.mov(word_ptr(rsp + XS_CW), CW_LOADABLE)?;
            a.fldcw(word_ptr(rsp + XS_CW))?;
            fill_the_stack(a)?;

            a.mov(dword_ptr(rsp + (XS_AREA1 + 24)), XS_PLANTED_MXCSR)?;
            plant_header(a, XS_AREA1, bv)?;
            request(a, r1)?;
            save.emit(a, XS_AREA1)?;
            erase_incomparable_xsave_fields(a, XS_AREA1)?;

            destroy(a)?;

            request(a, r2)?;
            restore.emit(a, XS_AREA1)?;

            plant_header(a, XS_AREA2, 0)?;
            request(a, r3)?;
            save.emit(a, XS_AREA2)?;
            erase_incomparable_xsave_fields(a, XS_AREA2)?;

            // The two pieces of restored state no save in this sequence is
            // allowed to report on: MXCSR, which is not a state component at
            // all, and the x87 environment of a component the second save may
            // not name. Both land in the compared window.
            a.stmxcsr(dword_ptr(rsp + XS_MXCSR))?;
            a.fnstenv(ptr(rsp + XS_ENV))?;
            erase_env_and_fip(a, XS_ENV, true)
        })
    }
}

fn trip(name: &str, t: Trip) -> Case {
    let mut case = Case::x87(name.to_string(), 64, t.blob()).wide();
    // The standard form transfers MXCSR for SSE or YMM; the compacted
    // form only for requested in-use SSE (non-initial in these sequences).
    let components = if t.save.compacted() {
        C_SSE
    } else {
        C_SSE | C_YMM
    };
    for (area, request) in [(XS_AREA1, t.save_rfbm), (XS_AREA2, t.save2_rfbm)] {
        if request & components != 0 {
            case = case.with_saved_mask(area);
        }
    }
    case
}

/// The round trip at full request, for each of the four save encodings and
/// both restore widths.
///
/// These are the rows' baseline: `XSAVE`, `XSAVE64`, `XSAVEC`, `XSAVEC64`,
/// `XRSTOR` and `XRSTOR64` each run here, over an image in which every one of
/// the three components is present and every one of them is drawn data. What
/// separates the four saves is the header — `XSAVEC` writes `XCOMP_BV` and
/// `XSAVE` does not — and what separates the 64-bit forms from the 32-bit ones
/// is the width of the FIP/FDP fields in the legacy region, which is exactly
/// `FXSAVE`'s distinction and is why the erasure here is the same single
/// field.
#[test]
fn the_extended_save_area() {
    let cases = vec![
        trip(
            "xsave64; xrstor64; xsave64, rfbm=7",
            Trip {
                save: Save::Xsave64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_ALL,
                restore_rfbm: C_ALL,
                save2_rfbm: C_ALL,
            },
        ),
        trip(
            "xsave; xrstor; xsave, rfbm=7",
            Trip {
                save: Save::Xsave,
                restore: Restore::Xrstor,
                planted_bv: 0,
                save_rfbm: C_ALL,
                restore_rfbm: C_ALL,
                save2_rfbm: C_ALL,
            },
        ),
        trip(
            "xsavec64; xrstor64; xsavec64, rfbm=7",
            Trip {
                save: Save::Xsavec64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_ALL,
                restore_rfbm: C_ALL,
                save2_rfbm: C_ALL,
            },
        ),
        trip(
            "xsavec; xrstor; xsavec, rfbm=7",
            Trip {
                save: Save::Xsavec,
                restore: Restore::Xrstor,
                planted_bv: 0,
                save_rfbm: C_ALL,
                restore_rfbm: C_ALL,
                save2_rfbm: C_ALL,
            },
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The request mask, drawn rather than left at seven.
///
/// Every case above asks for all three components at every step, which makes
/// `RFBM` and `RFBM | 4` the same number and leaves a handler that ignores the
/// mask with nothing to fail on. These are the cases where the three masks
/// differ from each other and from seven, and each one names the question it
/// answers:
///
/// * **`rfbm=1`** — a save that asks for component 0 alone must leave MXCSR,
///   MXCSR_MASK, the sixteen XMM slots and all 256 bytes of component 2 as it
///   found them, which here is drawn noise. It is also the case that pins
///   `XRSTOR`'s MXCSR rule: the planted `0x1FA0` survives the save, and the
///   restore asks for all three components over an image that carries only
///   component 0, so a handler that installed component 1's initial `0x1F80`
///   instead of loading the image's word comes back with the wrong MXCSR at
///   [`XS_MXCSR`]. It did, and `system.rs` is fixed.
/// * **`rfbm=6`** — the mirror: components 1 and 2 without component 0, so the
///   whole x87 half of the legacy region has to survive untouched. The restore
///   then asks for all three, and component 0 — absent from the image — must
///   be set to its **initial configuration**: the environment stored at
///   [`XS_ENV`] is what says whether it was, and it is what a restore that
///   skipped the initial configuration would fail.
/// * **`rfbm=7` saved, `rfbm=3` restored** — the restore leaves component 2
///   alone, so the upper halves keep what [`destroy`] put in them and the
///   second image's component 2 is *not* the first image's. A restore that
///   ignored its request mask makes the two images equal.
/// * **`rfbm=4` throughout** — component 2 alone, at every step. The one that
///   found `XSAVE`'s MXCSR rule: the hardware overwrote the planted `0x1FA0`
///   at +24 with the live MXCSR and wrote MXCSR_MASK beside it, for a request
///   mask that does not name component 1 at all.
/// * **`rfbm=3` saved with the 32-bit encodings** — the same "an absent
///   component is initialised" question as `rfbm=6`, one component along and
///   at the other operand width, so `Xsave_mem` and `Xrstor_mem` carry a
///   varied mask of their own rather than only the flat seven.
/// * **`XSAVEC` at `rfbm=5` and `rfbm=2`** — the compacted format under a mask
///   that leaves a hole in the middle of it, and under one that leaves only
///   the legacy region. `XCOMP_BV` names what the image has room for and
///   `XSTATE_BV` what is in it, and at this `XCR0` those are the only two
///   fields in which the compacted and standard formats differ at all — see
///   `system.rs`'s `YMM_HI128_OFFSET`, which argues that the two layouts
///   coincide here as a fact about `XCR0 = 7` rather than as a coincidence.
#[test]
fn the_request_mask_is_drawn() {
    let cases = vec![
        trip(
            "xsave64 rfbm=1; xrstor64 rfbm=7; xsave64 rfbm=1",
            Trip {
                save: Save::Xsave64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_X87,
                restore_rfbm: C_ALL,
                save2_rfbm: C_X87,
            },
        ),
        trip(
            "xsave64 rfbm=6; xrstor64 rfbm=7; xsave64 rfbm=6",
            Trip {
                save: Save::Xsave64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_SSE | C_YMM,
                restore_rfbm: C_ALL,
                save2_rfbm: C_SSE | C_YMM,
            },
        ),
        trip(
            "xsave64 rfbm=7; xrstor64 rfbm=3; xsave64 rfbm=7",
            Trip {
                save: Save::Xsave64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_ALL,
                restore_rfbm: C_X87 | C_SSE,
                save2_rfbm: C_ALL,
            },
        ),
        trip(
            "xsave64 rfbm=4; xrstor64 rfbm=4; xsave64 rfbm=4",
            Trip {
                save: Save::Xsave64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_YMM,
                restore_rfbm: C_YMM,
                save2_rfbm: C_YMM,
            },
        ),
        trip(
            "xsave rfbm=3; xrstor rfbm=7; xsave rfbm=3",
            Trip {
                save: Save::Xsave,
                restore: Restore::Xrstor,
                planted_bv: 0,
                save_rfbm: C_X87 | C_SSE,
                restore_rfbm: C_ALL,
                save2_rfbm: C_X87 | C_SSE,
            },
        ),
        trip(
            "xsavec64 rfbm=5; xrstor64 rfbm=7; xsavec64 rfbm=5",
            Trip {
                save: Save::Xsavec64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_X87 | C_YMM,
                restore_rfbm: C_ALL,
                save2_rfbm: C_X87 | C_YMM,
            },
        ),
        trip(
            "xsavec rfbm=2; xrstor rfbm=7; xsavec rfbm=2",
            Trip {
                save: Save::Xsavec,
                restore: Restore::Xrstor,
                planted_bv: 0,
                save_rfbm: C_SSE,
                restore_rfbm: C_ALL,
                save2_rfbm: C_SSE,
            },
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// MXCSR is not a state component, and the two save formats do not agree
/// about it.
///
/// These four bytes at +24 of the legacy region are the only part of an image
/// that no `XSTATE_BV` bit describes, and the rule that moves them is
/// different for `XSAVE`, for `XSAVEC` and for `XRSTOR`. Every case here runs
/// a request mask with **component 1 left out**, which is the only shape in
/// which the three rules can be told apart, over an image whose +24 starts at
/// the planted [`XS_PLANTED_MXCSR`] rather than at the live value — so
/// "wrote it" and "left it alone" are different bytes, and "loaded it" and
/// "did not" are different bytes at [`XS_MXCSR`].
///
/// * **`xsave64 rfbm=4` against `xsavec64 rfbm=4`** — the same mask, the same
///   sequence, and opposite answers. The standard form overwrites the planted
///   word with the live MXCSR and writes MXCSR_MASK beside it; the compacted
///   form leaves both exactly as it found them, because in that format MXCSR
///   belongs to component 1's footprint and component 1 was not asked for.
///   remu64 had one rule for both and this pair is what separated them.
/// * **`xsave64 rfbm=1` saved, `rfbm=4` restored** — the save leaves the
///   planted `0x1FA0` standing, and the restore asks for component 2 and for
///   nothing else. Whether `XRSTOR` loads MXCSR under `RFBM[2]` alone is
///   therefore the difference between `0x1FA0` and `0x1F80` at [`XS_MXCSR`].
///   Component 2 is *also* being set to its initial configuration here, since
///   the image does not carry it, which is why the second save asks only for
///   component 0.
/// * **`xsavec64 rfbm=4`, restored at `rfbm=4`** — the same question for a
///   compacted image, which is a separate answer rather than the same one:
///   the save left +24 planted, so the restore's behaviour is visible in the
///   same four bytes.
#[test]
fn mxcsr_is_not_a_state_component() {
    let cases = vec![
        trip(
            "xsavec64 rfbm=4; xrstor64 rfbm=4; xsavec64 rfbm=4",
            Trip {
                save: Save::Xsavec64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_YMM,
                restore_rfbm: C_YMM,
                save2_rfbm: C_YMM,
            },
        ),
        trip(
            "xsave64 rfbm=1; xrstor64 rfbm=4; xsave64 rfbm=1",
            Trip {
                save: Save::Xsave64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_X87,
                restore_rfbm: C_YMM,
                save2_rfbm: C_X87,
            },
        ),
        trip(
            "xsavec64 rfbm=6; xrstor64 rfbm=6; xsavec64 rfbm=6",
            Trip {
                save: Save::Xsavec64,
                restore: Restore::Xrstor64,
                planted_bv: 0,
                save_rfbm: C_SSE | C_YMM,
                restore_rfbm: C_SSE | C_YMM,
                save2_rfbm: C_SSE | C_YMM,
            },
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `XSAVE` merges `XSTATE_BV`; `XSAVEC` overwrites it. The pair of cases that
/// would fail if the two formats were confused.
///
/// The two instructions save the same three components to the same offsets —
/// at this `XCR0` the compacted and standard layouts coincide, which
/// `system.rs`'s `YMM_HI128_OFFSET` argues rather than assumes — so the header
/// is where a confusion between them shows, and these are the same sequence
/// with only the save encoding changed:
///
/// * `XSAVE64` with `RFBM = 3` over a planted `XSTATE_BV = 4` must leave
///   **7**: `(OLD AND NOT RFBM) OR (XINUSE AND RFBM)` keeps the bit nobody
///   asked about. `XCOMP_BV` must stay **zero**, because `XSAVE` does not
///   write it.
/// * `XSAVEC64` with the same mask over the same planted value must leave
///   **3** — `TO_BE_SAVED`, an overwrite, the planted bit gone — and
///   `XCOMP_BV = 0x8000_0000_0000_0003`.
///
/// So an `XSAVEC` implemented with `XSAVE`'s header code reports 7 and a zero
/// `XCOMP_BV`, and an `XSAVE` implemented with `XSAVEC`'s reports 3 and a
/// compacted one. Either way both header qwords are in the compared window and
/// both go red. The restore then asks only for the two components the image
/// really carries, which is what keeps this pair about the header rather than
/// about `XINUSE`.
#[test]
fn the_header_a_save_leaves_behind() {
    let cases = vec![
        trip(
            "xsave64 rfbm=3 merges XSTATE_BV over a planted 4",
            Trip {
                save: Save::Xsave64,
                restore: Restore::Xrstor64,
                planted_bv: C_YMM,
                save_rfbm: C_X87 | C_SSE,
                restore_rfbm: C_X87 | C_SSE,
                save2_rfbm: C_X87 | C_SSE,
            },
        ),
        trip(
            "xsavec64 rfbm=3 overwrites XSTATE_BV over a planted 4",
            Trip {
                save: Save::Xsavec64,
                restore: Restore::Xrstor64,
                planted_bv: C_YMM,
                save_rfbm: C_X87 | C_SSE,
                restore_rfbm: C_X87 | C_SSE,
                save2_rfbm: C_X87 | C_SSE,
            },
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The exemption this file owns: `XGETBV`, the one row of the family that
/// cannot have a case.
///
/// It is deliberately **one row and not the family**. The other six are
/// covered above, by this file, on this host, and what separates them from
/// this one is not difficulty: it is that `XGETBV`'s result is a value neither
/// engine computes. See `system.rs`'s `XCR0` for remu64's half of it.
pub(crate) const ORACLE_EXEMPTIONS: &[crate::census::Exemption] = &[crate::census::Exemption {
    label: "XGETBV: XCR0 is a constant on both sides, and not the same one",
    reason: "XGETBV returns XCR0, and neither engine computes it. The host's is \
             whatever its OS enabled -- measured 0xFF on this machine, which \
             has AVX-512 and MPX state turned on -- and remu64's is the \
             invented 0x7 of the three components it actually holds (see the \
             XCR0 constant in system.rs, which says so in as many words). The \
             two differ on every draw, by construction and permanently, so a \
             case comparing the result is red for a reason that is not a \
             defect and would be silenced by whoever hit it next, which is the \
             RDTSC argument. Nor is a masked comparison a way out: `xgetbv; \
             and eax, 7` is green on every host this suite can run on -- it \
             needs AVX, so its XCR0 has bits 0, 1 and 2 -- and that is exactly \
             what makes it worthless, since it discards the 29 bits where the \
             two answers differ and pins remu64's constant to this host's over \
             the three where they cannot, which is the SLDT/SMSW exemption in \
             oracle.rs verbatim. Closing this row means giving a guest a way \
             to set XCR0 -- XSETBV is CPL-0 and has no dispatch arm -- which \
             is a change to the emulator rather than to its tests. What XGETBV \
             answers *from* is covered: XCR0 is the single constant CPUID leaf \
             0x0D and every RFBM mask in this family read, and \
             tests/xsave_area_test.rs pins the three against each other. The \
             six other rows of the family are oracle-covered in xsave.rs, \
             which is where this exemption lives.",
    covers: is_xgetbv,
}];

/// Exactly one `Code`, and a predicate only because that is the shape the
/// mechanism takes: there is one encoding of `XGETBV` and this names it.
fn is_xgetbv(code: Code) -> bool {
    matches!(code, Code::Xgetbv)
}

#[cfg(test)]
mod profile_mask_controls {
    use super::*;

    #[test]
    fn each_save_declares_only_the_mask_words_its_format_and_request_write() {
        // Explicit expectation for requests 0..7, not the bit test used by trip().
        let standard = [false, false, true, true, true, true, true, true];
        let compacted = [false, false, true, true, false, false, true, true];
        for (save, writes) in [
            (Save::Xsave, standard),
            (Save::Xsave64, standard),
            (Save::Xsavec, compacted),
            (Save::Xsavec64, compacted),
        ] {
            for first in 0..=7 {
                let second = 7 - first;
                let case = trip(
                    "layout control",
                    Trip {
                        save,
                        restore: Restore::Xrstor64,
                        planted_bv: 0,
                        save_rfbm: first,
                        restore_rfbm: 0,
                        save2_rfbm: second,
                    },
                );
                let mut slots = Vec::new();
                for (pos, request) in [(XS_AREA1, first), (XS_AREA2, second)] {
                    if writes[request as usize] {
                        slots.push(
                            ((crate::STACK_OFF as i32 + pos + 28) as usize) - crate::STACK_LO,
                        );
                    }
                }
                assert_eq!(case.saved_mask_slots, slots);
            }
        }
    }
}
