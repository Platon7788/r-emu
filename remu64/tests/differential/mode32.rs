//! Can this host execute 32-bit code, in this process, on this CPU?
//!
//! # Why the question is asked at all
//!
//! Everything in this directory compares remu64 against the silicon. Nothing
//! does for `EngineMode::Mode32`: the stub runs in a 64-bit process, so the
//! instructions that exist *only* outside long mode — AAA, AAS, DAA, DAS, AAM,
//! AAD, the legacy PUSHA/POPA/BOUND forms — cannot be encoded into it at all,
//! and remu64's 32-bit behaviour is checked only by tests its own implementer
//! wrote. That is the exact single-source-of-truth arrangement the ADC
//! carry-out bug survived.
//!
//! The way out does not need a second process or a second emulator. An x86-64
//! CPU still has **compatibility mode**, and a 64-bit process can far-jump into
//! a 32-bit code segment, run genuine 32-bit instructions, and `retf` back. The
//! only thing it needs from the operating system is a descriptor to jump
//! through — on Windows that is `KGDT64_R3_CMCODE`, selector `0x23`, the
//! segment WOW64 runs 32-bit user code in.
//!
//! This module answers the one question that has to be settled before any of
//! that is attempted: **does this host actually offer such a descriptor?** A
//! far jump through a selector that is absent, or that is present but describes
//! a 64-bit or a data segment, is a fault inside the stub — which takes the
//! whole test process down rather than failing a test, the same hazard as a
//! faulting DIV. So it is checked first, from a descriptor read, and never
//! discovered by jumping.
//!
//! # The shape
//!
//! Deliberately the one `avx.rs` already uses, down to the names: a detection
//! (`lar`), a pure decision over what it found (`is_mode32_code_segment`), a
//! skip that is *counted* rather than merely printed (`mode32_check`), and an
//! opt-in — `REMU64_REQUIRE_MODE32=1` — that turns the skip into a panic naming
//! the test. `cargo xtask gate` sets it, because a gate that goes green having
//! skipped an oracle is the thing this project most needs not to believe.

#![cfg(test)]

use std::arch::asm;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::{Code, Decoder, DecoderOptions};

/// The selector a compatibility-mode excursion far-jumps through: Windows'
/// user-mode 32-bit code segment, `KGDT64_R3_CMCODE`.
///
/// Measured on the development host as access rights `0x00cffb00` — `S=1`,
/// code, DPL=3, `L=0`, `D/B=1`.
pub(crate) const COMPAT32_CS: u16 = 0x23;

/// How many of this binary's tests have skipped for want of a 32-bit code
/// segment. Nothing downstream reads it at runtime — it exists so a skip is
/// countable rather than only an `eprintln!` that `cargo test` swallows for a
/// passing test. See `REMU64_REQUIRE_MODE32` on `mode32_check` for the loud
/// alternative.
static MODE32_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// `LAR selector`: the descriptor's access-rights dword, or `None` when the
/// processor will not read it — an invalid selector, one past the table's
/// limit, one whose descriptor is not present, or one whose DPL puts it out of
/// reach at this privilege level.
///
/// **`LAR` reports *success* by setting ZF.** It is read here with `setz`, and
/// that polarity is the one mistake this function invites: read with `setnz`,
/// every readable descriptor comes back `None`, `host_supports_mode32` answers
/// `false` on a host that is perfectly capable, and the whole Mode32 oracle
/// disappears behind a skip that looks exactly like a pass.
/// `lar_reports_success_by_setting_zf` below pins it against two descriptors
/// this process is provably using right now.
///
/// `LAR` does not fault on a bad selector — it clears ZF and leaves the
/// destination alone — so every selector below is safe to ask about. The
/// destination is seeded to 0 and passed as `inout` for that reason: on a
/// failure the instruction writes nothing, and reading back an untouched `out`
/// register would be reading a value the assembly never produced.
fn lar(selector: u16) -> Option<u32> {
    let mut rights: u32 = 0;
    let readable: u8;
    // SAFETY: `tests/` is exempt from the workspace's `unsafe` ban precisely so
    // the oracle can ask the machine directly. LAR reads a descriptor table
    // entry and writes ZF and its destination register; it touches no memory,
    // no stack, and no other architectural state.
    unsafe {
        asm!(
            "lar {rights:e}, {selector:e}",
            "setz {readable}",
            rights = inout(reg) rights,
            selector = in(reg) selector as u32,
            readable = out(reg_byte) readable,
            options(nomem, nostack),
        );
    }
    (readable != 0).then_some(rights)
}

/// The selectors this process is executing with, read straight out of the
/// segment registers.
///
/// They are the test material for the negative cases: whatever a platform
/// numbers them, a 64-bit process's own CS is a code segment with `L=1`, and
/// its own SS is a data segment — two descriptors that are certainly present
/// and that `is_mode32_code_segment` must certainly reject, on any host, with
/// no hard-coded selector number to go stale.
fn current_cs() -> u16 {
    let cs: u16;
    // SAFETY: a register-to-register read of CS. No memory, no flags.
    unsafe {
        asm!("mov {cs:x}, cs", cs = out(reg) cs, options(nomem, nostack, preserves_flags));
    }
    cs
}

fn current_ss() -> u16 {
    let ss: u16;
    // SAFETY: as `current_cs`.
    unsafe {
        asm!("mov {ss:x}, ss", ss = out(reg) ss, options(nomem, nostack, preserves_flags));
    }
    ss
}

/// Whether `rights` describes a segment a compatibility-mode excursion can
/// far-jump into.
///
/// Four requirements, and each one is a way the excursion fails rather than a
/// box to tick:
///
/// - **`S=1`** (bit 12) — a system descriptor at this selector is a TSS, an
///   LDT or a gate, and a far jump through one is not an excursion.
/// - **code** (bit 11, within `S=1`) — jumping into a data segment is a #GP.
/// - **`L=0`** (bit 21) — an `L=1` segment is 64-bit code, which is the mode
///   the process is already in, so the excursion would prove nothing and the
///   32-bit-only opcodes would still be undefined.
/// - **`D/B=1`** (bit 22) — with `L=0` and `D/B=0` this is a *16-bit* segment;
///   the same bytes decode as something else entirely there.
///
/// Presence is `rights.is_some()`, not bit 15: `LAR` succeeds only for a
/// descriptor that is present and reachable at the current privilege level, so
/// re-testing the P bit here would be a condition that cannot be false.
fn is_mode32_code_segment(rights: Option<u32>) -> bool {
    let Some(rights) = rights else {
        return false;
    };
    let bit = |n: u32| rights & (1 << n) != 0;
    bit(12) && bit(11) && !bit(21) && bit(22)
}

/// Whether this machine can run a 32-bit excursion at all.
pub(crate) fn host_supports_mode32() -> bool {
    mode32_check(
        is_mode32_code_segment(lar(COMPAT32_CS)),
        std::env::var("REMU64_REQUIRE_MODE32").as_deref() == Ok("1"),
    )
}

/// Assemble at bitness 32 and check that every `Code` the case is about is in
/// the blob. The one definition for every Mode32 roster — `x87_mode32.rs`,
/// `mode32_residue.rs` and `mode32_blind.rs` all import it from here — for
/// the same reason in each: a blob built by the 64-bit assembler would hand
/// both engines bytes that mean something else, and they would agree about
/// it. Its ModRM for `[rsp+disp]` is a different SIB and its `Code`s come
/// back as the 64-bit variants, and that is the one way a Mode32 roster fails
/// silently.
///
/// Weaker than `stack32::verify_codes32`, which pins the whole decode, and
/// deliberately: the x87 rosters are ten- and twenty-instruction sequences
/// whose scaffolding — the control-word stores, the erasures, the witness
/// tails — is not what the case claims, and a hand-written list of thirty
/// `Code`s per case is a second thing to keep in step rather than a second
/// check. What the two forms guard against is the same and is guarded here:
/// that the bytes are **32-bit code** and that the encoding under test is one
/// of them.
///
/// One definition since the 2026-09-18 hygiene pass; `x87_mode32.rs` and
/// `mode32_residue.rs` each carried their own. The x87 copy also summed the
/// decoded lengths against `bytes.len()`, which cannot differ once every
/// decode is non-`INVALID` — the loop runs to the end of the blob and a valid
/// instruction's `len()` is what it consumed — so nothing was lost in keeping
/// the shorter body.
pub(crate) fn subject32(bytes: &[u8], name: &str, subjects: &[Code]) {
    let mut decoder = Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE);
    let mut seen = Vec::new();
    while decoder.can_decode() {
        let insn = decoder.decode();
        assert!(
            !insn.is_invalid(),
            "{name}: byte {} of the blob does not decode as 32-bit code",
            insn.ip()
        );
        seen.push(insn.code());
    }
    for subject in subjects {
        assert!(
            seen.contains(subject),
            "{name}: {subject:?} is not in the blob, which decodes as {seen:?}"
        );
    }
}

/// The decision behind `host_supports_mode32`, taking both inputs as arguments
/// so the strict-mode panic can be exercised by a unit test on a host that
/// *has* the segment — there is otherwise no way to prove that path works
/// without a machine that genuinely lacks it.
///
/// The default (`strict = false`) is a quiet, harmless skip: a contributor on a
/// host whose OS hands out no 32-bit code segment should see clean `ok`s, not
/// spurious red. But a skip and a real pass produce the identical `ok` in
/// `cargo test`'s default output, which stops being harmless the moment
/// something depends on these comparisons having actually run — a change to
/// remu64's Mode32 path can only be trusted by this directory if this
/// directory ran it. `REMU64_REQUIRE_MODE32=1` is the opt-in for whoever needs
/// that proof, and `cargo xtask gate` is whoever. Same shape, and the same
/// reasoning, as `REMU64_REQUIRE_AVX` in `avx.rs`.
fn mode32_check(segment_present: bool, strict: bool) -> bool {
    if segment_present {
        return true;
    }
    MODE32_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_MODE32=1 but this host offers no 32-bit user code \
             segment at selector {COMPAT32_CS:#x}: the compatibility-mode \
             comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host has no 32-bit code segment at selector \
         {COMPAT32_CS:#x}, so a compatibility-mode excursion cannot be made"
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The access rights this host reports for `COMPAT32_CS`, and the base for
    /// the mutations below. Each one clears or sets exactly one bit of a
    /// descriptor that is otherwise the real thing, so a requirement dropped
    /// from `is_mode32_code_segment` fails exactly one of these and names
    /// itself.
    const MODE32_RIGHTS: u32 = 0x00cf_fb00;

    #[test]
    fn a_32bit_user_code_descriptor_is_accepted() {
        assert!(is_mode32_code_segment(Some(MODE32_RIGHTS)));
    }

    /// The absent case. `LAR` failed, so there are no rights to inspect, and
    /// the register it would have written holds nothing the instruction put
    /// there — the check must not look at it.
    #[test]
    fn a_descriptor_lar_could_not_read_is_rejected() {
        assert!(!is_mode32_code_segment(None));
    }

    /// `L=1`: a 64-bit code segment. Present, executable, DPL 3 — and useless,
    /// because it is the mode the process is already in.
    #[test]
    fn a_64bit_code_descriptor_is_rejected() {
        assert!(!is_mode32_code_segment(Some(MODE32_RIGHTS | 1 << 21)));
    }

    /// `D/B=0` with `L=0`: a 16-bit segment, where the bytes under test decode
    /// as different instructions than the case that assembled them intended.
    #[test]
    fn a_16bit_code_descriptor_is_rejected() {
        assert!(!is_mode32_code_segment(Some(MODE32_RIGHTS & !(1 << 22))));
    }

    /// Bit 11 clear: a data segment. Far-jumping into one is a #GP, which
    /// inside the stub is a dead process rather than a failed test.
    #[test]
    fn a_data_descriptor_is_rejected() {
        assert!(!is_mode32_code_segment(Some(MODE32_RIGHTS & !(1 << 11))));
    }

    /// `S=0`: a system descriptor — a TSS, an LDT, a call gate. The type field
    /// means something else entirely there, and `0xB` in it does not mean
    /// "code".
    #[test]
    fn a_system_descriptor_is_rejected() {
        assert!(!is_mode32_code_segment(Some(MODE32_RIGHTS & !(1 << 12))));
    }

    /// The polarity, against hardware rather than against a constant.
    ///
    /// This process is executing *through* its CS and pushing through its SS,
    /// so both descriptors are readable by construction on every host this
    /// module compiles for; a selector well past any plausible GDT limit is
    /// readable on none. Swap the `setz` in `lar` for `setnz` and both
    /// assertions fail — which is the point, because that swap otherwise
    /// presents as a quiet, permanent skip.
    #[test]
    fn lar_reports_success_by_setting_zf() {
        assert!(
            lar(current_cs()).is_some(),
            "the code segment this process is running in must be readable"
        );
        assert!(
            lar(current_ss()).is_some(),
            "the stack segment this process is pushing through must be readable"
        );
        assert!(
            lar(0xfff8).is_none(),
            "selector 0xfff8 is past the descriptor table limit and cannot be read"
        );
    }

    /// The two negative cases the host can supply for real: its own 64-bit code
    /// segment and its own data segment, both present, neither one somewhere a
    /// 32-bit excursion may go.
    ///
    /// This is the assertion that a check which can only answer `true` would
    /// fail — and it is hardware, not a hand-written bit pattern: whatever the
    /// running descriptors say, these two are what the excursion must refuse.
    #[test]
    fn the_segments_this_process_already_runs_in_are_rejected() {
        assert!(
            !is_mode32_code_segment(lar(current_cs())),
            "this process runs in 64-bit mode, so its own CS is an L=1 segment"
        );
        assert!(
            !is_mode32_code_segment(lar(current_ss())),
            "SS names a data segment, which is not somewhere code may be entered"
        );
    }

    /// The path a host without the segment would take with the opt-in set — the
    /// one thing this file cannot otherwise prove on a host that has it.
    ///
    /// `MODE32_SKIPPED` is process-global and `cargo test` runs this binary's
    /// tests in parallel, so an exact `before + 1` would race whichever sibling
    /// lands between the two reads. `>` is the invariant this call owns: its
    /// own skip is counted before the panic, however many others land alongside.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = MODE32_SKIPPED.load(Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| mode32_check(false, true));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            MODE32_SKIPPED.load(Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no segment, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!mode32_check(false, false));
    }

    /// The opt-in must never fire when the segment is actually there.
    #[test]
    fn a_present_segment_short_circuits_before_the_strict_check() {
        assert!(mode32_check(true, true));
    }

    /// The composition, on whatever host is running the suite.
    ///
    /// It is not a claim that the answer is `true` — a host without the segment
    /// is entitled to `false`, and `REMU64_REQUIRE_MODE32=1` is what makes that
    /// loud instead of quiet. What it owns is the wiring: that
    /// `host_supports_mode32` asks about the selector the excursion will
    /// actually jump through, and decides with the same rules tested above.
    /// Pointed at a different selector — the running CS, say, which is the
    /// nearest wrong answer — it disagrees here.
    #[test]
    fn the_host_answer_is_read_from_the_excursion_selector() {
        assert_eq!(
            host_supports_mode32(),
            is_mode32_code_segment(lar(COMPAT32_CS))
        );
    }
}
