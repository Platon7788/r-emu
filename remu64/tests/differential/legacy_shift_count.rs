//! **The memory shape of the legacy SSE scalar-count shifts** — the eight
//! `P{SLL,SRL,SRA}{W,D,Q} xmm, xmm/m128` rows with the count in memory, against
//! hardware. Sister of `vex_shift_count.rs`, which carries the argument for the
//! shape; this file carries only what differs: the reader is
//! `packed_misc.rs::packed_shift_count`, one function for all eight, so one
//! wrong-half read there is eight red rows here and none in the VEX file.
//!
//! # What differs from the VEX file
//!
//! - **The reader.** The VEX rows go through `avx2_integer.rs`'s
//!   `read_vex_shift_count`; these go through `packed_shift_count`, whose
//!   `OpKind::Memory` arm is `self.read_memory_128(addr)? as u64`. Two
//!   readers, two places to take the wrong half, and until this file the
//!   second had no hardware row with the count in memory at all: `packed.rs`'s
//!   register-count rows (`psllw xmm0, xmm1`) go through the `OpKind::Register`
//!   arm and never touch it.
//! - **One width.** The legacy forms are `xmm` only, so the roster is eight
//!   rows and not sixteen, and the roster test pins the number of
//!   handlers calling the shared shifter to eight rather than doubling it.
//! - **`PSRAQ` is absent** on purpose: it is an AVX-512 mnemonic with no
//!   legacy encoding, so there is nothing for this file to compare.
//! - **`.wide()` still applies**, for the reason `legacy_sse_wide.rs` gives:
//!   every handler here writes through `try_write_xmm_legacy`, which is the
//!   promise that `YMM0[255:128]` survives, and a wide case is what checks it.
//!   It costs the same `host_has_avx` gate every other wide case pays for the
//!   stub's own transfer.
//!
//! The distribution argument is the VEX file's and is not re-derived here:
//! `Case::packed(name, lanes, blob).zeroing(COUNT + 1, 15).wide()` leaves the
//! count as one uniform byte at `[rsp+COUNT]` with the high quadword zero, so a
//! count is in range on 15, 31 or 63 draws in 256 and a read from the wrong
//! half returns `0` against it. Under the same injection the VEX file names —
//! `Ok((self.read_memory_128(addr)? >> 64) as u64)` in `packed_shift_count`'s
//! memory arm — all eight rows went red in one run of 320 draws: six at
//! iteration 0, `psrld` at 1 and `psllq` at 2, each with hardware zero
//! against a remu64 result that had not shifted at all. The two late ones
//! are what the distribution allows: a draw whose count byte is `0`, or whose
//! destination is `gen_xmm`'s all-zero arm, is one the injection cannot
//! change, and the name-keyed stream hands `psrld` one such draw first and
//! `psllq` two. Not a weakness of the shape — under this injection a row
//! agrees only on draws where the count byte is `0` or the destination is
//! all-zero (or, for the two arithmetic rows, all-ones — a fixed point of a
//! sign-filling shift, one draw in eight from `gen_xmm`), and it cannot stay
//! green for 320 of them; a per-row "iteration 0" is not the claim here.
//!
//! # What this adds to the census
//!
//! Nothing to the covered set: all eight `Code`s are covered solo by
//! `packed.rs::packed_shift`'s register-count rows, which are the *same*
//! `Code` with `mod=11`. What these are is a second **blob** per `Code` — the
//! memory-count shape — and the number that moves is
//! `TWIN_PROBE_EXECUTIONS_FLOOR`: eight rows with a `CODE32` twin, each asked
//! with one more blob.

#![cfg(test)]

use std::collections::BTreeSet;

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions};

use crate::avx::host_has_avx;
use crate::{Case, Harness, X87_SRC_A, asm};

/// Where the count lives: the same slot `vex_shift_count.rs` uses. Byte 0
/// keeps the harness's drawn noise; bytes 1..=15 are zeroed after the draw.
const COUNT: i32 = X87_SRC_A;

/// One roster entry: the case and the encoding it claims to be.
struct Form {
    case: Case,
    code: Code,
}

/// A row: the count byte at `[rsp+COUNT]`, the destination and source in
/// XMM0, and the upper half of YMM0 seeded and compared.
fn row(name: &str, lanes: u32, code: Code, bytes: Vec<u8>) -> Form {
    Form {
        case: Case::packed(name, lanes, bytes)
            .zeroing(COUNT + 1, 15)
            .wide(),
        code,
    }
}

/// The eight rows, in the order `packed_misc.rs` defines the handlers.
///
/// The test below binds these codes to the actual callers of the shared shifter.
fn roster() -> Vec<Form> {
    let m = xmmword_ptr(rsp + COUNT);
    vec![
        row(
            "psllw xmm count m128",
            16,
            Code::Psllw_xmm_xmmm128,
            asm(|a| a.psllw(xmm0, m)),
        ),
        row(
            "pslld xmm count m128",
            32,
            Code::Pslld_xmm_xmmm128,
            asm(|a| a.pslld(xmm0, m)),
        ),
        row(
            "psllq xmm count m128",
            64,
            Code::Psllq_xmm_xmmm128,
            asm(|a| a.psllq(xmm0, m)),
        ),
        row(
            "psrlw xmm count m128",
            16,
            Code::Psrlw_xmm_xmmm128,
            asm(|a| a.psrlw(xmm0, m)),
        ),
        row(
            "psrld xmm count m128",
            32,
            Code::Psrld_xmm_xmmm128,
            asm(|a| a.psrld(xmm0, m)),
        ),
        row(
            "psrlq xmm count m128",
            64,
            Code::Psrlq_xmm_xmmm128,
            asm(|a| a.psrlq(xmm0, m)),
        ),
        row(
            "psraw xmm count m128",
            16,
            Code::Psraw_xmm_xmmm128,
            asm(|a| a.psraw(xmm0, m)),
        ),
        row(
            "psrad xmm count m128",
            32,
            Code::Psrad_xmm_xmmm128,
            asm(|a| a.psrad(xmm0, m)),
        ),
    ]
}

/// Check both edges of the current implementation: the instruction handlers
/// call the shared shifter, and only that shifter reads the count. Compare
/// caller identities, not just totals: replacing one handler with a second
/// call from another must not pass. Search all sibling instruction modules.
fn callers() -> (Vec<String>, Vec<String>) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/engine/instructions");
    let mut shifter = Vec::new();
    let mut reader = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read the engine instruction directory") {
        let path = entry.expect("read directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("read engine instruction source");
        let mut owner = None;
        for line in text.lines() {
            let code = line.split("//").next().unwrap();
            if let Some((_, sig)) = code.split_once("fn ")
                && let Some((name, _)) = sig.split_once('(')
            {
                owner = Some(name.trim());
            }
            for (method, found) in [
                ("self.execute_packed_shift(", &mut shifter),
                ("self.packed_shift_count(", &mut reader),
            ] {
                for _ in code.match_indices(method) {
                    found.push(owner.expect("method call outside function").to_owned());
                }
            }
        }
    }
    shifter.sort();
    reader.sort();
    (shifter, reader)
}

/// Architectural roster: legacy has no packed arithmetic right shift of qwords.
const SERVED: usize = 8;

/// The eight rows against hardware. AVX is what the wide stub needs, not
/// what the instruction under test needs.
#[test]
fn the_legacy_forms_read_their_count_from_memory() {
    if !host_has_avx() {
        return;
    }
    let forms = roster();
    assert_eq!(forms.len(), SERVED);
    let mut h = Harness::new();
    h.run_all(forms.into_iter().map(|f| f.case).collect());
    h.finish();
}

/// Each memory-count mnemonic has one distinct native row and one real
/// handler calling the shared shifter; the shared shifter still uses the reader.
#[test]
fn the_roster_is_the_eight_rows_the_reader_serves() {
    let forms = roster();
    assert_eq!(forms.len(), SERVED);
    let (handlers, readers) = callers();
    let mut expected: Vec<_> = forms
        .iter()
        .map(|f| format!("execute_{:?}", f.code.mnemonic()).to_ascii_lowercase())
        .collect();
    expected.sort();
    assert_eq!(
        handlers, expected,
        "legacy shift handlers calling the shared shifter"
    );
    assert_eq!(
        readers,
        ["execute_packed_shift"],
        "callers of the shared count reader"
    );
    let claimed: BTreeSet<Code> = forms.iter().map(|f| f.code).collect();
    assert_eq!(claimed.len(), forms.len(), "a Code is claimed twice");

    let mut wrong = Vec::new();
    for form in &forms {
        let mut decoder = Decoder::with_ip(64, &form.case.insn, 0x1000, DecoderOptions::NONE);
        let inst = decoder.decode();
        if inst.len() != form.case.insn.len() {
            wrong.push(format!(
                "  {}: the blob is more than one instruction",
                form.case.name
            ));
        }
        if inst.code() != form.code {
            wrong.push(format!(
                "  {}: claims {:?} but assembles to {:?}",
                form.case.name,
                form.code,
                inst.code()
            ));
        }
        if inst.op_kind(1) != iced_x86::OpKind::Memory {
            wrong.push(format!(
                "  {}: the count operand is {:?}, not memory -- this is packed.rs's row, not this file's",
                form.case.name,
                inst.op_kind(1)
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// No two rows share a name (`seed_for` keys the RNG stream on it), and no name
/// here is one `packed.rs` already uses for the register-count shape.
#[test]
fn no_two_cases_share_a_name() {
    let mut seen = BTreeSet::new();
    for f in roster() {
        assert!(
            seen.insert(f.case.name.clone()),
            "{} appears twice",
            f.case.name
        );
        assert!(
            f.case.name.ends_with(" count m128"),
            "{}: every name here spells the memory shape, so it cannot collide with packed.rs's `psllw xmm`",
            f.case.name
        );
    }
}

/// The zeroed window is bytes 1..=15 of the sixteen the blob reads: the count
/// byte is left alone, and the high quadword — the one a wrong-half read
/// returns — is inside the window.
#[test]
fn the_count_is_one_byte_and_the_other_half_is_zero() {
    for f in roster() {
        assert_eq!(f.case.zeroed, vec![(COUNT + 1, 15)], "{}", f.case.name);
        let mut decoder = Decoder::with_ip(64, &f.case.insn, 0x1000, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(
            inst.memory_displacement64() as i64 as i32,
            COUNT,
            "{}",
            f.case.name
        );
        assert_eq!(inst.memory_size().size(), 16, "{}", f.case.name);
    }
}
