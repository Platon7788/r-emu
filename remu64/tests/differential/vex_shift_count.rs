//! **The memory shape of the VEX scalar-count shifts** — the sixteen `Code`s
//! whose count is `xmm/m128`, run with the count *in memory*, against hardware.
//!
//! # What this is not: the defect the plan named
//!
//! The 2026-09-17 plan sent this file out to catch a live defect:
//! "`execute_vex_shift` reads its count operand with
//! `convert_register(inst.op_register(1))`, which is `Register::None` when
//! operand 1 is memory". Measured before anything was written, that is not
//! what the tree does and has not been for eleven days. The count is operand
//! 2, and `read_vex_shift_count` has had an `OpKind::Memory` arm since the
//! handler was born (`200958d`). The `op_register(1)` line the plan remembered
//! was the **source** slot, which is memory only in the twenty **EVEX
//! shift-by-imm8** encodings; `52b1ae1` fixed it and rostered those twenty in
//! `evex_forms.rs::MEM_SOURCE_ROSTER`. So the "twenty" of the old plan were
//! those, already covered, and the count rows below are sixteen, not twenty:
//! eight mnemonics through `execute_vex_shift` at xmm and ymm. `VPSLLDQ` and
//! `VPSRLDQ` go through `execute_vex_byte_shift`, which takes an imm8 count and
//! nothing else, so they have no memory-count row.
//!
//! The plan's Step 1 case — `vpsllw xmm0, xmm1, [rsp+X87_SRC_A]` through
//! `.from_memory().wide()` — ran green, and that was the finding. What the
//! rest of this header is about is what was measured next.
//!
//! # Why `.from_memory()` cannot see a wrong-half count read
//!
//! A memory arm has one class of defect that is its own: reading the wrong
//! bytes — wrong address, wrong width, wrong half. The smallest member of that
//! class, injected into `read_vex_shift_count`, is the count taken from the
//! **high** quadword of the `m128` instead of the low one:
//!
//! ```text
//! Ok((self.read_memory_128(addr)? >> 64) as u64)
//! ```
//!
//! The plan's shape stayed green under it at 320 draws and at 20,000. Not for
//! want of draws — by the distribution. `.from_memory()` plants the drawn XMM0
//! at `X87_SRC_A`, and a `Case::new` draws it at `DEFAULT_LANES = 8`:
//! `gen_xmm` gives all-zero (1/8), all-ones (1/8), eight `lane_edge(8)` bytes
//! per quadword (4/8), or uniform noise (2/8). For the injection to change the
//! compared state the two quadwords have to *differ as counts* — one below the
//! lane width, the other not — and a `lane_edge(8)` quadword is below 16 only
//! when seven of its eight bytes drew `0`, which is `(1/12)^7`. Every other
//! arm gives quadwords that are equal or both saturating. So on essentially
//! every draw the count is 0 or ≥ 16 in *both* halves, and a handler reading
//! either half computes the same thing. A test that cannot fail, in the sense
//! of rule 4.
//!
//! `shape_equivalence.rs` — the instrument that *does* compare all sixteen of
//! these rows in every shape — had the same hole at the same draw, measured
//! the same way (every test green under the injection, all sixteen rows
//! `failures=0`), and its `draw` now carries an in-range count on every other
//! draw of a scalar-count shift row, with a tally that says so. See
//! `scalar_count_width` there.
//!
//! # Why this shape can
//!
//! Every row here is `Case::packed(name, lanes, blob).zeroing(COUNT + 1, 15).wide()`
//! with no `.from_memory()`. The blob addresses its count at `[rsp+COUNT]`,
//! the harness fills that slot with its per-draw uniform stack noise, and the
//! `zeroing` constraint then clears bytes 1..=15 of the sixteen — leaving the
//! count confined to one uniform byte and the high quadword **zero**. So:
//!
//! - the count is uniform in `0..=255`: in range for a word shift on 15 of 256
//!   draws, for a dword shift on 31, for a qword shift on 63, and saturating on
//!   the rest — `P(no in-range count in 320 draws) ≈ 3e-9` at the narrowest
//!   width;
//! - a read from the wrong half is a count of **0** against a real count, which
//!   differs on 255 of 256 draws.
//!
//! Under the same injection this shape diverged at **iteration 0**, in the
//! same run in which the plan's shape passed. `Case::zeroing` exists for
//! exactly this — its doc: "so a case can be a single instruction and still
//! control a structure that instruction reads out of memory" — which is why
//! the blob is the one instruction and no `mov` scaffolding puts these rows
//! into the census's sequence-only column.
//!
//! `Case::packed` rather than `Case::new`, at the mnemonic's own lane width:
//! the source register XMM1 is then drawn at the lane edges the shift moves,
//! and the packed tally holds the row to having produced unequal lanes and
//! more than one result — which a count that only ever saturated could not.
//!
//! # What this adds to the census
//!
//! Nothing to the covered set: all sixteen `Code`s are covered solo by
//! `avx.rs::wide_avx2_integer_shift_scalar`'s register-count rows, which are
//! the *same* `Code` with `mod=11`. What these are is a second **blob** per
//! `Code` — the memory-count shape — and the number that moves is
//! `TWIN_PROBE_EXECUTIONS_FLOOR`: sixteen rows with a `CODE32` twin, each
//! asked with one more blob, "the same rows, asked harder".

#![cfg(test)]

use std::collections::BTreeSet;

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions, OpCodeOperandKind};

use crate::avx::host_has_avx;
use crate::vex_vector_forms::host_has_avx2;
use crate::{Case, Harness, X87_SRC_A, asm};

/// Where the count lives: the same 32-byte-aligned slot the memory-source
/// rosters use, so nothing about the address is new. Byte 0 keeps the
/// harness's drawn noise; bytes 1..=15 are zeroed after the draw.
const COUNT: i32 = X87_SRC_A;

/// One roster entry: the case and the encoding it claims to be.
struct Form {
    case: Case,
    code: Code,
}

/// A row: the count byte at `[rsp+COUNT]`, the source in XMM1/YMM1, the result
/// in XMM0/YMM0, and the upper halves seeded and compared.
fn row(name: &str, lanes: u32, code: Code, bytes: Vec<u8>) -> Form {
    Form {
        case: Case::packed(name, lanes, bytes)
            .zeroing(COUNT + 1, 15)
            .wide(),
        code,
    }
}

/// The sixteen rows, in the order `avx2_integer.rs` dispatches them.
///
/// Derived from the handler rather than from the plan — this is the output of
/// `grep -n "execute_vex_shift(inst" remu64/src/engine/instructions/avx2_integer.rs`
/// on 2026-09-17, eight lines, each with an xmm and a ymm VEX form whose
/// count operand is `xmm/m128`. [`the_roster_is_two_rows_per_mnemonic_the_handler_dispatches`]
/// holds the file to that count, so a ninth mnemonic routed through
/// `execute_vex_shift` without a row here goes red by number.
fn roster() -> Vec<Form> {
    let m = xmmword_ptr(rsp + COUNT);
    vec![
        row(
            "vpsllw xmm count m128",
            16,
            Code::VEX_Vpsllw_xmm_xmm_xmmm128,
            asm(|a| a.vpsllw(xmm0, xmm1, m)),
        ),
        row(
            "vpsllw ymm count m128",
            16,
            Code::VEX_Vpsllw_ymm_ymm_xmmm128,
            asm(|a| a.vpsllw(ymm0, ymm1, m)),
        ),
        row(
            "vpslld xmm count m128",
            32,
            Code::VEX_Vpslld_xmm_xmm_xmmm128,
            asm(|a| a.vpslld(xmm0, xmm1, m)),
        ),
        row(
            "vpslld ymm count m128",
            32,
            Code::VEX_Vpslld_ymm_ymm_xmmm128,
            asm(|a| a.vpslld(ymm0, ymm1, m)),
        ),
        row(
            "vpsllq xmm count m128",
            64,
            Code::VEX_Vpsllq_xmm_xmm_xmmm128,
            asm(|a| a.vpsllq(xmm0, xmm1, m)),
        ),
        row(
            "vpsllq ymm count m128",
            64,
            Code::VEX_Vpsllq_ymm_ymm_xmmm128,
            asm(|a| a.vpsllq(ymm0, ymm1, m)),
        ),
        row(
            "vpsrlw xmm count m128",
            16,
            Code::VEX_Vpsrlw_xmm_xmm_xmmm128,
            asm(|a| a.vpsrlw(xmm0, xmm1, m)),
        ),
        row(
            "vpsrlw ymm count m128",
            16,
            Code::VEX_Vpsrlw_ymm_ymm_xmmm128,
            asm(|a| a.vpsrlw(ymm0, ymm1, m)),
        ),
        row(
            "vpsrld xmm count m128",
            32,
            Code::VEX_Vpsrld_xmm_xmm_xmmm128,
            asm(|a| a.vpsrld(xmm0, xmm1, m)),
        ),
        row(
            "vpsrld ymm count m128",
            32,
            Code::VEX_Vpsrld_ymm_ymm_xmmm128,
            asm(|a| a.vpsrld(ymm0, ymm1, m)),
        ),
        row(
            "vpsrlq xmm count m128",
            64,
            Code::VEX_Vpsrlq_xmm_xmm_xmmm128,
            asm(|a| a.vpsrlq(xmm0, xmm1, m)),
        ),
        row(
            "vpsrlq ymm count m128",
            64,
            Code::VEX_Vpsrlq_ymm_ymm_xmmm128,
            asm(|a| a.vpsrlq(ymm0, ymm1, m)),
        ),
        row(
            "vpsraw xmm count m128",
            16,
            Code::VEX_Vpsraw_xmm_xmm_xmmm128,
            asm(|a| a.vpsraw(xmm0, xmm1, m)),
        ),
        row(
            "vpsraw ymm count m128",
            16,
            Code::VEX_Vpsraw_ymm_ymm_xmmm128,
            asm(|a| a.vpsraw(ymm0, ymm1, m)),
        ),
        row(
            "vpsrad xmm count m128",
            32,
            Code::VEX_Vpsrad_xmm_xmm_xmmm128,
            asm(|a| a.vpsrad(xmm0, xmm1, m)),
        ),
        row(
            "vpsrad ymm count m128",
            32,
            Code::VEX_Vpsrad_ymm_ymm_xmmm128,
            asm(|a| a.vpsrad(ymm0, ymm1, m)),
        ),
    ]
}

/// The mnemonics the engine routes through `execute_vex_shift`, **counted in
/// the engine's own source at test time**: every `execute_vex_shift(inst` call
/// site across `remu64/src/engine/instructions/*.rs`, comment lines excluded.
///
/// The whole directory rather than `avx2_integer.rs` alone, where the eight
/// live today: a call site that moved to a sibling file would otherwise leave
/// a fixed-file count reading zero, and a count of zero is what a renamed
/// helper reads too — which is why [`the_roster_is_two_rows_per_mnemonic_the_handler_dispatches`]
/// also pins the count itself to eight and names the file. Same pattern as
/// `legacy_sse_wide.rs`'s `every_legacy_write_family_has_a_representative`.
///
/// A literal `16` here was the first version of this file, and it could not
/// go red for the thing its doc promised: nothing read the handler, so a
/// ninth mnemonic routed through `execute_vex_shift` left the test green.
fn dispatched_mnemonics() -> usize {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/engine/instructions");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).expect("read the engine instruction directory") {
        let path = entry.expect("a directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read an engine source file");
        count += text
            .lines()
            .map(str::trim_start)
            .filter(|line| !line.starts_with("//") && line.contains("execute_vex_shift(inst"))
            .count();
    }
    count
}

/// The eight mnemonics [`dispatched_mnemonics`] was built against. A count
/// that moves either way is a red test with the file name in the message.
const DISPATCHED: usize = 8;

/// Whether the row's destination is a YMM register, read off the encoding's
/// operand table rather than sniffed out of its name.
fn is_ymm(code: Code) -> bool {
    code.op_code().op_kinds()[0] == OpCodeOperandKind::ymm_reg
}

fn run(forms: Vec<Form>) {
    let mut h = Harness::new();
    h.run_all(forms.into_iter().map(|f| f.case).collect());
    h.finish();
}

/// The eight VEX.128 rows: AVX is enough.
#[test]
fn the_xmm_forms_read_their_count_from_memory() {
    if !host_has_avx() {
        return;
    }
    let forms: Vec<Form> = roster().into_iter().filter(|f| !is_ymm(f.code)).collect();
    assert_eq!(forms.len(), DISPATCHED);
    run(forms);
}

/// The eight VEX.256 rows: the 256-bit integer shifts are AVX2.
#[test]
fn the_ymm_forms_read_their_count_from_memory() {
    if !host_has_avx() || !host_has_avx2() {
        return;
    }
    let forms: Vec<Form> = roster().into_iter().filter(|f| is_ymm(f.code)).collect();
    assert_eq!(forms.len(), DISPATCHED);
    run(forms);
}

/// Two rows per mnemonic the engine routes through `execute_vex_shift` — the
/// count taken from the engine's source, not from this file — each a distinct
/// encoding, each assembling to the `Code` it claims, each with its count
/// operand in memory.
///
/// Two assertions on the count, in both directions: the roster must be twice
/// what the engine dispatches, so a ninth call site without a pair of rows
/// here is red; and what the engine dispatches must be eight, so a call site
/// removed, or the helper renamed so that the scan matches nothing, is red
/// with the file named rather than a roster that quietly shrank to match.
#[test]
fn the_roster_is_two_rows_per_mnemonic_the_handler_dispatches() {
    let dispatched = dispatched_mnemonics();
    assert_eq!(
        dispatched, DISPATCHED,
        "remu64/src/engine/instructions/*.rs has {dispatched} `execute_vex_shift(inst` call sites, not {DISPATCHED}: a scalar-count shift mnemonic was added or removed there, or the helper was renamed and this scan now matches nothing. Update DISPATCHED and the roster together.",
    );
    let forms = roster();
    assert_eq!(
        forms.len(),
        2 * dispatched,
        "the engine dispatches {dispatched} mnemonics through execute_vex_shift, at two VEX widths each, and this roster has {} rows",
        forms.len()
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
        if inst.op_kind(2) != iced_x86::OpKind::Memory {
            wrong.push(format!(
                "  {}: the count operand is {:?}, not memory -- this is avx.rs's row, not this file's",
                form.case.name,
                inst.op_kind(2)
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// No two rows share a name (`seed_for` keys the RNG stream on it), and no name
/// here is one `avx.rs` already uses for the register-count shape.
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
            "{}: every name here spells the memory shape, so it cannot collide with avx.rs's `vpsllw xmm count`",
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
