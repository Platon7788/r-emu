//! Regression tests for `PTEST xmm1, xmm2/m128` (SSE4.1, `66 0F 38 17 /r`).
//!
//! PTEST writes no register; its entire effect is on the flags. Per Intel SDM
//! (Vol. 2), with the first operand as the read-only destination `dst` and the
//! second as the source `src`:
//!
//! * `ZF <- ((dst AND src) == 0)` — the two operands share no set bit.
//! * `CF <- ((NOT dst AND src) == 0)` — `src` has no bit set outside `dst`,
//!   i.e. `src` is a subset of `dst`.
//! * `OF`, `AF`, `PF` and `SF` are cleared to 0 unconditionally.
//!
//! Each case preloads *all six* of those flags so the test proves both that the
//! four cleared flags are actually cleared and that ZF/CF take the test result
//! rather than surviving from the incoming state.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;

/// `ptest xmm0, xmm1` — 66 0F 38 17 C1 (ModRM C1: reg=xmm0, rm=xmm1).
const PTEST: [u8; 5] = [0x66, 0x0F, 0x38, 0x17, 0xC1];

/// Run `ptest xmm0, xmm1` with `dst` in XMM0 and `src` in XMM1, starting from a
/// state where every flag PTEST touches is already set, and return the flags.
fn run_ptest(dst: u128, src: u128) -> Flags {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, &PTEST).unwrap();
    engine.xmm_write(Register::XMM0, dst);
    engine.xmm_write(Register::XMM1, src);
    // Preload the six affected flags so "cleared" is a real observation and a
    // stale ZF/CF would be visible.
    engine.cpu.rflags |= Flags::CF | Flags::PF | Flags::AF | Flags::ZF | Flags::SF | Flags::OF;

    engine.emu_start(CODE, 0, 0, 1).unwrap();
    engine.flags_read()
}

/// The four flags PTEST always clears must come back clear, whatever the inputs.
fn assert_cleared(flags: Flags) {
    for f in [Flags::OF, Flags::AF, Flags::PF, Flags::SF] {
        assert!(
            !flags.contains(f),
            "PTEST must clear {f:?}, flags were {flags:?}"
        );
    }
}

#[test]
fn disjoint_operands_set_zf_and_clear_cf() {
    // dst AND src == 0 (no shared bit) -> ZF; src has bits outside dst -> CF=0.
    let flags = run_ptest(0x0000_0000_0000_0000_0000_0000_0000_000F, 0x00F0);
    assert!(flags.contains(Flags::ZF), "disjoint operands set ZF");
    assert!(
        !flags.contains(Flags::CF),
        "src has bits outside dst, so CF=0"
    );
    assert_cleared(flags);
}

#[test]
fn src_subset_of_dst_sets_cf_and_clears_zf() {
    // src's bits all lie within dst -> CF; the shared bits are nonzero -> ZF=0.
    let flags = run_ptest(0x00FF, 0x000F);
    assert!(flags.contains(Flags::CF), "src is a subset of dst, so CF=1");
    assert!(
        !flags.contains(Flags::ZF),
        "dst AND src is nonzero, so ZF=0"
    );
    assert_cleared(flags);
}

#[test]
fn equal_nonzero_operands_set_cf_only() {
    // dst == src != 0: NOT dst AND src == 0 -> CF; dst AND src == dst != 0 -> ZF=0.
    let v = 0x1234_5678_9ABC_DEF0_0FED_CBA9_8765_4321;
    let flags = run_ptest(v, v);
    assert!(
        flags.contains(Flags::CF),
        "NOT dst AND dst is zero, so CF=1"
    );
    assert!(
        !flags.contains(Flags::ZF),
        "dst AND dst is nonzero, so ZF=0"
    );
    assert_cleared(flags);
}

#[test]
fn zero_source_sets_both_zf_and_cf() {
    // src == 0 makes both dst AND src and NOT dst AND src zero -> ZF and CF.
    let flags = run_ptest(0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF, 0);
    assert!(flags.contains(Flags::ZF), "dst AND 0 is zero, so ZF=1");
    assert!(flags.contains(Flags::CF), "NOT dst AND 0 is zero, so CF=1");
    assert_cleared(flags);
}

#[test]
fn partial_overlap_clears_both_zf_and_cf() {
    // Bits shared (ZF=0) but src also has a bit outside dst (CF=0).
    let flags = run_ptest(0b0011, 0b0110);
    assert!(!flags.contains(Flags::ZF), "operands share a bit, so ZF=0");
    assert!(
        !flags.contains(Flags::CF),
        "src has a bit outside dst, so CF=0"
    );
    assert_cleared(flags);
}
