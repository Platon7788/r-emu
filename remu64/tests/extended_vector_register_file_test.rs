//! `XMM16`-`XMM31` and `YMM16`-`YMM31`: the half of the vector file that no
//! guest instruction can reach, and that the API can.
//!
//! The storage is there — `CpuState::ymm_regs` is 32 entries — and all five
//! accessors have a match arm per name. What is *not* there is any encoding
//! that names them: reaching `XMM16` needs an EVEX prefix, and
//! `engine/evex.rs` refuses EVEX by feature rather than running it on the VEX
//! handlers. So the differential oracle cannot observe these thirty-two arms
//! at all, by design, and the 2026-09-08 mutation sweep of `cpu.rs` measured
//! the consequence: **eighty survivors, exactly sixteen per accessor, exactly
//! the 16-31 range, in all five of** `try_read_xmm`, `try_write_xmm`,
//! `try_write_xmm_legacy`, `try_read_ymm` and `try_write_ymm`. Every arm below
//! `XMM16` had its deletion caught by some instruction test; not one arm above
//! it did.
//!
//! That is the argument for why this is a hand-written API test rather than an
//! oracle case. A consumer driving the engine directly — `rdex`'s
//! `vm_context`, a fuzzer restoring a saved thread state, a minidump loader
//! filling `XSAVE` area bytes — addresses these registers by name through
//! exactly these accessors, and nothing else in the suite ever does.
//!
//! # Why the tests pair a read with a write
//!
//! A deleted arm does not fall through to a wrong register: it falls through
//! to the catch-all, which is `Err(not_in_file(..))`. So a round trip catches
//! it either way round. But the two *write* accessors differ only in what they
//! do to bits 255:128 — `try_write_xmm` zeroes them (VEX), `try_write_xmm_legacy`
//! preserves them (legacy SSE) — and that difference is invisible unless the
//! upper half was seeded first and is read back afterwards. So each write is
//! checked over a `YMM` that already holds something.

use remu64::{CpuState, EmulatorError, Engine, EngineMode, OwnedMemory, Register as R};

/// The sixteen EVEX-only `XMM` names, paired with the `YMM` name over the same
/// storage.
const EVEX_ONLY: [(R, R); 16] = [
    (R::XMM16, R::YMM16),
    (R::XMM17, R::YMM17),
    (R::XMM18, R::YMM18),
    (R::XMM19, R::YMM19),
    (R::XMM20, R::YMM20),
    (R::XMM21, R::YMM21),
    (R::XMM22, R::YMM22),
    (R::XMM23, R::YMM23),
    (R::XMM24, R::YMM24),
    (R::XMM25, R::YMM25),
    (R::XMM26, R::YMM26),
    (R::XMM27, R::YMM27),
    (R::XMM28, R::YMM28),
    (R::XMM29, R::YMM29),
    (R::XMM30, R::YMM30),
    (R::XMM31, R::YMM31),
];

/// A distinct 128-bit payload per slot, with bits in both halves of the `u128`
/// so a truncation shows.
fn low(slot: usize) -> u128 {
    let n = slot as u128 + 1;
    (0xA1B2_C3D4_E5F6_0718u128 << 64) | 0x1122_3344_5566_7788u128 | (n << 96) | n
}

/// A distinct payload for bits 255:128 of the same slot, different from
/// `low(slot)` for every slot.
fn high(slot: usize) -> u128 {
    !low(slot)
}

fn engine() -> Engine<OwnedMemory> {
    Engine::new(EngineMode::Mode64)
}

/// The names really are all thirty-two, and the pairing is not a typo.
#[test]
fn the_table_is_the_whole_evex_only_range() {
    assert_eq!(EVEX_ONLY.len(), 16);
    for (i, (x, y)) in EVEX_ONLY.iter().enumerate() {
        assert!(x.is_xmm(), "{x:?}");
        assert!(y.is_ymm(), "{y:?}");
        assert_eq!(x.size(), 16, "{x:?}");
        assert_eq!(y.size(), 32, "{y:?}");
        for (other_x, other_y) in &EVEX_ONLY[i + 1..] {
            assert_ne!(x, other_x);
            assert_ne!(y, other_y);
        }
    }
}

/// All sixteen written, then all sixteen read: a deleted arm on either side
/// reports a wrong-class error instead, and a crossed arm shows up as another
/// slot's payload.
#[test]
fn every_evex_only_xmm_name_round_trips_and_keeps_its_neighbours() {
    let mut engine = engine();
    for (slot, (xmm, _)) in EVEX_ONLY.iter().enumerate() {
        engine
            .try_xmm_write(*xmm, low(slot))
            .unwrap_or_else(|err| panic!("writing {xmm:?}: {err}"));
    }
    for (slot, (xmm, _)) in EVEX_ONLY.iter().enumerate() {
        assert_eq!(
            engine
                .try_xmm_read(*xmm)
                .unwrap_or_else(|err| panic!("reading {xmm:?}: {err}")),
            low(slot),
            "{xmm:?}"
        );
    }
}

/// The same for the 256-bit names, whose arms are a separate sixteen.
#[test]
fn every_evex_only_ymm_name_round_trips_and_keeps_its_neighbours() {
    let mut engine = engine();
    for (slot, (_, ymm)) in EVEX_ONLY.iter().enumerate() {
        engine
            .try_ymm_write(*ymm, [low(slot), high(slot)])
            .unwrap_or_else(|err| panic!("writing {ymm:?}: {err}"));
    }
    for (slot, (_, ymm)) in EVEX_ONLY.iter().enumerate() {
        assert_eq!(
            engine
                .try_ymm_read(*ymm)
                .unwrap_or_else(|err| panic!("reading {ymm:?}: {err}")),
            [low(slot), high(slot)],
            "{ymm:?}"
        );
    }
}

/// The VEX write rule on the EVEX-only half: bits 255:128 go to zero, and the
/// upper half has to have been non-zero for that to mean anything.
#[test]
fn a_vex_width_write_zeroes_the_upper_half_of_every_evex_only_register() {
    for (slot, (xmm, ymm)) in EVEX_ONLY.iter().enumerate() {
        let mut engine = engine();
        engine
            .try_ymm_write(*ymm, [!low(slot), high(slot)])
            .unwrap();
        engine
            .try_xmm_write(*xmm, low(slot))
            .unwrap_or_else(|err| panic!("writing {xmm:?}: {err}"));
        assert_eq!(
            engine.try_ymm_read(*ymm).unwrap(),
            [low(slot), 0],
            "{xmm:?} is the VEX lane and must clear {ymm:?}[255:128]"
        );
    }
}

/// The legacy-SSE write rule on the same registers: bits 255:128 survive. This
/// is the accessor `try_write_xmm` is one identifier away from, and on this
/// half of the file nothing else distinguishes them.
#[test]
fn a_legacy_sse_write_preserves_the_upper_half_of_every_evex_only_register() {
    for (slot, (xmm, ymm)) in EVEX_ONLY.iter().enumerate() {
        let mut cpu = CpuState::new();
        cpu.try_write_ymm(*ymm, [!low(slot), high(slot)]).unwrap();
        cpu.try_write_xmm_legacy(*xmm, low(slot))
            .unwrap_or_else(|err| panic!("writing {xmm:?}: {err}"));
        assert_eq!(
            cpu.try_read_ymm(*ymm).unwrap(),
            [low(slot), high(slot)],
            "{xmm:?} is the legacy lane and must leave {ymm:?}[255:128] alone"
        );
    }
}

/// The panicking lane of the legacy write reaches the same storage as the
/// fallible one.
///
/// `CpuState::write_xmm_legacy` has no caller anywhere in this workspace — the
/// engine uses `try_write_xmm_legacy` throughout — so it is public API that
/// only a consumer exercises, and replacing its whole body with `()` survived
/// the sweep. It is the panicking half of the two-lane accessor rule, and if
/// it silently did nothing a consumer would see a vector register that never
/// changes.
#[test]
fn the_panicking_legacy_write_reaches_the_storage() {
    let mut cpu = CpuState::new();
    cpu.write_ymm(R::YMM3, [0, high(3)]);
    cpu.write_xmm_legacy(R::XMM3, low(3));
    assert_eq!(cpu.read_ymm(R::YMM3), [low(3), high(3)]);

    cpu.write_ymm(R::YMM20, [0, high(20)]);
    cpu.write_xmm_legacy(R::XMM20, low(20));
    assert_eq!(cpu.read_ymm(R::YMM20), [low(20), high(20)]);
}

/// The catch-all is what a deleted arm falls into, so it is worth pinning that
/// it really is an error and not a silent zero.
#[test]
fn the_evex_only_names_are_still_refused_by_the_other_register_files() {
    let mut engine = engine();
    assert!(matches!(
        engine.try_reg_read(R::XMM16),
        Err(EmulatorError::InvalidRegister(_))
    ));
    assert!(matches!(
        engine.try_reg_write(R::YMM31, 1),
        Err(EmulatorError::InvalidRegister(_))
    ));
    assert!(matches!(
        engine.try_xmm_read(R::YMM16),
        Err(EmulatorError::InvalidRegister(_))
    ));
    assert!(matches!(
        engine.try_ymm_read(R::XMM31),
        Err(EmulatorError::InvalidRegister(_))
    ));
}
