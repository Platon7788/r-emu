//! Instructions that raise an exception on real hardware in user mode.
//!
//! These report `EmulatorError::FaultsInUserMode` rather than
//! `UnsupportedInstruction`, and the difference is the point: "remu64 has not
//! implemented this" and "the guest ran something that would have faulted" are
//! different findings for whoever is reading a trace.
//!
//! The motivating case is a VMProtect x86 gate whose trace reached `out 7Ah,
//! al`. Port I/O #GPs at IOPL 0, so a real run cannot have executed it — which
//! means the trace was on a branch a correctly-initialised run would never
//! take, and the bug was upstream. Implementing these as no-ops to keep the
//! trace moving would have hidden exactly that, and the trace would have run on
//! through garbage looking like progress.
//!
//! Reference semantics:
//!
//! * Intel SDM Vol. 2 "IN"/"OUT"/"INS"/"OUTS": #GP(0) if CPL is greater than
//!   IOPL. User mode is CPL 3 with IOPL 0 on any ordinary process.
//! * Intel SDM Vol. 2 "INTO": traps to the overflow vector *if OF is set*, and
//!   does nothing whatsoever if it is clear. The instruction does not exist in
//!   64-bit mode.
//! * Intel SDM Vol. 2 "IRET": returning from an interrupt handler that this
//!   engine never built a frame for.
//! * Intel SDM Vol. 2 "MOVAPS"/"MOVAPD"/"MOVDQA"/"MOVNTPS"/"MOVNTPD"/
//!   "MOVNTDQ"/"MOVNTDQA": #GP(0) if the memory operand is not aligned to the
//!   width of the operand.
//!
//! This file's header used to end by saying that **none** of these could be
//! covered by the differential oracle, because each would fault inside its JIT
//! stub and take the test process down. `tests/differential/veh.rs` made that
//! false: a vectored handler catches the fault, names it and resumes, and
//! `differential/faults.rs` compares the two refusals against silicon for the
//! `IRET` widths and for the alignment `#GP` below. What is here is the
//! hand-written half — the one that still holds on a host the oracle skips —
//! plus the encodings that genuinely have no oracle case: `INTO`, which exists
//! only at CODE32 and would have to fault inside the compatibility-mode
//! excursion the net is not armed around, and the port I/O forms, which are
//! not in the oracle's population at all because it is built from encodings
//! legal at CPL 3.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const STACK_TOP: u64 = 0x7800;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    engine
}

fn run_one(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) -> remu64::Result<()> {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1)
}

#[track_caller]
fn assert_user_mode_fault(code: &[u8], what: &str) {
    let mut e = engine(EngineMode::Mode32);
    match run_one(&mut e, code) {
        Err(remu64::EmulatorError::FaultsInUserMode(detail)) => {
            assert!(
                detail.to_lowercase().contains(what),
                "{what}: reported {detail:?}, which does not name it"
            );
        }
        other => panic!("{what}: expected a user-mode fault, got {other:?}"),
    }
}

#[test]
fn port_io_reports_a_privilege_fault() {
    // E6 7A        out 7Ah, al
    assert_user_mode_fault(&[0xE6, 0x7A], "out");
    // E4 7A        in al, 7Ah
    assert_user_mode_fault(&[0xE4, 0x7A], "in");
    // EE           out dx, al
    assert_user_mode_fault(&[0xEE], "out");
    // 6C           insb
    assert_user_mode_fault(&[0x6C], "insb");
    // 6E           outsb
    assert_user_mode_fault(&[0x6E], "outsb");
}

#[test]
fn iret_reports_a_fault_outside_a_handler() {
    // CF           iretd (in 32-bit mode)
    assert_user_mode_fault(&[0xCF], "iret");
}

/// INTO is the one that is *not* an unconditional fault. With OF clear it does
/// nothing and execution continues, so reporting a fault there would be as
/// wrong as reporting none when OF is set.
#[test]
fn into_only_traps_when_the_overflow_flag_is_set() {
    // OF clear: falls through, changes nothing, and advances past the byte.
    let mut e = engine(EngineMode::Mode32);
    e.reg_write(Register::RFLAGS, 0x202);
    e.reg_write(Register::RAX, 0x1234_5678);
    run_one(&mut e, &[0xCE]).expect("into with OF clear must not fault");
    assert_eq!(
        e.reg_read(Register::RIP),
        CODE + 1,
        "into must still advance past its own byte"
    );
    assert_eq!(
        e.reg_read(Register::RAX),
        0x1234_5678,
        "into with OF clear must change nothing"
    );
    assert_eq!(
        e.reg_read(Register::RSP),
        STACK_TOP,
        "into with OF clear must not touch the stack"
    );

    // OF set: traps.
    let mut e = engine(EngineMode::Mode32);
    e.reg_write(Register::RFLAGS, 0x202 | (1 << 11));
    match run_one(&mut e, &[0xCE]) {
        Err(remu64::EmulatorError::FaultsInUserMode(detail)) => {
            assert!(detail.contains("INTO"), "reported {detail:?}");
        }
        other => panic!("into with OF set must trap, got {other:?}"),
    }
}

/// The distinction this variant exists to draw: an instruction remu64 simply
/// has not implemented must still report `UnsupportedInstruction`, or the new
/// variant would mean nothing.
///
/// **It used to probe `0F 3A 0F C1 04` and call it "palignr — SSSE3, not in
/// remu64's roster".** `PALIGNR` has been in the roster for a long time:
/// `isa_surface.expected` records `Palignr_xmm_xmmm128_imm8`, both VEX forms
/// and the 128/256-bit EVEX forms as `Executes`. Those bytes carry no `66h`, so
/// they are the **MM** encoding, and what refused them was the MM operand —
/// which `mmx_refusal_test.rs` already sweeps in both operand shapes at both
/// bitnesses, and whose header names this very assertion as the one incidental
/// MMX row it caught. So the test measured MMX refusal twice and the contrast
/// it is named for not at all.
///
/// It now probes a row `isa_surface.expected` calls `NoArm` — a genuinely
/// undispatched, ordinary, user-mode 32-bit instruction — and **asserts the
/// decode** rather than describing it, so the day `BOUND` gains an arm this
/// fails at the `Code` check with a name to grep for instead of quietly
/// measuring something else.
#[test]
fn an_unimplemented_instruction_is_still_reported_as_unsupported() {
    use iced_x86::{Code, Decoder, DecoderOptions};

    // 62 4D 00     bound ecx, qword ptr [ebp+0]  -- Bound_r32_m3232.
    // EBP is used as the base so the ModRM byte cannot be mistaken for a
    // register form, which is what would turn `62` into an EVEX prefix.
    let bytes = [0x62u8, 0x4D, 0x00];
    let mut decoder = Decoder::with_ip(32, &bytes, CODE, DecoderOptions::NONE);
    let decoded = decoder.decode();
    assert_eq!(
        decoded.code(),
        Code::Bound_r32_m3232,
        "the probe must be the instruction this test claims it is"
    );
    assert_eq!(decoded.len(), bytes.len(), "and nothing else after it");

    let mut e = engine(EngineMode::Mode32);
    // Point the frame register at mapped memory, so a refusal cannot be an
    // unmapped-memory error wearing a disguise.
    e.reg_write(Register::RBP, 0x7000);
    match run_one(&mut e, &bytes) {
        Err(remu64::EmulatorError::UnsupportedInstruction(_)) => {}
        other => panic!("expected UnsupportedInstruction, got {other:?}"),
    }
}

/// The `on_invalid` hook exists so a consumer can emulate an instruction remu64
/// cannot execute. `FaultsInUserMode` is deliberately *not* offered to it: the
/// finding is about the guest, not about remu64's coverage, and letting a hook
/// wave it through would put the trace back on the branch a real run never took
/// — the exact failure this variant was introduced to make visible.
#[test]
fn a_user_mode_fault_is_never_offered_to_the_on_invalid_hook() {
    use remu64::hooks::{FaultOutcome, HookManager};

    #[derive(Default)]
    struct GreedyInvalid {
        calls: usize,
    }

    impl HookManager<remu64::OwnedMemory> for GreedyInvalid {
        fn on_invalid(
            &mut self,
            _e: &mut Engine<remu64::OwnedMemory>,
            _address: u64,
            _size: usize,
        ) -> remu64::Result<FaultOutcome> {
            self.calls += 1;
            // Claims everything it is shown — so if the hook is reached at all,
            // the run continues and the assertions below fail loudly.
            Ok(FaultOutcome::Handled)
        }
    }

    // out 7Ah, al — #GP(0) at IOPL 0.
    let mut e = engine(EngineMode::Mode32);
    e.memory.write(CODE, &[0xE6, 0x7A]).unwrap();

    let mut hooks = GreedyInvalid::default();
    match e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks) {
        Err(remu64::EmulatorError::FaultsInUserMode(_)) => {}
        other => panic!("expected a user-mode fault to stay fatal, got {other:?}"),
    }
    assert_eq!(hooks.calls, 0, "on_invalid must not see a user-mode fault");
}

// ===========================================================================
// The alignment #GP of the aligned packed moves.
// ===========================================================================

/// Where the alignment cases point their memory operand. Page-aligned, so the
/// alignment of `DATA + n` is the alignment of `n`.
const DATA: u64 = 0x7000;

/// Assemble one 64-bit instruction at [`CODE`].
fn asm64(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    a.assemble(CODE).unwrap()
}

/// Run one instruction in 64-bit mode with `RAX` = `DATA + offset`.
fn move_at(
    offset: u64,
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> remu64::Result<()> {
    let mut e = engine(EngineMode::Mode64);
    e.reg_write(Register::RAX, DATA + offset);
    run_one(&mut e, &asm64(build))
}

/// The aligned packed moves `#GP(0)` on an operand that is not aligned to the
/// width of the operand, and **only** then.
///
/// The oracle owns this rule — `tests/differential/faults.rs` compares the
/// refusal against the host's, and `final_forms.rs`/`vex_vector_forms.rs`
/// compare the acceptance — so what this test is for is the host that skips
/// those: it holds on any machine, with no AVX and no vectored handler.
///
/// Both directions, because only one of them is a defect anyone would notice
/// as a defect. A `#GP` remu64 fails to raise is a wrong answer that looks
/// right; a `#GP` it raises where the hardware does not turns a working guest
/// into a halt indistinguishable from a real fault, which is worse. So the
/// `U` forms and `MOVNTI` are here in as much detail as the `A` forms, and the
/// `A` forms are run at the *narrowest* address they are allowed to name —
/// `+16` for a 128-bit operand, which a 32-byte requirement would refuse.
///
/// `+8` rather than `+1` for the misaligned 128-bit rows on purpose: an odd
/// address is refused by a requirement of 2, 4 or 8 as well, so it could not
/// tell a correct check from one of those. See `faults.rs`'s `MIS_16`.
#[test]
fn the_aligned_packed_moves_require_their_operand_to_be_aligned() {
    // (name, the offset that must fault, the offset that must not, blob)
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let rows: &[(&str, u64, u64, Build)] = &[
        // --- legacy 128-bit: 16 bytes, both directions.
        ("movaps xmm0,m128", 8, 16, |a| {
            a.movaps(xmm0, xmmword_ptr(rax))
        }),
        ("movaps m128,xmm0", 8, 16, |a| {
            a.movaps(xmmword_ptr(rax), xmm0)
        }),
        ("movapd xmm0,m128", 8, 16, |a| {
            a.movapd(xmm0, xmmword_ptr(rax))
        }),
        ("movapd m128,xmm0", 8, 16, |a| {
            a.movapd(xmmword_ptr(rax), xmm0)
        }),
        ("movdqa xmm0,m128", 8, 16, |a| {
            a.movdqa(xmm0, xmmword_ptr(rax))
        }),
        ("movdqa m128,xmm0", 8, 16, |a| {
            a.movdqa(xmmword_ptr(rax), xmm0)
        }),
        // --- the non-temporal family, which shares the rule and does not
        // share a mnemonic prefix with it. MOVNTDQA is the load.
        ("movntps m128,xmm0", 8, 16, |a| {
            a.movntps(xmmword_ptr(rax), xmm0)
        }),
        ("movntpd m128,xmm0", 8, 16, |a| {
            a.movntpd(xmmword_ptr(rax), xmm0)
        }),
        ("movntdq m128,xmm0", 8, 16, |a| {
            a.movntdq(xmmword_ptr(rax), xmm0)
        }),
        ("movntdqa xmm0,m128", 8, 16, |a| {
            a.movntdqa(xmm0, xmmword_ptr(rax))
        }),
        // --- VEX.128: the same 16.
        ("vmovaps xmm0,m128", 8, 16, |a| {
            a.vmovaps(xmm0, xmmword_ptr(rax))
        }),
        ("vmovaps m128,xmm0", 8, 16, |a| {
            a.vmovaps(xmmword_ptr(rax), xmm0)
        }),
        ("vmovapd m128,xmm0", 8, 16, |a| {
            a.vmovapd(xmmword_ptr(rax), xmm0)
        }),
        ("vmovdqa xmm0,m128", 8, 16, |a| {
            a.vmovdqa(xmm0, xmmword_ptr(rax))
        }),
        ("vmovdqa m128,xmm0", 8, 16, |a| {
            a.vmovdqa(xmmword_ptr(rax), xmm0)
        }),
        ("vmovntdq m128,xmm0", 8, 16, |a| {
            a.vmovntdq(xmmword_ptr(rax), xmm0)
        }),
        ("vmovntdqa xmm0,m128", 8, 16, |a| {
            a.vmovntdqa(xmm0, xmmword_ptr(rax))
        }),
        // --- VEX.256: 32, and the address that separates the two widths.
        // `+16` is legal for every row above and illegal for every row here.
        ("vmovaps ymm0,m256", 16, 32, |a| {
            a.vmovaps(ymm0, ymmword_ptr(rax))
        }),
        ("vmovaps m256,ymm0", 16, 32, |a| {
            a.vmovaps(ymmword_ptr(rax), ymm0)
        }),
        ("vmovapd m256,ymm0", 16, 32, |a| {
            a.vmovapd(ymmword_ptr(rax), ymm0)
        }),
        ("vmovdqa ymm0,m256", 16, 32, |a| {
            a.vmovdqa(ymm0, ymmword_ptr(rax))
        }),
        ("vmovdqa m256,ymm0", 16, 32, |a| {
            a.vmovdqa(ymmword_ptr(rax), ymm0)
        }),
        ("vmovntps m256,ymm0", 16, 32, |a| {
            a.vmovntps(ymmword_ptr(rax), ymm0)
        }),
        ("vmovntdq m256,ymm0", 16, 32, |a| {
            a.vmovntdq(ymmword_ptr(rax), ymm0)
        }),
        ("vmovntdqa ymm0,m256", 16, 32, |a| {
            a.vmovntdqa(ymm0, ymmword_ptr(rax))
        }),
    ];

    for (name, bad, good, build) in rows {
        match move_at(*bad, *build) {
            Err(remu64::EmulatorError::FaultsInUserMode(detail)) => {
                assert!(
                    detail.contains("aligned"),
                    "{name} at +{bad}: refused with {detail:?}, which does not \
                     say why"
                );
            }
            other => panic!(
                "{name} at +{bad} is misaligned for its operand width and must \
                 raise #GP(0); got {other:?}"
            ),
        }
        assert!(
            move_at(*good, *build).is_ok(),
            "{name} at +{good} is aligned for its operand width and must run — \
             an over-eager check turns a working guest into a halt that cannot \
             be told from a real fault"
        );
    }
}

/// The forms that must **not** fault at any address, which is the half a
/// roster of refusals cannot see.
///
/// `MOVNTI` is here rather than with its family above because it is the member
/// that does not share the rule: measured on the host, `movnti m32/m64, r`
/// completes at every misalignment, and `execute_movnti` routes it through the
/// ordinary operand path rather than through `sse_move_128`.
#[test]
fn the_unaligned_moves_have_no_alignment_requirement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let rows: &[(&str, Build)] = &[
        ("movups xmm0,m128", |a| a.movups(xmm0, xmmword_ptr(rax))),
        ("movups m128,xmm0", |a| a.movups(xmmword_ptr(rax), xmm0)),
        ("movupd xmm0,m128", |a| a.movupd(xmm0, xmmword_ptr(rax))),
        ("movupd m128,xmm0", |a| a.movupd(xmmword_ptr(rax), xmm0)),
        ("movdqu xmm0,m128", |a| a.movdqu(xmm0, xmmword_ptr(rax))),
        ("movdqu m128,xmm0", |a| a.movdqu(xmmword_ptr(rax), xmm0)),
        ("lddqu xmm0,m128", |a| a.lddqu(xmm0, xmmword_ptr(rax))),
        ("vmovups xmm0,m128", |a| a.vmovups(xmm0, xmmword_ptr(rax))),
        ("vmovups ymm0,m256", |a| a.vmovups(ymm0, ymmword_ptr(rax))),
        ("vmovupd m256,ymm0", |a| a.vmovupd(ymmword_ptr(rax), ymm0)),
        ("vmovdqu xmm0,m128", |a| a.vmovdqu(xmm0, xmmword_ptr(rax))),
        ("vmovdqu m256,ymm0", |a| a.vmovdqu(ymmword_ptr(rax), ymm0)),
        ("vlddqu ymm0,m256", |a| a.vlddqu(ymm0, ymmword_ptr(rax))),
        ("movnti m32,eax", |a| a.movnti(dword_ptr(rax), ecx)),
        ("movnti m64,rax", |a| a.movnti(qword_ptr(rax), rcx)),
    ];

    // Every offset that is misaligned for something: odd, and each of the
    // powers of two below 32.
    for offset in [1u64, 2, 4, 8, 16] {
        for (name, build) in rows {
            assert!(
                move_at(offset, *build).is_ok(),
                "{name} at +{offset} has no alignment requirement and must run"
            );
        }
    }
}
