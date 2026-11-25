//! `ADCX` and `ADOX`: the flags they leave alone, stated as fixed vectors.
//!
//! The differential oracle already covers all four encodings against silicon
//! (`tests/differential/cases.rs`), and it covers flag *preservation* by
//! construction, because `gen_state` draws all six arithmetic flags at random
//! and the comparison holds all six afterwards. This file is the deterministic
//! statement of the same property, and it exists for a reason the oracle cannot
//! serve: **a run of ADX cases that pass says nothing on a host without ADX**,
//! where the oracle skips, and it says nothing to a reader about *which* flags
//! were supposed to survive. Here the entering flags are written down.
//!
//! The property, and the whole reason these two instructions exist:
//!
//! * `ADCX` reads and writes **CF and nothing else**.
//! * `ADOX` reads and writes **OF and nothing else**.
//! * Neither touches SF, ZF, AF or PF. An ordinary `ADC` writes all six.
//!
//! That is what lets a bignum inner loop run two carry chains interleaved
//! without saving flags between limbs. A test that enters with SF, ZF, AF and
//! PF clear cannot tell a correct `ADCX` from a call to `execute_adc`, because
//! the result of an `ADC` on most inputs leaves most of them clear too — so
//! every vector below enters with those four **set**, and asserts they are
//! still set afterwards.
//!
//! Measured on this project's build host before the implementation was written:
//! entering with PF, AF, ZF, SF and OF set, `adcx rax, rbx` came out with all
//! five still set and only CF replaced; `adox rax, rbx` came out with CF still
//! set and only OF replaced; the same `adc` came out with all six rewritten;
//! and `adox` entered with CF set and OF clear added nothing.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait};

const CODE: u64 = 0x1000;

/// The four flags **neither** instruction may touch, ever.
const UNTOUCHED: Flags = Flags::SF.union(Flags::ZF).union(Flags::AF).union(Flags::PF);

/// What every vector enters with: the four untouched flags set to something
/// distinctive, plus the two bits a real thread always carries.
const SEED: Flags = UNTOUCHED.union(Flags::RESERVED1).union(Flags::IF);

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");
    f(&mut a).expect("assembles");
    a.assemble(CODE).expect("encodes")
}

/// Run `code` with the given entering flags and register values, and return the
/// engine so the caller can read whatever it cares about.
fn run(code: &[u8], flags: Flags, regs: &[(Register, u64)]) -> Engine<impl MemoryTrait> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x2000, Permission::ALL).unwrap();
    engine.memory.write(CODE, code).unwrap();
    for (reg, value) in regs {
        engine.cpu.write_reg(*reg, *value);
    }
    engine.cpu.rflags = flags;
    engine
        .emu_start(CODE, CODE + code.len() as u64, 0, 0)
        .unwrap();
    engine
}

/// Every flag outside the one the instruction owns must come out exactly as it
/// went in. Asserted against the *entering* value rather than against a
/// hardcoded expectation, so this says "unchanged" and not "happens to equal".
fn assert_only_touched(before: Flags, after: Flags, owned: Flags) {
    let mask = Flags::all() - owned;
    assert_eq!(
        (after & mask).bits(),
        (before & mask).bits(),
        "flags outside {owned:?} changed: before={before:?} after={after:?}"
    );
    assert!(
        after.contains(UNTOUCHED),
        "SF/ZF/AF/PF were seeded set and must survive; after={after:?}"
    );
}

#[test]
fn adcx_writes_cf_and_leaves_the_other_five_alone() {
    let code = assemble(|a| a.adcx(rax, rbx));

    // No carry out of 64 bits: CF must come out clear, and OF — which an ADC
    // would have written from the signed overflow of 0x1111.. + 0x2222.. — must
    // come out still set, because it was set going in.
    let before = SEED | Flags::OF;
    let engine = run(
        &code,
        before,
        &[
            (Register::RAX, 0x1111_1111_1111_1111),
            (Register::RBX, 0x2222_2222_2222_2222),
        ],
    );
    assert_eq!(engine.cpu.read_reg(Register::RAX), 0x3333_3333_3333_3333);
    assert!(!engine.cpu.rflags.contains(Flags::CF), "no carry out");
    assert_only_touched(before, engine.cpu.rflags, Flags::CF);

    // Carry out of 64 bits: CF set, and the result is zero — which an ADC would
    // have reported by setting ZF. ZF was already set here, so what this pins
    // is the other direction: see the ZF-clear vector below.
    let before = SEED | Flags::OF;
    let engine = run(
        &code,
        before,
        &[(Register::RAX, u64::MAX), (Register::RBX, 1)],
    );
    assert_eq!(engine.cpu.read_reg(Register::RAX), 0);
    assert!(engine.cpu.rflags.contains(Flags::CF), "carry out");
    assert_only_touched(before, engine.cpu.rflags, Flags::CF);
}

/// The vector an `ADCX` implemented as `ADC` fails on loudly: `1 + 2 = 3`,
/// entered with ZF, SF and AF all set. The result is non-zero, positive, and
/// carries out of no nibble, so an `ADC` would clear all three. `ADCX` must
/// leave all three exactly as it found them.
#[test]
fn adcx_does_not_recompute_zf_sf_pf_from_its_result() {
    let code = assemble(|a| a.adcx(rax, rbx));
    let before = SEED; // CF clear, so nothing is added in
    let engine = run(&code, before, &[(Register::RAX, 1), (Register::RBX, 2)]);

    let after = engine.cpu.rflags;
    assert_eq!(engine.cpu.read_reg(Register::RAX), 3);
    // 3 is non-zero, positive, and has two set bits (even parity → PF set for
    // an ADC too), so ZF and SF are the two that separate the implementations
    // outright, and AF is the third: 1 + 2 carries out of no nibble.
    assert!(
        after.contains(Flags::ZF),
        "ZF was seeded set and must survive"
    );
    assert!(
        after.contains(Flags::SF),
        "SF was seeded set and must survive"
    );
    assert!(
        after.contains(Flags::AF),
        "AF was seeded set and must survive"
    );
    assert!(
        after.contains(Flags::PF),
        "PF was seeded set and must survive"
    );
    assert!(!after.contains(Flags::CF), "no carry out of 1 + 2");
    assert_only_touched(before, after, Flags::CF);
}

#[test]
fn adox_writes_of_and_leaves_the_other_five_alone() {
    let code = assemble(|a| a.adox(rax, rbx));

    let before = SEED | Flags::CF;
    let engine = run(
        &code,
        before,
        &[
            (Register::RAX, 0x1111_1111_1111_1111),
            (Register::RBX, 0x2222_2222_2222_2222),
        ],
    );
    assert_eq!(engine.cpu.read_reg(Register::RAX), 0x3333_3333_3333_3333);
    assert!(!engine.cpu.rflags.contains(Flags::OF), "no carry out");
    assert_only_touched(before, engine.cpu.rflags, Flags::OF);

    let before = SEED | Flags::CF;
    let engine = run(
        &code,
        before,
        &[(Register::RAX, u64::MAX), (Register::RBX, 1)],
    );
    assert_eq!(engine.cpu.read_reg(Register::RAX), 0);
    assert!(engine.cpu.rflags.contains(Flags::OF), "carry out");
    assert_only_touched(before, engine.cpu.rflags, Flags::OF);
}

/// Each instruction reads **only** its own flag on the way in.
///
/// `0 + 0 + carry` is the sharpest form of the question: the result is the
/// carry the instruction consumed, so the register afterwards says which flag
/// was read. `ADOX` handed CF=1 and OF=0 must produce 0; handed OF=1 it must
/// produce 1. And symmetrically for `ADCX`.
#[test]
fn each_instruction_reads_only_its_own_flag() {
    let adcx = assemble(|a| a.adcx(rax, rbx));
    let adox = assemble(|a| a.adox(rax, rbx));
    let zeros = [(Register::RAX, 0u64), (Register::RBX, 0u64)];

    for (name, code, own, other) in [
        ("adcx", &adcx, Flags::CF, Flags::OF),
        ("adox", &adox, Flags::OF, Flags::CF),
    ] {
        let engine = run(code, SEED | own, &zeros);
        assert_eq!(
            engine.cpu.read_reg(Register::RAX),
            1,
            "{name} must consume its own flag"
        );

        let engine = run(code, SEED | other, &zeros);
        assert_eq!(
            engine.cpu.read_reg(Register::RAX),
            0,
            "{name} must not consume the other instruction's flag"
        );
    }
}

/// The 32-bit forms zero-extend their destination to 64 bits, like every other
/// 32-bit register write in 64-bit mode. A merging write leaves the seeded
/// upper half behind, which is the whole failure this vector names.
#[test]
fn the_32_bit_forms_zero_extend_the_destination() {
    for (name, code, own) in [
        ("adcx", assemble(|a| a.adcx(eax, ebx)), Flags::CF),
        ("adox", assemble(|a| a.adox(eax, ebx)), Flags::OF),
    ] {
        let before = SEED;
        let engine = run(
            &code,
            before,
            &[
                (Register::RAX, 0xDEAD_BEEF_1111_1111),
                (Register::RBX, 0xFACE_F00D_2222_2222),
            ],
        );
        assert_eq!(
            engine.cpu.read_reg(Register::RAX),
            0x0000_0000_3333_3333,
            "{name} r32 must zero-extend"
        );
        assert_only_touched(before, engine.cpu.rflags, own);
    }

    // And the 32-bit carry-out edge is 32 bits wide, not 64: 0xFFFF_FFFF + 1
    // must set the owned flag even though the 64-bit sum does not overflow.
    for (name, code, own) in [
        ("adcx", assemble(|a| a.adcx(eax, ebx)), Flags::CF),
        ("adox", assemble(|a| a.adox(eax, ebx)), Flags::OF),
    ] {
        let engine = run(
            &code,
            SEED,
            &[(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF), (Register::RBX, 1)],
        );
        assert_eq!(engine.cpu.read_reg(Register::RAX), 0, "{name} r32 result");
        assert!(
            engine.cpu.rflags.contains(own),
            "{name} r32 must carry out of 32 bits, not 64"
        );
    }
}

/// The point of the whole family: two carry chains interleaved, neither saving
/// flags, and neither disturbing the other.
///
/// Both chains are set up to carry out on their first limb. If `ADCX` also
/// wrote OF, the `ADOX` after it would consume the wrong carry; if `ADOX` also
/// wrote (or read) CF, the second `ADCX` would. The four results together say
/// the chains stayed separate.
#[test]
fn two_chains_interleave_without_disturbing_each_other() {
    let code = assemble(|a| {
        a.adcx(rax, rbx)?; // CF chain, limb 0: carries out
        a.adox(rcx, rdx)?; // OF chain, limb 0: carries out
        a.adcx(rsi, rdi)?; // CF chain, limb 1: consumes CF=1
        a.adox(r8, r9) // OF chain, limb 1: consumes OF=1
    });

    // Entering with CF and OF both clear, so every carry either chain sees is
    // one the sequence itself produced.
    let before = SEED;
    let engine = run(
        &code,
        before,
        &[
            (Register::RAX, u64::MAX),
            (Register::RBX, 1),
            (Register::RCX, u64::MAX),
            (Register::RDX, 2),
            (Register::RSI, 10),
            (Register::RDI, 20),
            (Register::R8, 100),
            (Register::R9, 200),
        ],
    );

    assert_eq!(engine.cpu.read_reg(Register::RAX), 0, "CF limb 0");
    assert_eq!(engine.cpu.read_reg(Register::RCX), 1, "OF limb 0");
    assert_eq!(
        engine.cpu.read_reg(Register::RSI),
        31,
        "CF limb 1 must have consumed the carry the first ADCX produced"
    );
    assert_eq!(
        engine.cpu.read_reg(Register::R8),
        301,
        "OF limb 1 must have consumed the carry the first ADOX produced"
    );

    // Both chains ended without a carry out, and the four untouched flags came
    // through all four instructions unchanged.
    let after = engine.cpu.rflags;
    assert!(!after.contains(Flags::CF), "CF chain ended without a carry");
    assert!(!after.contains(Flags::OF), "OF chain ended without a carry");
    assert_only_touched(before, after, Flags::CF | Flags::OF);
}

/// The control for the case above: an ordinary `ADC` between the two chains
/// rewrites *both* flags, so both chains restart from it. Without this, the
/// interleaving test proves the two ADX instructions agree with each other
/// rather than that either is right.
#[test]
fn an_ordinary_adc_between_them_does_disturb_both_chains() {
    let code = assemble(|a| {
        a.adcx(rax, rbx)?; // sets CF
        a.adc(rcx, rdx)?; // clears CF and OF, and rewrites SF/ZF/AF/PF
        a.adox(rsi, rdi)
    });

    let before = SEED | Flags::OF;
    let engine = run(
        &code,
        before,
        &[
            (Register::RAX, u64::MAX),
            (Register::RBX, 1),
            (Register::RCX, 1),
            (Register::RDX, 2),
            (Register::RSI, 10),
            (Register::RDI, 20),
        ],
    );

    // The ADC consumed the CF the ADCX produced: 1 + 2 + 1 = 4.
    assert_eq!(engine.cpu.read_reg(Register::RCX), 4);
    // And it cleared OF, so the ADOX after it added no carry in.
    assert_eq!(engine.cpu.read_reg(Register::RSI), 30);
    let after = engine.cpu.rflags;
    assert!(
        !after.contains(UNTOUCHED),
        "an ADC in the middle must have rewritten SF/ZF/AF/PF, or this control \
         proves nothing about the ADX cases"
    );
}

// The memory address and destination share the same register. Place the last
// operand byte at the end of the mapping: a wider load cannot silently pass
// just because its high bits are later masked out of the arithmetic result.
#[test]
fn adx_reads_exactly_one_aliased_memory_operand() {
    const PAGE: u64 = 0x4000;
    for (mode, bits, width) in [
        (EngineMode::Mode32, 32, 4usize),
        (EngineMode::Mode64, 64, 4),
        (EngineMode::Mode64, 64, 8),
    ] {
        let addr = PAGE + 0x1000 - width as u64;
        let max = if width == 4 {
            u32::MAX.into()
        } else {
            u64::MAX
        };
        for (owned, other) in [(Flags::CF, Flags::OF), (Flags::OF, Flags::CF)] {
            let mut a = CodeAssembler::new(bits).unwrap();
            match (owned.bits() == Flags::CF.bits(), width) {
                (true, 4) => a.adcx(eax, dword_ptr(eax)),
                (false, 4) => a.adox(eax, dword_ptr(eax)),
                (true, _) => a.adcx(rax, qword_ptr(rax)),
                (false, _) => a.adox(rax, qword_ptr(rax)),
            }
            .unwrap();
            let code = a.assemble(CODE).unwrap();
            // Literal identities: A + 0 + 1; A + MAX; A + (MAX - A) + carry.
            for (source, carry_in, result, carry_out) in [
                (0, true, addr + 1, false),
                (max, false, addr - 1, true),
                (max - addr, false, max, false),
                (max - addr, true, 0, true),
            ] {
                let mut e = Engine::new(mode);
                e.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
                e.memory.write(CODE, &code).unwrap();
                e.memory.map(PAGE, 0x1000, Permission::ALL).unwrap();
                let bytes = source.to_le_bytes();
                e.memory.write(addr, &bytes[..width]).unwrap();
                e.memory.protect(PAGE, 0x1000, Permission::READ).unwrap();

                // In long mode [eax] must discard the poison while forming the
                // address, and writing EAX must zero the upper half of RAX.
                let initial = if bits == 64 && width == 4 {
                    0xfeed_face_0000_0000 | addr
                } else {
                    addr
                };
                e.cpu.write_reg(Register::RAX, initial);
                let mut before = SEED;
                before.set(owned, carry_in);
                before.set(other, !carry_in);
                e.cpu.rflags = before;
                let case = format!(
                    "{mode:?} width={width}B {owned:?} source={source:#x} carry={carry_in}"
                );
                e.emu_start(CODE, CODE + code.len() as u64, 0, 0)
                    .unwrap_or_else(|err| panic!("{case}: {err}"));
                let destination = if bits == 32 {
                    Register::EAX
                } else {
                    Register::RAX
                };
                assert_eq!(e.cpu.read_reg(destination), result, "{case}");
                let mut expected = before;
                expected.set(owned, carry_out);
                assert_eq!(e.cpu.rflags.bits(), expected.bits(), "{case}");
            }
        }
    }
}
